// tdx-collateral fetches and checks the Intel collateral the nvidia_gpu_tdx server reads (intel_collateral). The
// server never calls Intel: this tool is the only part that does, run by the operator.
//
//	tdx-collateral fetch (-fmspc <12 hex> [-ca platform|processor] | -quote <quote file>) -o <file>
//	    download TCB info, QE identity, PCK CRL and root CA CRL from Intel's PCS (api.trustedservices.intel.com)
//	    for one platform family, check them under the pinned Intel SGX Root CA and write one collateral file
//	tdx-collateral check <file>...
//	    check files as the server loads them and print when each stops being current (exit 1 if one already has)
//	tdx-collateral verify -collateral <file>[,<file>...] -quote <quote file> [-report-data <128 hex>] [-at <RFC 3339>]
//	    verify a quote offline as the server would (TCB status: UpToDate only, or -allow-status) and print what it
//	    proves; without -report-data the binding is NOT checked (the quote's own report_data is echoed)
//
// Collateral expires (TCB info and QE identity about a month after issue, CRLs sooner or later): fetch again
// before then and restart the SPIRE server. A platform whose quote names another FMSPC needs its own file.
package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/google/go-tdx-guest/abi"
	pb "github.com/google/go-tdx-guest/proto/tdx"
	"github.com/google/go-tdx-guest/verify/trust"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/version"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/tdx"
)

func main() {
	if version.Asked("tdx-collateral", os.Args) {
		return
	}
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, newPCSGetter(&http.Client{}), time.Now))
}

// pcsTimeout bounds one request to Intel's PCS (connection, headers and body).
const pcsTimeout = 30 * time.Second

// pcsGetter fetches Intel's collateral for `fetch`: HTTPS only (redirects too), one attempt with a timeout, and a
// bounded body. go-tdx-guest's default getter uses http.DefaultClient (no timeout, any redirect), reads a body of any
// size and retries every failure for two minutes, a wrong FMSPC included. What is fetched is not trusted for having
// come over this channel: Intel's signatures are verified before the file is written.
type pcsGetter struct{ c *http.Client }

var _ trust.HTTPSGetter = pcsGetter{}

func newPCSGetter(c *http.Client) pcsGetter {
	c.Timeout = pcsTimeout
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > 3 {
			return errors.New("stopped after 3 redirects")
		}
		if req.URL.Scheme != "https" {
			return fmt.Errorf("refusing a redirect to %s://%s: not HTTPS", req.URL.Scheme, req.URL.Host)
		}
		return nil
	}
	return pcsGetter{c}
}

// Get implements trust.HTTPSGetter.
func (g pcsGetter) Get(u string) (map[string][]string, []byte, error) {
	if pu, err := url.Parse(u); err != nil || pu.Scheme != "https" || pu.Host == "" {
		return nil, nil, fmt.Errorf("%q is not an https URL", u)
	}
	resp, err := g.c.Get(u)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, tdx.MaxBundleSize+1))
	if err != nil {
		return nil, nil, err
	}
	if len(body) > tdx.MaxBundleSize {
		return nil, nil, fmt.Errorf("response over %d bytes", tdx.MaxBundleSize)
	}
	return resp.Header, body, nil
}

// errUsage asks run to print the usage and return 2.
var errUsage = errors.New("usage")

func run(args []string, stdout, stderr io.Writer, get trust.HTTPSGetter, now func() time.Time) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	var err error
	switch args[0] {
	case "fetch":
		err = fetch(args[1:], stdout, get, now)
	case "check":
		err = check(args[1:], stdout, now)
	case "verify":
		err = verifyQuote(args[1:], stdout, now)
	default:
		err = errUsage
	}
	switch {
	case errors.Is(err, errUsage):
		usage(stderr)
		return 2
	case err != nil:
		fmt.Fprintln(stderr, "tdx-collateral:", err)
		return 1
	}
	return 0
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "usage: tdx-collateral fetch (-fmspc HEX [-ca platform|processor] | -quote FILE) -o FILE\n"+
		"       tdx-collateral check FILE...\n"+
		"       tdx-collateral verify -collateral FILE[,FILE] -quote FILE [-report-data HEX] [-at RFC3339] [-allow-status S,...]\n"+
		"       tdx-collateral -version")
}

func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func fetch(args []string, stdout io.Writer, get trust.HTTPSGetter, now func() time.Time) error {
	fs := newFlags("fetch")
	fmspc := fs.String("fmspc", "", "platform family (12 hex digits, from the PCK certificate)")
	ca := fs.String("ca", "platform", "PCK issuing CA: platform or processor")
	quote := fs.String("quote", "", "read FMSPC and CA from this quote's PCK certificate instead")
	out := fs.String("o", "", "output file")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *out == "" || (*fmspc == "") == (*quote == "") {
		return errUsage
	}
	if *quote != "" {
		raw, err := readQuote(*quote)
		if err != nil {
			return err
		}
		if *fmspc, *ca, err = tdx.Platform(raw); err != nil {
			return err
		}
	}
	if b, err := hex.DecodeString(*fmspc); err != nil || len(b) != 6 {
		return fmt.Errorf("-fmspc %q: want 12 hex digits", *fmspc)
	}
	if *ca != "platform" && *ca != "processor" {
		return fmt.Errorf("-ca %q: want platform or processor", *ca)
	}
	b, err := tdx.Fetch(get, *fmspc, *ca, now())
	if err != nil {
		return err
	}
	roots, err := tdx.IntelRoots()
	if err != nil {
		return err
	}
	when, what, err := b.NextUpdate(roots)
	if err != nil {
		return fmt.Errorf("fetched collateral does not check: %w", err)
	}
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%s: FMSPC %s (%s CA), current until %s (%s)\n", *out, b.FMSPC, b.CA, when.UTC().Format(time.RFC3339), what)
	return nil
}

func check(paths []string, stdout io.Writer, now func() time.Time) error {
	if len(paths) == 0 {
		return errUsage
	}
	roots, err := tdx.IntelRoots()
	if err != nil {
		return err
	}
	if _, err := tdx.LoadStore(roots, paths...); err != nil { // the server's own loader, duplicates included
		return err
	}
	stale := 0
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		b, err := tdx.DecodeBundle(raw)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		when, what, err := b.NextUpdate(roots)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		state := "current until"
		if !now().Before(when) {
			state, stale = "NOT CURRENT since", stale+1
		}
		fmt.Fprintf(stdout, "%s: FMSPC %s (%s CA), fetched %s, %s %s (%s)\n", p, b.FMSPC, b.CA, b.FetchedAt, state,
			when.UTC().Format(time.RFC3339), what)
	}
	if stale > 0 {
		return fmt.Errorf("%d file(s) no longer current: the server refuses every quote they cover", stale)
	}
	return nil
}

func verifyQuote(args []string, stdout io.Writer, now func() time.Time) error {
	fs := newFlags("verify")
	cols := fs.String("collateral", "", "collateral files, comma-separated")
	quote := fs.String("quote", "", "quote file (raw bytes)")
	rdHex := fs.String("report-data", "", "expected report_data (128 hex digits); omitted: not checked")
	at := fs.String("at", "", "verify as of this time (RFC 3339), for old captures; default now")
	statuses := fs.String("allow-status", "", "TCB statuses to accept besides UpToDate, comma-separated")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *cols == "" || *quote == "" {
		return errUsage
	}
	raw, err := readQuote(*quote)
	if err != nil {
		return err
	}
	clock := now
	if *at != "" {
		t, err := time.Parse(time.RFC3339, *at)
		if err != nil {
			return fmt.Errorf("-at: %w", err)
		}
		clock = func() time.Time { return t }
	}
	roots, err := tdx.IntelRoots()
	if err != nil {
		return err
	}
	store, err := tdx.LoadStore(roots, strings.Split(*cols, ",")...)
	if err != nil {
		return err
	}
	v := &tdx.Verifier{Roots: roots, Store: store, Clock: clock, Accepted: map[string]bool{tdx.StatusUpToDate: true}}
	for _, s := range strings.Split(*statuses, ",") {
		if s = strings.TrimSpace(s); s != "" {
			if err := tdx.CheckAcceptable(s); err != nil {
				return fmt.Errorf("-allow-status: %w", err) // the same rule as the server's allowed_tcb_statuses
			}
			v.Accepted[s] = true
		}
	}
	binding := "checked against -report-data"
	var rd []byte
	if *rdHex != "" {
		if rd, err = hex.DecodeString(*rdHex); err != nil || len(rd) != 64 {
			return errors.New("-report-data: want 128 hex digits")
		}
	} else {
		if rd, err = ownReportData(raw); err != nil {
			return err
		}
		binding = "NOT checked (no -report-data): this proves the quote is genuine, not that it is fresh or bound to anything"
	}
	r, err := v.Verify(raw, rd)
	if err != nil {
		return err
	}
	out, err := json.MarshalIndent(struct {
		*tdx.Result
		ReportData string `json:"ReportData"`
		Binding    string `json:"Binding"`
	}{r, hex.EncodeToString(rd), binding}, "", "  ")
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, string(out))
	return nil
}

func readQuote(path string) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Size() > tdx.MaxQuoteSize {
		return nil, fmt.Errorf("%s is %d bytes, a TDX quote is at most %d", path, st.Size(), tdx.MaxQuoteSize)
	}
	return os.ReadFile(path)
}

// ownReportData reads report_data from an unverified quote (only to call Verify without a binding).
func ownReportData(raw []byte) ([]byte, error) {
	q, err := abi.QuoteToProto(raw)
	if err != nil {
		return nil, fmt.Errorf("parse TDX quote: %w", err)
	}
	switch x := q.(type) {
	case *pb.QuoteV4:
		return x.GetTdQuoteBody().GetReportData(), nil
	case *pb.QuoteV5:
		return x.GetTdQuoteBodyDescriptor().GetTdQuoteBodyV5().GetReportData(), nil
	}
	return nil, fmt.Errorf("unsupported quote type %T", q)
}
