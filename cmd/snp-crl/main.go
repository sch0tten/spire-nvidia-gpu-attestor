// snp-crl fetches and checks AMD's certificate revocation list for the nvidia_gpu_snp server (amd_crl). The server
// never calls AMD: this tool is the only part that does, run by the operator.
//
//	snp-crl fetch -product milan|genoa|siena|bergamo|turin -o <file>
//	    download the product line's CRL from AMD's Key Distribution Service (kdsintf.amd.com), verify the ARK's
//	    signature over it and write it (DER)
//	snp-crl check -product milan|genoa|siena|bergamo|turin <file>...
//	    check files as the server loads them and print when each stops being current (exit 1 if one already has, or
//	    if it lists the product line's ASK)
//
// The list is verified against the ARK built into the binary for the product line (go-sev-guest's copy of AMD's
// root, the one every attestation must chain to). Siena and Bergamo are signed under Genoa's ARK and ASK. A CRL
// stops being current at its nextUpdate: fetch again before then and restart the SPIRE server.
package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/version"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/snp"
)

// kdsTimeout bounds the request to AMD's KDS (connection, headers and body).
const kdsTimeout = 30 * time.Second

func main() {
	if version.Asked("snp-crl", os.Args) {
		return
	}
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, newKDSClient(&http.Client{}), snp.CRLURL, time.Now))
}

// newKDSClient sets a timeout and follows redirects over HTTPS only. What is fetched is not trusted for having come
// over this channel: the ARK's signature is verified before the file is written.
func newKDSClient(c *http.Client) *http.Client {
	c.Timeout = kdsTimeout
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > 3 {
			return errors.New("stopped after 3 redirects")
		}
		if req.URL.Scheme != "https" {
			return fmt.Errorf("refusing a redirect to %s://%s: not HTTPS", req.URL.Scheme, req.URL.Host)
		}
		return nil
	}
	return c
}

// errUsage asks run to print the usage and return 2.
var errUsage = errors.New("usage")

// run is main without the process: c fetches, crlURL names where the CRL covering an ASK is published, now is the clock.
func run(args []string, stdout, stderr io.Writer, c *http.Client, crlURL func(*x509.Certificate) (string, error), now func() time.Time) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	var err error
	switch args[0] {
	case "fetch":
		err = fetch(args[1:], stdout, c, crlURL, now)
	case "check":
		err = check(args[1:], stdout, now)
	default:
		err = errUsage
	}
	switch {
	case errors.Is(err, errUsage):
		usage(stderr)
		return 2
	case err != nil:
		fmt.Fprintln(stderr, "snp-crl:", err)
		return 1
	}
	return 0
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "usage: snp-crl fetch -product milan|genoa|siena|bergamo|turin -o FILE\n"+
		"       snp-crl check -product milan|genoa|siena|bergamo|turin FILE...\n"+
		"       snp-crl -version")
}

func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

// chain returns the built-in ARK and ASK of the product line named on the command line.
func chain(product string) (ark, ask *x509.Certificate, err error) {
	p, err := snp.ProductByName(product)
	if err != nil {
		return nil, nil, fmt.Errorf("-product: %w", err)
	}
	return snp.BuiltinChain(p)
}

func fetch(args []string, stdout io.Writer, c *http.Client, crlURL func(*x509.Certificate) (string, error), now func() time.Time) error {
	fs := newFlags("fetch")
	product := fs.String("product", "", "AMD product: milan, genoa, siena, bergamo or turin")
	out := fs.String("o", "", "output file")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *out == "" || *product == "" {
		return errUsage
	}
	ark, ask, err := chain(*product)
	if err != nil {
		return err
	}
	u, err := crlURL(ask)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), kdsTimeout)
	defer cancel()
	raw, err := snp.FetchCRL(ctx, c, u)
	if err != nil {
		return err
	}
	list, err := snp.ParseCRL(raw, ark)
	if err != nil {
		return fmt.Errorf("fetched CRL does not check: %w", err)
	}
	return save(*out, raw, list, ask, now(), stdout)
}

// save writes a fetched list that the ARK signed (list is raw, parsed and verified) and says what it is. A list
// that is not current is not written, unless it names the ASK.
func save(out string, raw []byte, list *snp.CRL, ask *x509.Certificate, now time.Time, stdout io.Writer) error {
	line, bad := describe(list, ask, now)
	revoked := list.Revoked(ask)
	if bad != nil && revoked == nil {
		// not current (AMD's service is behind, or this machine's clock is wrong): nothing worth keeping
		return fmt.Errorf("fetched CRL does not check: %w", bad)
	}
	// A list that names the ASK is AMD's and is the one this tool exists for: it is written, so that it reaches the
	// server, which refuses to start with it, instead of being dropped here while the server goes on with the older
	// list that does not name the ASK.
	if err := os.WriteFile(out, raw, 0o600); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%s: %s\n", out, line)
	if revoked != nil {
		return fmt.Errorf("%s was written: it is AMD's list and it names the ASK. Put it in place: the server refuses to "+
			"start with it, and no SNP report of this product line is to be trusted: %w", out, revoked)
	}
	return nil
}

func check(args []string, stdout io.Writer, now func() time.Time) error {
	fs := newFlags("check")
	product := fs.String("product", "", "AMD product: milan, genoa, siena, bergamo or turin")
	if err := fs.Parse(args); err != nil || fs.NArg() == 0 || *product == "" {
		return errUsage
	}
	ark, ask, err := chain(*product)
	if err != nil {
		return err
	}
	failed := 0
	for _, p := range fs.Args() {
		list, err := snp.LoadCRL(p, ark.Raw)
		if err != nil {
			return err
		}
		line, bad := describe(list, ask, now())
		fmt.Fprintf(stdout, "%s: %s\n", p, line)
		if bad != nil {
			failed++
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d file(s) do not pass: the server refuses every SNP report while one is configured", failed)
	}
	return nil
}

// describe is one line about a verified list, and the reason the server would refuse with it (nil: none).
func describe(list *snp.CRL, ask *x509.Certificate, now time.Time) (string, error) {
	this, next := list.Window()
	state := "current until"
	stale := list.Current(now)
	if stale != nil {
		state = "NOT CURRENT at " + now.UTC().Format(time.RFC3339) + ", window ends"
	}
	// whether the list names the ASK is said whether or not the list is current
	verdict := fmt.Sprintf("%s (serial %#x) is not listed", ask.Subject.CommonName, ask.SerialNumber)
	bad := list.Revoked(ask)
	if bad != nil {
		verdict = "REFUSED: " + bad.Error()
	} else {
		bad = stale
	}
	return fmt.Sprintf("%s, issued %s, %s %s, %d revoked certificate(s); %s", list.Issuer(), this.UTC().Format(time.RFC3339),
		state, next.UTC().Format(time.RFC3339), list.Entries(), verdict), bad
}
