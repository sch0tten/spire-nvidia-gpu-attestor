// nvgpu-refvals makes reference-value files for the three server plugins (nvidia_gpu_snp, nvidia_gpu_tdx, nvidia_gpu).
//
//	nvgpu-refvals fetch <rim id>...                  vendor values from NVIDIA's RIM service (prints JSON)
//	nvgpu-refvals convert <rim-service.json>...      vendor values from RIM documents you already downloaded
//	nvgpu-refvals enroll -blocks 1,2,... [-rv vendor.json] <capture>   owner values from a capture of your own card
//
// enroll with -rv (NVIDIA's values: the driver value and, where published, the VBIOS value) also enrols every non-zero
// measured block that neither -blocks nor NVIDIA's values cover (on the RTX PRO 6000 Max-Q: blocks 16 and 44; on the
// H100: block 10), because the server refuses uncovered blocks by default; -include-uncovered=false leaves them out
// (and warns). It warns about -blocks that NVIDIA's driver value also covers (they follow the driver), and prints the
// coverage of the capture with the owner value and -rv: which blocks each value covers, where they overlap, and what
// the server decides with owner_values = "fallback" and, where NVIDIA publishes a VBIOS value, "supplement" (computed
// with the server's own appraisal). Without -rv it warns that the coverage cannot be checked.
//
// fetch and convert keep a RIM's min-SVN records (opaque-data resources, index >= 0x1000) next to its digests, under
// "min_svn" (pkg/refvals.ConvertRIM; docs/DESIGN.md §13), and list them on stderr. enroll writes digests only.
//
// The plugin ships no NVIDIA RIM content: vendor values come from NVIDIA, fetched by the operator. This tool checks
// each RIM document's sha256 field but not the RIM's XML signature (see pkg/refvals.ConvertRIM).
// A capture directory holds report.bin, attestation-cert-chain.bin and nonce.hex (see nvgpu-inspect).
package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/version"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/refvals"
)

func main() {
	if version.Asked("nvgpu-refvals", os.Args) {
		return
	}
	if len(os.Args) < 2 {
		usage()
	}
	var (
		s   refvals.Refs
		err error
	)
	if args := os.Args[2:]; os.Args[1] == "fetch" || os.Args[1] == "convert" {
		if len(args) == 0 {
			usage()
		}
		for _, a := range args {
			if strings.HasPrefix(a, "-") { // -h, --help or a mistyped flag: none of them is a RIM id or a file
				usage()
			}
		}
	}
	switch os.Args[1] {
	case "fetch":
		s, err = fetch(os.Args[2:])
	case "convert":
		s, err = convert(os.Args[2:])
	case "enroll":
		s, err = enroll(os.Args[2:], os.Stderr)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "nvgpu-refvals:", err)
		os.Exit(1)
	}
	out, err := s.Marshal()
	if err != nil {
		fmt.Fprintln(os.Stderr, "nvgpu-refvals:", err)
		os.Exit(1)
	}
	fmt.Println(string(out))
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: nvgpu-refvals fetch <rim id>...
       nvgpu-refvals convert <rim file>...
       nvgpu-refvals enroll -blocks 1,2,... [-rv vendor.json,...] [-include-uncovered=false] <capture dir>
       nvgpu-refvals -version
Writes reference values (JSON) to stdout; see docs/DESIGN.md §4 and §13. "nvgpu-refvals enroll -h" lists its flags.`)
	os.Exit(2)
}

func newRefs() refvals.Refs { return refvals.Refs{Values: refvals.Store{}, MinSVN: refvals.MinSVNs{}} }

// add files one converted RIM as a vendor value (an id given twice is refused) and lists its min-SVN records on stderr.
func add(s refvals.Refs, r refvals.RIM) error {
	id := refvals.VendorPrefix + r.ID
	if _, dup := s.Values[id]; dup {
		return fmt.Errorf("RIM %s given twice", r.ID)
	}
	s.Values[id] = r.Value
	if len(r.MinSVN) > 0 {
		s.MinSVN[id] = r.MinSVN
	}
	for _, m := range r.MinSVN {
		inc := ""
		if m.IncludeInResult {
			inc = ", selector gpu:svn:" + m.Name + ":<value>"
		}
		fmt.Fprintf(os.Stderr, "%s: min-SVN record %s: opaque field %d must be a min-SVN field (NVDAOD value type 0x87) >= %d%s\n",
			r.ID, m.Name, m.TypeID, m.MinSVN, inc)
	}
	return nil
}

func fetch(ids []string) (refvals.Refs, error) {
	c := &http.Client{Timeout: 30 * time.Second}
	s := newRefs()
	for _, id := range ids {
		doc, err := refvals.FetchRIM(context.Background(), c, refvals.RIMServiceURL, id)
		if err != nil {
			if errors.Is(err, refvals.ErrRIMNotFound) {
				return s, fmt.Errorf("%w (NVIDIA publishes no RIM for it: use owner enrolment)", err)
			}
			return s, err
		}
		r, err := refvals.ConvertRIM(doc)
		if err != nil {
			return s, err
		}
		if r.ID != id {
			return s, fmt.Errorf("asked for %s, NVIDIA's service returned %s", id, r.ID)
		}
		if err := add(s, r); err != nil {
			return s, err
		}
	}
	return s, nil
}

func convert(files []string) (refvals.Refs, error) {
	s := newRefs()
	for _, f := range files {
		doc, err := os.ReadFile(f)
		if err != nil {
			return s, err
		}
		r, err := refvals.ConvertRIM(doc)
		if err != nil {
			return s, fmt.Errorf("%s: %w", f, err)
		}
		if err := add(s, r); err != nil {
			return s, fmt.Errorf("%s: %w", f, err)
		}
	}
	return s, nil
}

func enroll(args []string, stderr io.Writer) (refvals.Refs, error) {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	fs.SetOutput(stderr)
	blocks := fs.String("blocks", "", "comma-separated SPDM block indexes of the VBIOS value (e.g. the indexes of a sibling board's VBIOS RIM, or the blocks NVIDIA's values leave uncovered)")
	rv := fs.String("rv", "", "comma-separated vendor reference-value files (NVIDIA's driver value and, where published, VBIOS value for this card)")
	includeUncovered := fs.Bool("include-uncovered", true, "with -rv: also enrol non-zero blocks no value covers")
	if err := fs.Parse(args); err != nil {
		return refvals.Refs{}, err
	}
	if *blocks == "" || fs.NArg() != 1 {
		return refvals.Refs{}, errors.New("enroll needs -blocks and one capture directory")
	}
	r, err := verifyCapture(fs.Arg(0))
	if err != nil {
		return refvals.Refs{}, err
	}
	val := refvals.Value{}
	for _, b := range strings.Split(*blocks, ",") {
		idx, err := strconv.Atoi(strings.TrimSpace(b))
		if err != nil {
			return refvals.Refs{}, fmt.Errorf("block %q", b)
		}
		d, ok := r.Measurements[idx]
		if !ok {
			return refvals.Refs{}, fmt.Errorf("block %d is not in the capture", idx)
		}
		val[idx] = []string{d}
	}
	ownerID := refvals.OwnerPrefix + r.VbiosRimID
	if *rv == "" {
		var outside []int
		for idx, d := range r.Measurements {
			if _, in := val[idx]; !in && nonZero(d) {
				outside = append(outside, idx)
			}
		}
		sort.Ints(outside)
		if len(outside) > 0 {
			fmt.Fprintf(stderr, "warning: without -rv the coverage cannot be checked: non-zero blocks %v are outside -blocks, and "+
				"those NVIDIA's driver value does not cover are refused by the server by default (uncovered_blocks = "+
				"\"refuse\"): pass -rv <vendor.json> to see which and enrol them\n", outside)
		}
		fmt.Fprintf(stderr, "enrolled %d blocks %v of %s from card %s (trust on first use: this capture is the anchor)\n",
			len(val), sortedBlocks(val), r.VbiosRimID, r.DeviceID)
		return refvals.Refs{Values: refvals.Store{ownerID: val}}, nil
	}
	vendor, err := refvals.LoadRefs(strings.Split(*rv, ",")...)
	if err != nil {
		return refvals.Refs{}, err
	}
	driver := vendor.Values[refvals.VendorPrefix+r.DriverRimID]
	if !usable(driver) {
		return refvals.Refs{}, fmt.Errorf("no usable vendor driver value %s in %s", r.DriverRimID, *rv)
	}
	vbios := vendor.Values[refvals.VendorPrefix+r.VbiosRimID]
	if !usable(vbios) {
		vbios = nil // the owner value will be the VBIOS value
	}
	// Uncovered: non-zero blocks no value the server would use covers. With NVIDIA's VBIOS value present the owner value
	// is only used as a supplement (owner_values = "supplement"), which adds to NVIDIA's coverage.
	var extra []int
	for idx, d := range r.Measurements {
		_, inO := val[idx]
		_, inV := vbios[idx]
		_, inD := driver[idx]
		if !inO && !inV && !inD && nonZero(d) {
			extra = append(extra, idx)
		}
	}
	sort.Ints(extra)
	switch {
	case len(extra) == 0:
	case *includeUncovered:
		for _, idx := range extra {
			val[idx] = []string{r.Measurements[idx]}
		}
		fmt.Fprintf(stderr, "also enrolled non-zero blocks %v, which no other value covers\n", extra)
	default:
		fmt.Fprintf(stderr, "warning: non-zero blocks %v are covered by no reference value and were not enrolled\n", extra)
	}
	if o := overlap(val, driver); len(o) > 0 {
		fmt.Fprintf(stderr, "warning: owner blocks %v are also in NVIDIA's driver value %s: they are what this driver loads into "+
			"the GPU, so the next driver update changes them and the server refuses the card until it is enrolled again; leave "+
			"them out of -blocks (NVIDIA's driver value already appraises them)\n", o, r.DriverRimID)
	}
	fmt.Fprintf(stderr, "enrolled %d blocks %v of %s from card %s (trust on first use: this capture is the anchor)\n",
		len(val), sortedBlocks(val), r.VbiosRimID, r.DeviceID)
	owner := refvals.Refs{Values: refvals.Store{ownerID: val}}
	coverageReport(stderr, r, owner, vendor, vbios != nil)
	return owner, nil
}

// coverageReport says exactly what the server would decide for this capture with the owner value and the vendor
// values: which blocks each covers, where they overlap, and the appraisal under each owner_values mode that differs.
func coverageReport(w io.Writer, r *nvgpu.Result, owner, vendor refvals.Refs, vendorVBIOS bool) {
	ownerID := refvals.OwnerPrefix + r.VbiosRimID
	all := refvals.Refs{Values: refvals.Store{}, MinSVN: refvals.MinSVNs{}}
	for id, v := range vendor.Values {
		if id != ownerID { // the new owner value replaces an old one in this check
			all.Values[id] = v
		}
	}
	for id, recs := range vendor.MinSVN {
		if id != ownerID {
			all.MinSVN[id] = recs
		}
	}
	all.Values[ownerID] = owner.Values[ownerID]
	val, driver := owner.Values[ownerID], vendor.Values[refvals.VendorPrefix+r.DriverRimID]
	fmt.Fprintf(w, "coverage of this capture's non-zero blocks %v:\n", nonZeroBlocks(r))
	fmt.Fprintf(w, "  NVIDIA's driver value %s: %v\n", r.DriverRimID, sortedBlocks(driver))
	if vendorVBIOS {
		vbios := vendor.Values[refvals.VendorPrefix+r.VbiosRimID]
		fmt.Fprintf(w, "  NVIDIA's VBIOS value %s: %v\n", r.VbiosRimID, sortedBlocks(vbios))
		fmt.Fprintf(w, "  owner value: %v (overlapping NVIDIA's VBIOS value: %v; NVIDIA's driver value: %v)\n",
			sortedBlocks(val), overlap(val, vbios), overlap(val, driver))
	} else {
		fmt.Fprintf(w, "  NVIDIA's VBIOS value %s: none in -rv, so the owner value is the VBIOS value\n", r.VbiosRimID)
		fmt.Fprintf(w, "  owner value: %v (overlapping NVIDIA's driver value: %v)\n", sortedBlocks(val), overlap(val, driver))
	}
	modes := []string{refvals.OwnerFallback, refvals.OwnerSupplement}
	if !vendorVBIOS {
		modes = modes[:1] // the owner value is the VBIOS value in both modes
	}
	for _, m := range modes {
		a := all.AppraiseGPUWith(r, refvals.Options{OwnerSupplement: m == refvals.OwnerSupplement})
		label := "owner_values = \"" + m + "\""
		if !vendorVBIOS {
			label = "either owner_values"
		}
		used := "the owner value is not used (NVIDIA's VBIOS value is)"
		switch {
		case a.Endorser == "owner":
			used = "the owner value is the VBIOS value"
		case a.Supplement != "":
			used = "the owner value is checked on top of NVIDIA's"
		}
		switch {
		case !a.Pass:
			fmt.Fprintf(w, "  %s: %s; REFUSED: %s\n", label, used, a.Reason)
		case len(a.Uncovered) > 0:
			fmt.Fprintf(w, "  %s: %s; uncovered blocks %v: refused by default, gpu:coverage:partial with uncovered_blocks = \"report\"\n",
				label, used, a.Uncovered)
		default:
			fmt.Fprintf(w, "  %s: %s; passes, gpu:coverage:%s\n", label, used, a.Coverage())
		}
	}
}

func verifyCapture(dir string) (*nvgpu.Result, error) {
	rep, err := os.ReadFile(filepath.Join(dir, "report.bin"))
	if err != nil {
		return nil, err
	}
	chain, err := os.ReadFile(filepath.Join(dir, "attestation-cert-chain.bin"))
	if err != nil {
		return nil, err
	}
	nh, err := os.ReadFile(filepath.Join(dir, "nonce.hex"))
	if err != nil {
		return nil, err
	}
	nonce, err := hex.DecodeString(strings.TrimSpace(string(nh)))
	if err != nil {
		return nil, err
	}
	v, err := nvgpu.NewVerifier()
	if err != nil {
		return nil, err
	}
	r, err := v.Verify(nvgpu.Evidence{Report: rep, CertChain: chain}, nonce)
	if err != nil {
		return nil, fmt.Errorf("the capture does not verify; never enrol unverified evidence: %w", err)
	}
	return r, nil
}

// usable is refvals' rule: a value with at least one block, and a digest for every block.
func usable(v refvals.Value) bool {
	if len(v) == 0 {
		return false
	}
	for _, d := range v {
		if len(d) == 0 {
			return false
		}
	}
	return true
}

func nonZero(d string) bool { return strings.Trim(d, "0") != "" }

func nonZeroBlocks(r *nvgpu.Result) []int {
	var out []int
	for idx, d := range r.Measurements {
		if nonZero(d) {
			out = append(out, idx)
		}
	}
	sort.Ints(out)
	return out
}

func sortedBlocks(v refvals.Value) []int {
	out := make([]int, 0, len(v))
	for idx := range v {
		out = append(out, idx)
	}
	sort.Ints(out)
	return out
}

func overlap(a, b refvals.Value) []int {
	out := []int{}
	for idx := range a {
		if _, ok := b[idx]; ok {
			out = append(out, idx)
		}
	}
	sort.Ints(out)
	return out
}
