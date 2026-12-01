// nvgpu-refvals makes reference-value files for the nvidia_gpu_snp server plugin.
//
//	nvgpu-refvals fetch <rim id>...                  vendor values from NVIDIA's RIM service (prints JSON)
//	nvgpu-refvals convert <rim-service.json>...      vendor values from RIM documents you already downloaded
//	nvgpu-refvals enroll -blocks 1,2,... [-rv vendor.json] <capture>   owner values from a capture of your own card
//
// enroll with -rv (the vendor values, for the driver value) also enrols every non-zero measured block that neither
// -blocks nor the driver value covers (on the RTX PRO 6000 Max-Q: blocks 16 and 44), because the server refuses
// uncovered blocks by default; -include-uncovered=false leaves them out (and warns). Without -rv it warns.
//
// The plugin ships no NVIDIA RIM content: vendor values come from NVIDIA, fetched by the operator. This tool checks
// each RIM document's sha256 field but not the RIM's XML signature (see pkg/refvals.FromRIM).
// A capture directory holds report.bin, attestation-cert-chain.bin and nonce.hex (see nvgpu-inspect).
package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/refvals"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var (
		s   refvals.Store
		err error
	)
	switch os.Args[1] {
	case "fetch":
		s, err = fetch(os.Args[2:])
	case "convert":
		s, err = convert(os.Args[2:])
	case "enroll":
		s, err = enroll(os.Args[2:])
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
	fmt.Fprintln(os.Stderr, "usage: nvgpu-refvals fetch <rim id>... | convert <file>... | enroll -blocks 1,2,... <capture dir>")
	os.Exit(2)
}

func fetch(ids []string) (refvals.Store, error) {
	c := &http.Client{Timeout: 30 * time.Second}
	s := refvals.Store{}
	for _, id := range ids {
		doc, err := refvals.FetchRIM(context.Background(), c, refvals.RIMServiceURL, id)
		if err != nil {
			if errors.Is(err, refvals.ErrRIMNotFound) {
				return nil, fmt.Errorf("%w (NVIDIA publishes no RIM for it: use owner enrolment)", err)
			}
			return nil, err
		}
		got, v, err := refvals.FromRIM(doc)
		if err != nil {
			return nil, err
		}
		if got != id {
			return nil, fmt.Errorf("asked for %s, NVIDIA's service returned %s", id, got)
		}
		s[refvals.VendorPrefix+id] = v
	}
	return s, nil
}

func convert(files []string) (refvals.Store, error) {
	s := refvals.Store{}
	for _, f := range files {
		doc, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		id, v, err := refvals.FromRIM(doc)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		s[refvals.VendorPrefix+id] = v
	}
	return s, nil
}

func enroll(args []string) (refvals.Store, error) {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	blocks := fs.String("blocks", "", "comma-separated SPDM block indexes of the VBIOS value (e.g. the indexes of a sibling board's VBIOS RIM)")
	rv := fs.String("rv", "", "comma-separated vendor reference-value files (for the driver value's blocks)")
	includeUncovered := fs.Bool("include-uncovered", true, "with -rv: also enrol non-zero blocks no value covers")
	_ = fs.Parse(args)
	if *blocks == "" || fs.NArg() != 1 {
		return nil, errors.New("enroll needs -blocks and one capture directory")
	}
	dir := fs.Arg(0)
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
	val := refvals.Value{}
	for _, b := range strings.Split(*blocks, ",") {
		idx, err := strconv.Atoi(strings.TrimSpace(b))
		if err != nil {
			return nil, fmt.Errorf("block %q", b)
		}
		d, ok := r.Measurements[idx]
		if !ok {
			return nil, fmt.Errorf("block %d is not in the capture", idx)
		}
		val[idx] = []string{d}
	}
	var driver refvals.Value
	if *rv != "" {
		st, err := refvals.Load(strings.Split(*rv, ",")...)
		if err != nil {
			return nil, err
		}
		if driver = st[refvals.VendorPrefix+r.DriverRimID]; len(driver) == 0 {
			return nil, fmt.Errorf("no vendor driver value %s in %s", r.DriverRimID, *rv)
		}
	}
	var extra []int
	for idx, d := range r.Measurements {
		_, inV := val[idx]
		_, inD := driver[idx]
		if !inV && !inD && strings.Trim(d, "0") != "" {
			extra = append(extra, idx)
		}
	}
	sort.Ints(extra)
	switch {
	case len(extra) == 0:
	case *rv == "":
		fmt.Fprintf(os.Stderr, "warning: non-zero blocks %v are outside -blocks; those the driver value does not cover will be "+
			"refused by the server by default (uncovered_blocks = \"refuse\"): pass -rv <vendor.json> to enrol them\n", extra)
	case *includeUncovered:
		for _, idx := range extra {
			val[idx] = []string{r.Measurements[idx]}
		}
		fmt.Fprintf(os.Stderr, "also enrolled non-zero blocks %v, which no reference value covers (they may follow the driver "+
			"version: re-enrol after a driver update)\n", extra)
	default:
		fmt.Fprintf(os.Stderr, "warning: non-zero blocks %v are covered by no reference value and were not enrolled; the "+
			"server refuses them unless uncovered_blocks = \"report\"\n", extra)
	}
	fmt.Fprintf(os.Stderr, "enrolled %d blocks of %s from card %s (trust on first use: this capture is the anchor)\n",
		len(val), r.VbiosRimID, r.DeviceID)
	return refvals.Store{refvals.OwnerPrefix + r.VbiosRimID: val}, nil
}
