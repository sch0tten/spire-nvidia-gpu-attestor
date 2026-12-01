// nvgpu-inspect verifies a GPU capture directory (report.bin, attestation-cert-chain.bin, nonce.hex) and prints the
// signed facts as JSON: measurements, versions, RIM ids, FWID. Optionally appraises against reference-value files.
//
//	nvgpu-inspect [-rv vendor.json,owner.json] <capture dir>...
package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/refvals"
)

func main() {
	rv := flag.String("rv", "", "comma-separated reference-value JSON files")
	flag.Parse()
	v, err := nvgpu.NewVerifier()
	if err != nil {
		fail(err)
	}
	var store refvals.Store
	if *rv != "" {
		if store, err = refvals.Load(strings.Split(*rv, ",")...); err != nil {
			fail(err)
		}
	}
	out := map[string]any{}
	for _, dir := range flag.Args() {
		rep, err := os.ReadFile(filepath.Join(dir, "report.bin"))
		if err != nil {
			fail(err)
		}
		chain, err := os.ReadFile(filepath.Join(dir, "attestation-cert-chain.bin"))
		if err != nil {
			fail(err)
		}
		nh, err := os.ReadFile(filepath.Join(dir, "nonce.hex"))
		if err != nil {
			fail(err)
		}
		nonce, err := hex.DecodeString(strings.TrimSpace(string(nh)))
		if err != nil {
			fail(err)
		}
		r, err := v.Verify(nvgpu.Evidence{Report: rep, CertChain: chain}, nonce)
		if err != nil {
			fail(fmt.Errorf("%s: %w", dir, err))
		}
		m := map[string]string{}
		for k, d := range r.Measurements {
			m[strconv.Itoa(k)] = d
		}
		entry := map[string]any{
			"measurements": m, "vbios_version": r.VbiosVersion, "driver_version": r.DriverVersion,
			"chip_info": r.ChipInfo, "arch": r.Arch, "vbios_rim_id": r.VbiosRimID, "driver_rim_id": r.DriverRimID,
			"fwid": r.Fwid,
		}
		if store != nil {
			entry["appraisal"] = store.Appraise(r.Measurements, r.VbiosRimID, r.DriverRimID)
		}
		out[filepath.Base(dir)] = entry
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", " ")
	_ = enc.Encode(out)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "nvgpu-inspect:", err)
	os.Exit(1)
}
