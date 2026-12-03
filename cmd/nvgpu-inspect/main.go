// nvgpu-inspect verifies a GPU capture directory (report.bin, attestation-cert-chain.bin, nonce.hex) and prints the
// signed facts as JSON: measurements, versions, RIM ids, FWID, the opaque-data layout and version, and the min-SVN
// fields (NVDAOD value type 0x87). Optionally appraises against reference-value files, min-SVN records included.
//
//	nvgpu-inspect [-rv vendor.json,owner.json [-owner-values fallback|supplement]] <capture dir>...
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

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/version"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/refvals"
)

func main() {
	rv := flag.String("rv", "", "comma-separated reference-value JSON files")
	ownerValues := flag.String("owner-values", refvals.OwnerFallback, "with -rv: appraise as a server with this owner_values (fallback or supplement)")
	showVersion := flag.Bool("version", false, "print the version and commit and exit")
	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), "usage: nvgpu-inspect [-rv refs.json,...] [-owner-values fallback|supplement] <capture dir>...\n"+
			"Verifies each capture directory (report.bin, attestation-cert-chain.bin, nonce.hex) and prints its facts as JSON;\n"+
			"with -rv, also the appraisal a server would make.")
		flag.PrintDefaults()
	}
	flag.Parse()
	if *showVersion {
		fmt.Println("nvgpu-inspect", version.Get())
		return
	}
	if flag.NArg() == 0 {
		flag.Usage()
		os.Exit(2)
	}
	if *ownerValues != refvals.OwnerFallback && *ownerValues != refvals.OwnerSupplement {
		fail(fmt.Errorf("-owner-values %q: want %s or %s", *ownerValues, refvals.OwnerFallback, refvals.OwnerSupplement))
	}
	v, err := nvgpu.NewVerifier()
	if err != nil {
		fail(err)
	}
	var refs *refvals.Refs
	if *rv != "" {
		r, err := refvals.LoadRefs(strings.Split(*rv, ",")...)
		if err != nil {
			fail(err)
		}
		refs = &r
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
			"fwid": r.Fwid, "device_id": r.DeviceID,
			"opaque_format": r.OpaqueFormat.String(), "opaque_version": r.OpaqueVersion, "svn_fields": svnFields(r),
		}
		if refs != nil {
			entry["appraisal"] = refs.AppraiseGPUWith(r, refvals.Options{OwnerSupplement: *ownerValues == refvals.OwnerSupplement})
		}
		out[filepath.Base(dir)] = entry
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", " ")
	_ = enc.Encode(out)
}

// svnFields lists the report's min-SVN fields (value type 0x87; only the NVDAOD layout has value types) by field type:
// the SVN when the field is 2 bytes, else its size.
func svnFields(r *nvgpu.Result) map[string]any {
	out := map[string]any{}
	for t, f := range r.Opaque {
		if f.ValueType != nvgpu.MinSVNValueType {
			continue
		}
		if len(f.Value) == 2 {
			out[strconv.Itoa(int(t))] = map[string]int{"svn": int(f.Value[0]) | int(f.Value[1])<<8}
		} else {
			out[strconv.Itoa(int(t))] = map[string]int{"size": len(f.Value)}
		}
	}
	return out
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "nvgpu-inspect:", err)
	os.Exit(1)
}
