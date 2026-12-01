// Package testrefs builds SYNTHETIC "vendor" reference values for tests. This repository ships no NVIDIA RIM content:
// vendor reference values come from NVIDIA's RIM service, fetched by the operator (cmd/nvgpu-refvals), and the
// opt-in test NVGPU_FETCH_RIMS=1 does the same at run time.
//
// To exercise the vendor path offline, the values here are made from the measurements in our own Server Edition
// capture (testdata/fixtures/gpu/se-c01), i.e. device output that is already in the fixtures:
//
//   - VBIOS value: the capture's digests at the VBIOS block indexes (the indexes of the owner enrolment in
//     refvals/rvps-owner-maxq.json, our own measurement of our own card);
//   - driver value: the capture's digests at every other non-zero block.
//
// They sit under the vendor namespace and the real RIM ids, because the appraisal derives the id from signed report
// fields; only the content is synthetic. They match the boards for the same reason a correct vendor value would,
// which is what the logic under test needs; they say nothing about what NVIDIA publishes.
package testrefs

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/refvals"
)

// Owner is the owner enrolment fixture (our Max-Q's VBIOS measured on 2026-11-09).
const Owner = "rvps-owner-maxq.json"

// Facts verifies a standalone GPU capture and returns its signed facts.
func Facts(t testing.TB, name string) *nvgpu.Result {
	t.Helper()
	rep, chain, n := fixtures.GPU(t, name)
	v, err := nvgpu.NewVerifier()
	if err != nil {
		t.Fatal(err)
	}
	r, err := v.Verify(nvgpu.Evidence{Report: rep, CertChain: chain}, n)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return r
}

// VBIOSBlocks returns the VBIOS block indexes (from the owner enrolment).
func VBIOSBlocks(t testing.TB) []int {
	t.Helper()
	s, err := refvals.Load(fixtures.Refvals(t, Owner)...)
	if err != nil {
		t.Fatal(err)
	}
	var out []int
	for _, v := range s {
		for idx := range v {
			out = append(out, idx)
		}
		break
	}
	sort.Ints(out)
	return out
}

// Vendor returns the synthetic vendor store: the SE's VBIOS value and the GB202 driver value, both from se-c01.
func Vendor(t testing.TB) refvals.Store {
	t.Helper()
	se := Facts(t, "se-c01")
	vb := map[int]bool{}
	for _, i := range VBIOSBlocks(t) {
		vb[i] = true
	}
	vbios, driver := refvals.Value{}, refvals.Value{}
	for idx, d := range se.Measurements {
		switch {
		case vb[idx]:
			vbios[idx] = []string{d}
		case strings.Trim(d, "0") != "":
			driver[idx] = []string{d}
		}
	}
	return refvals.Store{
		refvals.VendorPrefix + se.VbiosRimID:  vbios,
		refvals.VendorPrefix + se.DriverRimID: driver,
	}
}

// Write stores a reference-value store as a JSON file in a test temp dir and returns its path.
func Write(t testing.TB, s refvals.Store) string {
	t.Helper()
	return writeNamed(t, s, "synthetic-vendor.json")
}

func writeNamed(t testing.TB, s refvals.Store, name string) string {
	t.Helper()
	m := map[string]map[string][]string{}
	for id, v := range s {
		m[id] = map[string][]string{}
		for idx, ds := range v {
			m[id][strconv.Itoa(idx)] = ds
		}
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// VendorFile is Write(t, Vendor(t)).
func VendorFile(t testing.TB) string {
	t.Helper()
	return Write(t, Vendor(t))
}

// OwnerFull is the owner enrolment extended the way `nvgpu-refvals enroll -rv` now does it: the 19 enrolled VBIOS
// blocks plus every non-zero block of our own Max-Q capture (maxq-c01) that neither they nor the driver value cover
// (blocks 16 and 44). Our own measurement of our own card, like the enrolment itself. With it the Max-Q has full
// coverage, which the server's default (uncovered_blocks = "refuse") requires.
func OwnerFull(t testing.TB) refvals.Store {
	t.Helper()
	owner, err := refvals.Load(fixtures.Refvals(t, Owner)...)
	if err != nil {
		t.Fatal(err)
	}
	mq := Facts(t, "maxq-c01")
	driver := Vendor(t)[refvals.VendorPrefix+mq.DriverRimID]
	for id, v := range owner {
		for idx, d := range mq.Measurements {
			_, inV := v[idx]
			_, inD := driver[idx]
			if !inV && !inD && strings.Trim(d, "0") != "" {
				v[idx] = []string{d}
			}
		}
		owner[id] = v
	}
	return owner
}

// OwnerFullFile is Write(t, OwnerFull(t)).
func OwnerFullFile(t testing.TB) string {
	t.Helper()
	return writeNamed(t, OwnerFull(t), "owner-full.json")
}
