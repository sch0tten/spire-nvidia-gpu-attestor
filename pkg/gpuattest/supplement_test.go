package gpuattest

import (
	"slices"
	"strings"
	"testing"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/testrefs"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/refvals"
)

// TestOwnerSupplementH100Block10: the real H100 captures with SYNTHETIC vendor values that, like NVIDIA's, leave
// block 10 uncovered, and an owner value for block 10. By default the owner value is ignored and the card refused
// (uncovered block); with OwnerSupplement it covers block 10 and the node shows it: gpu:coverage:supplemented,
// gpu:owner_supplement:<VBIOS RIM id>, endorser still vendor.
func TestOwnerSupplementH100Block10(t *testing.T) {
	a580, n0 := capture(t, testrefs.H100A580)
	b595, n1 := capture(t, testrefs.H100B595)
	nonces := [][]byte{n0, n1}
	s := testrefs.HopperWithout(t, testrefs.H100Block10)
	for k, v := range testrefs.OwnerValue(t, testrefs.H100A580, testrefs.H100Block10) {
		s[k] = v
	}
	vbiosRIM := testrefs.Facts(t, testrefs.H100A580).VbiosRimID
	run := func(supplement, report bool) (*Result, error) {
		a, err := New(s)
		if err != nil {
			t.Fatal(err)
		}
		a.OwnerSupplement, a.AllowUncovered = supplement, report
		return a.Appraise([]nvgpu.Evidence{a580, b595}, func(i int) []byte { return nonces[i] })
	}
	if _, err := run(false, false); err == nil || !strings.Contains(err.Error(), "blocks [10] are covered by no reference value") {
		t.Fatalf("default: %v", err)
	}
	r, err := run(false, true)
	if err != nil || !slices.Contains(r.Selectors, "gpu:coverage:partial") || slices.Contains(r.Selectors, "gpu:owner_supplement:"+vbiosRIM) {
		t.Fatalf("report: %v %v", err, r)
	}
	r, err = run(true, false)
	if err != nil {
		t.Fatalf("supplement: %v", err)
	}
	for _, w := range []string{"gpu:coverage:supplemented", "gpu:owner_supplement:" + vbiosRIM, "gpu:endorser:vendor", "gpu:endorsers:vendor", "gpu:count:2"} {
		if !slices.Contains(r.Selectors, w) {
			t.Errorf("missing %s in %v", w, r.Selectors)
		}
	}
	for _, s := range r.Selectors {
		if s == "gpu:coverage:full" || s == "gpu:coverage:partial" || s == "gpu:endorser:owner" {
			t.Errorf("unexpected %s in %v", s, r.Selectors)
		}
	}
	for _, g := range r.GPUs {
		if g.Appraisal.Coverage() != refvals.CoverageSupplemented {
			t.Errorf("%s: %+v", g.Facts.DeviceID, g.Appraisal)
		}
	}
	// with the full synthetic values the same owner value is a pure extra check: coverage full, still shown
	full := testrefs.Hopper(t)
	for k, v := range testrefs.OwnerValue(t, testrefs.H100A580, testrefs.H100Block10) {
		full[k] = v
	}
	a, _ := New(full)
	a.OwnerSupplement = true
	r, err = a.Appraise([]nvgpu.Evidence{a580}, func(int) []byte { return n0 })
	if err != nil || !slices.Contains(r.Selectors, "gpu:coverage:full") || !slices.Contains(r.Selectors, "gpu:owner_supplement:"+vbiosRIM) {
		t.Fatalf("full values + supplement: %v %v", err, r)
	}
}
