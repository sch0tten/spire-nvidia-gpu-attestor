package refvals_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/testrefs"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/refvals"
)

// The H100 block-10 case (GCP live run, 2026-12-02): NVIDIA's values leave block 10 uncovered. Here the vendor
// values are SYNTHETIC (testrefs.HopperWithout, block 10 removed); the owner value is block 10 of the card's own
// capture.

func supplementSetup(t *testing.T) (refvals.Refs, string) {
	t.Helper()
	s := testrefs.HopperWithout(t, testrefs.H100Block10)
	for id, v := range testrefs.OwnerValue(t, testrefs.H100A580, testrefs.H100Block10) {
		s[id] = v
	}
	return refvals.Refs{Values: s, MinSVN: refvals.MinSVNs{}}, refvals.OwnerPrefix + testrefs.Facts(t, testrefs.H100A580).VbiosRimID
}

// TestSupplementOffByDefault: without the option an owner value next to a usable vendor value is ignored, exactly
// as before: block 10 stays uncovered and nothing names the owner value.
func TestSupplementOffByDefault(t *testing.T) {
	r, _ := supplementSetup(t)
	g := testrefs.Facts(t, testrefs.H100A580)
	for name, a := range map[string]refvals.Appraisal{
		"AppraiseGPU":             r.AppraiseGPU(g),
		"AppraiseGPUWith(zero)":   r.AppraiseGPUWith(g, refvals.Options{}),
		"Store.Appraise (no SVN)": r.Values.Appraise(g.Measurements, g.VbiosRimID, g.DriverRimID),
	} {
		if !a.Pass || a.Endorser != "vendor" || !slices.Equal(a.Uncovered, []int{testrefs.H100Block10}) ||
			a.Supplement != "" || a.SupplementCovered != nil || a.Coverage() != refvals.CoveragePartial {
			t.Errorf("%s: %+v", name, a)
		}
	}
}

// TestSupplementCoversBlock10: with the option the owner value covers block 10 on top of NVIDIA's values; the
// endorser stays vendor and the coverage says supplemented.
func TestSupplementCoversBlock10(t *testing.T) {
	r, oid := supplementSetup(t)
	a := r.AppraiseGPUWith(testrefs.Facts(t, testrefs.H100A580), refvals.Options{OwnerSupplement: true})
	if !a.Pass || a.Endorser != "vendor" || a.Uncovered != nil || a.Supplement != oid ||
		!slices.Equal(a.SupplementCovered, []int{testrefs.H100Block10}) || a.SupplementMatched != 1 || a.SupplementTotal != 1 ||
		a.Coverage() != refvals.CoverageSupplemented {
		t.Fatalf("%+v", a)
	}
	// the other card (same VBIOS, another driver) has the same block 10: the same owner value covers it
	b := r.AppraiseGPUWith(testrefs.Facts(t, testrefs.H100B595), refvals.Options{OwnerSupplement: true})
	if !b.Pass || b.Coverage() != refvals.CoverageSupplemented {
		t.Fatalf("second card: %+v", b)
	}
}

// TestSupplementOnlyAddsConstraints: the owner value can refuse what the vendor value accepts, never accept what it
// refuses, and never replace a vendor digest.
func TestSupplementOnlyAddsConstraints(t *testing.T) {
	g := testrefs.Facts(t, testrefs.H100A580)
	on := refvals.Options{OwnerSupplement: true}
	vid, oid := refvals.VendorPrefix+g.VbiosRimID, refvals.OwnerPrefix+g.VbiosRimID
	var vblk int // a block the vendor VBIOS value covers
	for b := range testrefs.Hopper(t)[vid] {
		if b != testrefs.H100Block10 && (vblk == 0 || b < vblk) {
			vblk = b
		}
	}
	other := strings.Repeat("ab", 48)
	t.Run("owner pins block 10 to another digest", func(t *testing.T) {
		r, _ := supplementSetup(t)
		r.Values[oid][testrefs.H100Block10] = []string{other}
		a := r.AppraiseGPUWith(g, on)
		if a.Pass || !slices.Equal(a.SupplementMismatched, []int{testrefs.H100Block10}) || !strings.Contains(a.Reason, oid) {
			t.Fatalf("%+v", a)
		}
	})
	t.Run("owner narrows a vendor block with alternatives", func(t *testing.T) {
		r, _ := supplementSetup(t)
		r.Values[vid][vblk] = append(r.Values[vid][vblk], other) // NVIDIA allows the card's digest and another
		r.Values[oid][vblk] = []string{other}                    // the owner allows only the other one
		a := r.AppraiseGPUWith(g, on)
		if a.Pass || !slices.Equal(a.SupplementMismatched, []int{vblk}) {
			t.Fatalf("%+v", a)
		}
		if a := r.AppraiseGPU(g); !a.Pass { // by default the owner value is ignored, as before
			t.Fatalf("default: %+v", a)
		}
	})
	t.Run("owner cannot accept what the vendor value refuses", func(t *testing.T) {
		r, _ := supplementSetup(t)
		r.Values[oid][vblk] = r.Values[vid][vblk] // the owner allows the card's digest
		r.Values[vid][vblk] = []string{other}     // NVIDIA does not
		a := r.AppraiseGPUWith(g, on)
		if a.Pass || !slices.Contains(a.Mismatched, vblk) || a.SupplementMismatched != nil || a.Endorser != "vendor" {
			t.Fatalf("%+v", a)
		}
	})
	t.Run("both cover a block and both match", func(t *testing.T) {
		r, _ := supplementSetup(t)
		r.Values[oid][vblk] = r.Values[vid][vblk]
		a := r.AppraiseGPUWith(g, on)
		if !a.Pass || a.SupplementTotal != 2 || !slices.Equal(a.SupplementCovered, []int{testrefs.H100Block10}) {
			t.Fatalf("%+v", a)
		}
	})
	t.Run("an unusable owner value fails closed", func(t *testing.T) {
		r, _ := supplementSetup(t)
		r.Values[oid][vblk] = nil
		if a := r.AppraiseGPUWith(g, on); a.Pass || !strings.Contains(a.Reason, "can never match") {
			t.Fatalf("%+v", a)
		}
		if a := r.AppraiseGPU(g); !a.Pass { // ignored by default, as before
			t.Fatalf("default: %+v", a)
		}
	})
	t.Run("no vendor VBIOS value: the owner value is the VBIOS value, as before", func(t *testing.T) {
		r, _ := supplementSetup(t)
		delete(r.Values, vid)
		for b, d := range g.Measurements {
			if _, inD := r.Values[refvals.VendorPrefix+g.DriverRimID][b]; !inD && strings.Trim(d, "0") != "" {
				r.Values[oid][b] = []string{d}
			}
		}
		for _, o := range []refvals.Options{{}, on} {
			a := r.AppraiseGPUWith(g, o)
			if !a.Pass || a.Endorser != "owner" || a.Supplement != "" || a.Coverage() != refvals.CoverageFull {
				t.Fatalf("%+v: %+v", o, a)
			}
		}
	})
	t.Run("owner driver values stay unused", func(t *testing.T) {
		r, _ := supplementSetup(t)
		r.Values[refvals.OwnerPrefix+g.DriverRimID] = refvals.Value{1: []string{other}}
		if a := r.AppraiseGPUWith(g, on); !a.Pass || a.Supplement != oid {
			t.Fatalf("%+v", a)
		}
	})
}

// TestSupplementMinSVN: the vendor values' min-SVN records still apply with a supplement, and the owner value's own
// records add floors.
func TestSupplementMinSVN(t *testing.T) {
	g := testrefs.Facts(t, testrefs.H100A580) // legacy opaque data: no min-SVN field, so any record fails
	on := refvals.Options{OwnerSupplement: true}
	rec := []refvals.MinSVNRecord{{TypeID: 37, Name: "FSP_UCODE_MIN_SVN", MinSVN: 1}}
	r, oid := supplementSetup(t)
	r.MinSVN[refvals.VendorPrefix+g.VbiosRimID] = rec
	if a := r.AppraiseGPUWith(g, on); a.Pass || !strings.Contains(a.Reason, refvals.VendorPrefix+g.VbiosRimID) {
		t.Fatalf("vendor record with a supplement: %+v", a)
	}
	r, _ = supplementSetup(t)
	r.MinSVN[oid] = rec
	if a := r.AppraiseGPUWith(g, on); a.Pass || !strings.Contains(a.Reason, oid) || len(a.MinSVN) != 1 {
		t.Fatalf("owner supplement record: %+v", a)
	}
	if a := r.AppraiseGPU(g); !a.Pass { // by default the owner value and its record are unused, as before
		t.Fatalf("default: %+v", a)
	}
}
