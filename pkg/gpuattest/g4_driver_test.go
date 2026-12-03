package gpuattest

import (
	"slices"
	"strings"
	"testing"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/testrefs"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
)

// TestG4_DriverUpgradeMeetsMinSVN: the second G4 card, one boot, two drivers (testrefs.G4Drv595Capture,
// testrefs.G4Drv620Capture), under SYNTHETIC values made like NVIDIA's (the capture's digests and RIM ids) with a
// min-SVN record for field 37 at floor 3, the floor NVIDIA's RIM for VBIOS 98.02.C4.00.02 sets (the value, not RIM
// content: no NVIDIA RIM is in this repository).
//   - driver 620.70.10 (real NVDAOD report, field 37 = 3) passes, with the gpu:svn selector the record asks for;
//   - a floor of 4 refuses it, naming the runtime value;
//   - driver 595.91.07 on the same card is refused: legacy layout, no field 37;
//   - the VBIOS measurements are the same under both drivers: the driver changed the report's layout, not the card.
func TestG4_DriverUpgradeMeetsMinSVN(t *testing.T) {
	appraise := func(name string, vbiosExtra []string) (*Result, error) {
		a, ev, n := g4Appraiser(t, testrefs.CaptureRefs(t, name, vbiosExtra, nil), name)
		return a.Appraise([]nvgpu.Evidence{ev}, func(int) []byte { return n })
	}
	for _, name := range []string{testrefs.G4Drv595Capture, testrefs.G4Drv620Capture} {
		if _, err := appraise(name, nil); err != nil {
			t.Errorf("%s without a min-SVN record: %v", name, err)
		}
	}

	r, err := appraise(testrefs.G4Drv620Capture, fsp("3", "True"))
	if err != nil {
		t.Fatalf("620, floor 3: %v", err)
	}
	if want := "gpu:svn:" + fspName + ":3"; !slices.Contains(r.Selectors, want) {
		t.Errorf("620, floor 3: selector %s missing from %v", want, r.Selectors)
	}
	if m := r.GPUs[0].Appraisal.MinSVN; len(m) != 1 || !m[0].Pass || m[0].SVN != 3 {
		t.Errorf("620, floor 3: min-SVN results %+v", m)
	}

	if _, err := appraise(testrefs.G4Drv620Capture, fsp("4", "True")); err == nil ||
		!strings.Contains(err.Error(), "requires SVN >= 4: field 37 = 3, below the minimum 4") {
		t.Errorf("620, floor 4: %v", err)
	}

	if _, err := appraise(testrefs.G4Drv595Capture, fsp("3", "True")); err == nil ||
		!strings.Contains(err.Error(), "uses the legacy opaque-data layout") || !strings.Contains(err.Error(), "595.91.07 does not emit it") {
		t.Errorf("595, floor 3: %v", err)
	}

	o, n := testrefs.Facts(t, testrefs.G4Drv595Capture), testrefs.Facts(t, testrefs.G4Drv620Capture)
	for _, i := range testrefs.VBIOSBlocks(t) {
		if o.Measurements[i] != n.Measurements[i] {
			t.Errorf("VBIOS block %d differs between the two drivers", i)
		}
	}
	changed := 0
	for i, d := range o.Measurements {
		if n.Measurements[i] != d {
			changed++
		}
	}
	if changed == 0 {
		t.Error("no measurement changed with the driver: not two drivers")
	}
}
