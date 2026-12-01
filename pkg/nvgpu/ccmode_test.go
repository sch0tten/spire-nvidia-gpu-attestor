package nvgpu

import (
	"encoding/json"
	"maps"
	"slices"
	"testing"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
)

// TestCCModeOpaqueDataIdentical: the Max-Q's reports with GPU CC mode on and in devtools mode (testdata/fixtures/
// cc-mode, same card, firmware and guest) carry byte-identical signed opaque data, every field included
// (sys_enable_status, feature_flag, cpr_info, fwid, ...): none of them tells the modes apart. Only measurement blocks
// 13, 16, 49, 50 and 54 differ. (The full verification of both is in internal/server's TestCCMode* tests.)
func TestCCModeOpaqueDataIdentical(t *testing.T) {
	report := func(dir string) *parsed {
		t.Helper()
		var ev struct {
			GPUs []Evidence `json:"gpus"`
		}
		if err := json.Unmarshal(fixtures.Read(t, dir, "evidence.json"), &ev); err != nil || len(ev.GPUs) != 1 {
			t.Fatalf("%s: %v (%d GPUs)", dir, err, len(ev.GPUs))
		}
		p, err := parse(ev.GPUs[0].Report)
		if err != nil {
			t.Fatalf("%s: %v", dir, err)
		}
		return p
	}
	on, dt := report("cc-mode/maxq-on-01"), report("cc-mode/maxq-devtools-01")
	if len(on.opaque) < 15 || !maps.EqualFunc(on.opaque, dt.opaque, slices.Equal) {
		t.Errorf("opaque data differs (%d / %d fields)", len(on.opaque), len(dt.opaque))
	}
	for typ, want := range map[uint16][]byte{33: {0x07, 0x00}, 36: {0x00, 0x00}, 13: {0, 0, 0, 0}} {
		if !slices.Equal(on.opaque[typ], want) {
			t.Errorf("opaque type %d = %x, want %x", typ, on.opaque[typ], want)
		}
	}
	var diff []int
	for idx := range on.measurements {
		if on.measurements[idx] != dt.measurements[idx] {
			diff = append(diff, idx)
		}
	}
	slices.Sort(diff)
	if !slices.Equal(diff, []int{13, 16, 49, 50, 54}) {
		t.Errorf("blocks that differ: %v", diff)
	}
}
