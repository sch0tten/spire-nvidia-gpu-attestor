package gpuattest

// Independent re-check before publication (2026-12-01): variants of battle-test F2 (uncovered measured blocks) on
// signed-but-hostile reports (synthetic device PKI, trusted only inside the test). Convention as in
// internal/server/recheck_test.go.

import (
	"bytes"
	"strings"
	"testing"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/bttest"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
)

func rcAdd(idx byte, v []byte) func(r *bttest.Report) {
	return func(r *bttest.Report) {
		r.Blocks = append(r.Blocks, bttest.Block{Index: idx, Spec: r.Blocks[0].Spec, Type: r.Blocks[0].Type, Value: v})
	}
}

// With the full enrolment and the default (refuse), a non-zero block outside every reference value is refused
// wherever it sits and whatever its size, a covered block cannot be blanked, and an all-zero extra block changes
// nothing. INFO inside: a block with an EMPTY value counts as "not measured", like an all-zero one.
func TestRC_UncoveredBlockVariantsRefusedByDefault(t *testing.T) {
	a, ca := synthetic(t)
	d := ca.NewDevice(t, "RC01")
	set := func(idx int, v []byte) func(r *bttest.Report) {
		return func(r *bttest.Report) { r.SetBlock(t, idx, v) }
	}
	for name, tc := range map[string]struct {
		edit func(r *bttest.Report)
		want string // "" = accepted with gpu:coverage:full
	}{
		"control":                           {nil, ""},
		"new block 65, 48 bytes":            {rcAdd(65, bytes.Repeat([]byte{0xEE}, 48)), "[65] are covered by no reference value"},
		"new block 200, one byte":           {rcAdd(200, []byte{1}), "[200] are covered by no reference value"},
		"new block 254":                     {rcAdd(254, bytes.Repeat([]byte{1}, 48)), "[254] are covered by no reference value"},
		"new block 255 (not enrollable)":    {rcAdd(255, bytes.Repeat([]byte{1}, 48)), "[255] are covered by no reference value"},
		"new block 0 (not enrollable)":      {rcAdd(0, bytes.Repeat([]byte{1}, 48)), "[0] are covered by no reference value"},
		"new block 65, last bit only":       {rcAdd(65, append(make([]byte, 47), 1)), "[65] are covered by no reference value"},
		"new block 65, 1 KiB":               {rcAdd(65, bytes.Repeat([]byte{0xAB}, 1024)), "[65] are covered by no reference value"},
		"zero block 40 made non-zero":       {set(40, append(make([]byte, 47), 1)), "[40] are covered by no reference value"},
		"enrolled block 16 blanked":         {set(16, make([]byte, 48)), "mismatch in blocks [16]"},
		"enrolled block 44 emptied":         {set(44, nil), "mismatch in blocks [44]"},
		"new block 65, all zero":            {rcAdd(65, make([]byte, 48)), ""},
		"new block 65, empty value (INFO)":  {rcAdd(65, nil), ""},
		"two new blocks, one zero, one not": {func(r *bttest.Report) { rcAdd(65, make([]byte, 48))(r); rcAdd(66, []byte{9})(r) }, "[66] are covered by no reference value"},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := a.Appraise([]nvgpu.Evidence{clone(t, d, "maxq-c01", tc.edit)}, nonce)
			if tc.want == "" {
				if err != nil || !contains(res.Selectors, "gpu:coverage:full") || contains(res.Selectors, "gpu:coverage:partial") {
					t.Fatalf("want full coverage, got %v %v", res, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

// uncovered_blocks = "report" (AllowUncovered) relaxes ONLY the uncovered blocks: a covered block that differs is
// still refused, the node gets exactly one coverage selector, and one partially covered GPU makes the whole node
// partial (and, by default, refuses the whole node, naming that GPU).
func TestRC_ReportModeRelaxesOnlyUncoveredBlocks(t *testing.T) {
	a, ca := synthetic(t)
	full := clone(t, ca.NewDevice(t, "RC01"), "maxq-c01", nil)
	extra := clone(t, ca.NewDevice(t, "RC02"), "maxq-c01", rcAdd(65, []byte{1}))
	both := clone(t, ca.NewDevice(t, "RC03"), "maxq-c01", func(r *bttest.Report) {
		rcAdd(65, []byte{1})(r)
		r.SetBlock(t, 2, bytes.Repeat([]byte{0xEE}, 48))
	})
	if _, err := a.Appraise([]nvgpu.Evidence{full, extra}, nonce); err == nil || !strings.Contains(err.Error(), "GPU 1") || !strings.Contains(err.Error(), "[65]") {
		t.Fatalf("default with one partially covered GPU: %v", err)
	}
	a.AllowUncovered = true
	res, err := a.Appraise([]nvgpu.Evidence{full, extra}, nonce)
	if err != nil || !contains(res.Selectors, "gpu:coverage:partial") || contains(res.Selectors, "gpu:coverage:full") || !contains(res.Selectors, "gpu:count:2") {
		t.Fatalf("report mode, mixed node: %v %v", res, err)
	}
	if len(res.GPUs[0].Appraisal.Uncovered) != 0 || len(res.GPUs[1].Appraisal.Uncovered) != 1 {
		t.Fatalf("per-GPU uncovered lists: %v %v", res.GPUs[0].Appraisal.Uncovered, res.GPUs[1].Appraisal.Uncovered)
	}
	if _, err := a.Appraise([]nvgpu.Evidence{both}, nonce); err == nil || !strings.Contains(err.Error(), "mismatch in blocks [2]") {
		t.Fatalf("report mode must still refuse a covered block that differs: %v", err)
	}
	res, err = a.Appraise([]nvgpu.Evidence{full}, nonce)
	if err != nil || !contains(res.Selectors, "gpu:coverage:full") || contains(res.Selectors, "gpu:coverage:partial") {
		t.Fatalf("report mode, fully covered node: %v %v", res, err)
	}
}
