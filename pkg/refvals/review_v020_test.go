package refvals_test

// v0.2.0 review, L1 and L2 (docs/REVIEWS.md): the reviewer's proofs turned into regressions.

import (
	"strings"
	"testing"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/refvals"
)

var rv1, rv2 = strings.Repeat("11", 48), strings.Repeat("22", 48)

func reviewGPU() *nvgpu.Result {
	return &nvgpu.Result{
		Measurements: map[int]string{1: rv1, 2: rv2}, VbiosRimID: "V", DriverRimID: "D", DriverVersion: "620",
		OpaqueFormat: nvgpu.OpaqueFormat{NVDAOD: true, Major: 2},
		Opaque: map[uint16]nvgpu.OpaqueField{
			37: {ValueType: nvgpu.MinSVNValueType, Value: []byte{3, 0}},
			38: {ValueType: nvgpu.MinSVNValueType, Value: []byte{9, 0}},
		},
	}
}

// L1: an owner supplement record may not reuse the name of NVIDIA's record for another field (the gpu:svn selector
// is keyed by name). The same name on the same field is allowed: it raises NVIDIA's floor.
func TestREVIEW_L1_SupplementRecordNameReuse(t *testing.T) {
	refs := func(owner refvals.MinSVNRecord) refvals.Refs {
		return refvals.Refs{
			Values: refvals.Store{"nvidia/rim/V": {1: {rv1}}, "nvidia/rim/D": {2: {rv2}}, "owner/nvidia/rim/V": {1: {rv1}}},
			MinSVN: refvals.MinSVNs{
				"nvidia/rim/V":       {{TypeID: 37, Name: "FSP_UCODE_MIN_SVN", MinSVN: 3, IncludeInResult: true}},
				"owner/nvidia/rim/V": {owner},
			},
		}
	}
	o := refvals.Options{OwnerSupplement: true}
	a := refs(refvals.MinSVNRecord{TypeID: 38, Name: "FSP_UCODE_MIN_SVN", IncludeInResult: true}).AppraiseGPUWith(reviewGPU(), o)
	if a.Pass || !strings.Contains(a.Reason, "names field 38 FSP_UCODE_MIN_SVN, which NVIDIA's values use for field 37") {
		t.Errorf("name reused on another field: pass %v, %q", a.Pass, a.Reason)
	}
	if a := refs(refvals.MinSVNRecord{TypeID: 37, Name: "FSP_UCODE_MIN_SVN", MinSVN: 3}).AppraiseGPUWith(reviewGPU(), o); !a.Pass {
		t.Errorf("same field and name, same floor: %q", a.Reason)
	}
	if a := refs(refvals.MinSVNRecord{TypeID: 37, Name: "FSP_UCODE_MIN_SVN", MinSVN: 4}).AppraiseGPUWith(reviewGPU(), o); a.Pass {
		t.Error("an owner floor above the runtime value passed")
	}
	if a := refs(refvals.MinSVNRecord{TypeID: 38, Name: "OWNER_FIELD_38", MinSVN: 9}).AppraiseGPUWith(reviewGPU(), o); !a.Pass {
		t.Errorf("an owner record with its own name: %q", a.Reason)
	}
}

// L2: a value with min-SVN records and no block is refused when the file is read (it would be unusable, and its
// floors dropped without a word as the owner value took over).
func TestREVIEW_L2_RecordsWithoutBlocksRefused(t *testing.T) {
	raw := []byte(`{"nvidia/rim/V": {"min_svn": [{"type_id": 37, "name": "FSP_UCODE_MIN_SVN", "min_svn": 99}]},
		"nvidia/rim/D": {"2": ["` + rv2 + `"]}, "owner/nvidia/rim/V": {"1": ["` + rv1 + `"]}}`)
	if _, err := refvals.ParseRefs(raw); err == nil || !strings.Contains(err.Error(), "records but no measurement block") {
		t.Errorf("ParseRefs: %v", err)
	}
}
