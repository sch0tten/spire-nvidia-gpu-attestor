package nvgpu

import (
	"bytes"
	"testing"
)

// The second GCP G4 card (testdata/fixtures/gpu/g4-se-drv*: VBIOS 98.02.AF.00.0D), captured in one VM, before and after
// replacing driver 595.91.07 with 620.70.10 (2026-12-02). The first REAL NVDAOD report of the fixture set; the second,
// from an H100, is in hopper_nvdaod_test.go.
const (
	g4Drv595 = "g4-se-drv595-c01"
	g4Drv620 = "g4-se-drv620-c01"
)

// TestG4DriverDecidesTheOpaqueLayout: the same card (same device identity, same VBIOS) reports its opaque data in the
// legacy layout with no field 37 under driver 595.91.07, and in NVIDIA's NVDAOD layout (header 2.0, a value type on
// every field) with field 37 as a min-SVN field of SVN 3 under driver 620.70.10. The layout, and with it whether
// NVIDIA's min-SVN records can be met, is a property of the driver, not of the card.
func TestG4DriverDecidesTheOpaqueLayout(t *testing.T) {
	co, vo := g4(t, g4Drv595)
	cn, vn := g4(t, g4Drv620)
	ro, err := vo.Verify(co.ev, co.nonce)
	if err != nil {
		t.Fatalf("595 capture: %v", err)
	}
	rn, err := vn.Verify(cn.ev, cn.nonce)
	if err != nil {
		t.Fatalf("620 capture: %v", err)
	}
	const device, vbios = "41699D38F518EB60AB", "98.02.af.00.0d"
	for _, r := range []*Result{ro, rn} {
		if r.DeviceID != device || r.VbiosVersion != vbios || r.VbiosRimID != "NV_GPU_VBIOS_G153_0210_895_9802AF000D" {
			t.Errorf("%s: device %s, VBIOS %s (%s); want %s, %s", r.DriverVersion, r.DeviceID, r.VbiosVersion, r.VbiosRimID, device, vbios)
		}
	}
	if ro.DriverRimID != "NV_GPU_CC_DRIVER_GB202_595.91.07" || rn.DriverRimID != "NV_GPU_CC_DRIVER_GB202_620.70.10" {
		t.Errorf("driver RIM ids %s, %s", ro.DriverRimID, rn.DriverRimID)
	}

	if ro.OpaqueFormat.NVDAOD || ro.OpaqueVersion != 1 {
		t.Errorf("595: opaque %s version %d, want legacy version 1", ro.OpaqueFormat, ro.OpaqueVersion)
	}
	if _, ok := ro.Opaque[37]; ok {
		t.Error("595: field 37 present in a legacy report")
	}

	if f := rn.OpaqueFormat; !f.NVDAOD || f.Major != 2 || f.Minor != 0 || rn.OpaqueVersion != 2 {
		t.Errorf("620: opaque %s version %d, want NVDAOD 2.0 version 2", rn.OpaqueFormat, rn.OpaqueVersion)
	}
	f, ok := rn.Opaque[37]
	if !ok || f.ValueType != MinSVNValueType || !bytes.Equal(f.Value, []byte{3, 0}) {
		t.Errorf("620: field 37 = %+v (present %v), want value type %#x, SVN 3 (03 00)", f, ok, MinSVNValueType)
	}
	for typ, f := range rn.Opaque {
		if f.ValueType == 0 {
			t.Errorf("620: field %d has no value type in an NVDAOD report", typ)
		}
	}
	// every legacy field is still there under the new layout, except the version field the header replaces
	for typ := range ro.Opaque {
		if _, ok := rn.Opaque[typ]; !ok && typ != 34 {
			t.Errorf("620: field %d of the legacy report is missing", typ)
		}
	}
}
