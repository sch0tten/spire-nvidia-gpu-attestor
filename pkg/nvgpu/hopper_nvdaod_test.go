package nvgpu

import (
	"bytes"
	"testing"
)

// The third H100 (testdata/fixtures/gpu/h100-595112-c01: GCP TDX VM, 2026-12-28), driver 595.112.07: the first real
// Hopper report in NVIDIA's NVDAOD layout, and with gpu/g4-se-drv620-c01 one of two real NVDAOD reports in the
// fixture set.
const h100NVDAOD = "h100-595112-c01"

// TestH100DriverDecidesTheOpaqueLayout: on Hopper as on Blackwell (TestG4DriverDecidesTheOpaqueLayout) the layout
// follows the driver. H100s with one VBIOS report legacy opaque data with no field 37 under drivers 580.178.04 and
// 595.91.07, and NVDAOD 2.0 with field 37 as a min-SVN field of SVN 4 under 595.112.07: on the 595 branch the change
// falls between those two releases. (Three cards, one per driver: unlike the G4 test, no card was seen under two.)
func TestH100DriverDecidesTheOpaqueLayout(t *testing.T) {
	cn, vn := h100(t, h100NVDAOD)
	rn, err := vn.Verify(cn.ev, cn.nonce)
	if err != nil {
		t.Fatalf("595.112.07 capture: %v", err)
	}
	got := map[string]string{"arch": rn.Arch, "chip": rn.ChipInfo, "driver": rn.DriverVersion, "driver rim": rn.DriverRimID,
		"vbios": rn.VbiosVersion, "vbios rim": rn.VbiosRimID, "device": rn.DeviceID}
	want := map[string]string{"arch": "hopper", "chip": "GH100", "driver": "595.112.07", "driver rim": "NV_GPU_DRIVER_GH100_595.112.07",
		"vbios": "96.00.db.00.02", "vbios rim": "NV_GPU_VBIOS_G520_0200_885_9600DB0002", "device": "411BD76F072D8A0922"}
	for k := range want {
		if got[k] != want[k] {
			t.Errorf("%s = %q, want %q", k, got[k], want[k])
		}
	}
	if f := rn.OpaqueFormat; !f.NVDAOD || f.Major != 2 || f.Minor != 0 || rn.OpaqueVersion != 2 {
		t.Errorf("595.112.07: opaque %s version %d, want NVDAOD 2.0 version 2", rn.OpaqueFormat, rn.OpaqueVersion)
	}
	f, ok := rn.Opaque[37]
	if !ok || f.ValueType != MinSVNValueType || !bytes.Equal(f.Value, []byte{4, 0}) {
		t.Errorf("595.112.07: field 37 = %+v (present %v), want value type %#x, SVN 4 (04 00)", f, ok, MinSVNValueType)
	}
	for typ, f := range rn.Opaque {
		if f.ValueType == 0 {
			t.Errorf("595.112.07: field %d has no value type in an NVDAOD report", typ)
		}
	}
	// the chip still comes from the device identity certificate: an NVDAOD Hopper report has no chip-info field either
	p, err := parse(cn.ev.Report)
	if err != nil {
		t.Fatal(err)
	}
	if _, has := p.opaque[opChipInfo]; has {
		t.Error("the NVDAOD H100 report carries a chip-info field: the Hopper path is not exercised")
	}

	for _, legacy := range []string{"h100-580-c01", "h100-595-c01"} {
		cl, vl := h100(t, legacy)
		rl, err := vl.Verify(cl.ev, cl.nonce)
		if err != nil {
			t.Fatalf("%s: %v", legacy, err)
		}
		if rl.OpaqueFormat.NVDAOD || rl.OpaqueVersion != 1 {
			t.Errorf("%s: opaque %s version %d, want legacy version 1", legacy, rl.OpaqueFormat, rl.OpaqueVersion)
		}
		if _, ok := rl.Opaque[37]; ok {
			t.Errorf("%s: field 37 present in a legacy report", legacy)
		}
		if rl.VbiosRimID != rn.VbiosRimID || rl.DeviceID == rn.DeviceID {
			t.Errorf("%s: VBIOS RIM %s, device %s: want the VBIOS of the third card on another card", legacy, rl.VbiosRimID, rl.DeviceID)
		}
		// every legacy field is still there under the new layout, except the version field the header replaces
		for typ := range rl.Opaque {
			if _, ok := rn.Opaque[typ]; !ok && typ != 34 {
				t.Errorf("595.112.07: field %d of the legacy report of %s is missing", typ, legacy)
			}
		}
	}
}

// TestH100NVDAODRefusals: the real NVDAOD H100 report under the checks the legacy H100 captures are put through:
// another nonce, another card's chain, and one changed byte anywhere signed.
func TestH100NVDAODRefusals(t *testing.T) {
	c, v := h100(t, h100NVDAOD)
	if _, err := v.Verify(c.ev, bytes.Repeat([]byte{0x42}, len(c.nonce))); err == nil {
		t.Error("verified for another nonce")
	}
	other, _ := h100(t, "h100-595-c01")
	if _, err := v.Verify(Evidence{Report: c.ev.Report, CertChain: other.ev.CertChain}, c.nonce); err == nil {
		t.Error("verified under another H100's certificate chain")
	}
	p, err := parse(c.ev.Report)
	if err != nil {
		t.Fatal(err)
	}
	signed := len(c.ev.Report) - len(p.sig)
	for _, off := range []int{4, 40, signed / 2, signed - 1} {
		raw := bytes.Clone(c.ev.Report)
		raw[off] ^= 0x01
		if _, err := v.Verify(Evidence{Report: raw, CertChain: c.ev.CertChain}, c.nonce); err == nil {
			t.Errorf("verified with byte %d of %d signed bytes changed", off, signed)
		}
	}
}
