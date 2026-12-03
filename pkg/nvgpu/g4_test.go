package nvgpu

import (
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
)

// The GCP G4 captures (testdata/fixtures/gpu/g4-se-*: an RTX PRO 6000 Blackwell Server Edition in a g4-standard-48
// Confidential VM, driver 595.91.07, 2026-12-02), before and after the GPU ready state was set.
const (
	g4NotReady = "g4-se-c01"
	g4Ready    = "g4-se-ready-c01"
)

func g4(t *testing.T, name string) (capture, *Verifier) {
	t.Helper()
	v := verifier(t)
	at := fixtures.GroupOf(t, "gpu/"+name).Time(t)
	v.Clock = func() time.Time { return at }
	return load(t, name), v
}

// TestG4CapturesVerify: both real G4 reports verify against the pinned NVIDIA root at their capture time and give the
// Server Edition's RIM ids for VBIOS 98.02.C4.00.02 and driver 595.91.07, and the card's device identity.
func TestG4CapturesVerify(t *testing.T) {
	for _, name := range []string{g4NotReady, g4Ready} {
		t.Run(name, func(t *testing.T) {
			c, v := g4(t, name)
			r, err := v.Verify(c.ev, c.nonce)
			if err != nil {
				t.Fatalf("verify: %v", err)
			}
			got := map[string]string{"arch": r.Arch, "chip": r.ChipInfo, "driver": r.DriverVersion, "driver rim": r.DriverRimID,
				"vbios": r.VbiosVersion, "vbios rim": r.VbiosRimID, "device": r.DeviceID}
			want := map[string]string{"arch": "blackwell", "chip": "GB202", "driver": "595.91.07",
				"driver rim": "NV_GPU_CC_DRIVER_GB202_595.91.07", "vbios": "98.02.c4.00.02",
				"vbios rim": "NV_GPU_VBIOS_G153_0210_895_9802C40002", "device": "41C0812A3EF72B6F5F"}
			for k := range want {
				if got[k] != want[k] {
					t.Errorf("%s = %q, want %q", k, got[k], want[k])
				}
			}
		})
	}
}

// TestG4ReadyStateDoesNotChangeEvidence: on Blackwell, as on the H100, setting the GPU ready state changes neither
// the measurements nor any signed opaque field; only the nonce (and so the signature) differs.
func TestG4ReadyStateDoesNotChangeEvidence(t *testing.T) {
	a, va := g4(t, g4NotReady)
	b, vb := g4(t, g4Ready)
	ra, err := va.Verify(a.ev, a.nonce)
	if err != nil {
		t.Fatal(err)
	}
	rb, err := vb.Verify(b.ev, b.nonce)
	if err != nil {
		t.Fatal(err)
	}
	if len(ra.Measurements) == 0 || !maps.Equal(ra.Measurements, rb.Measurements) {
		t.Errorf("measurements differ between the not-ready and the ready capture")
	}
	pa, err := parse(a.ev.Report)
	if err != nil {
		t.Fatal(err)
	}
	pb, err := parse(b.ev.Report)
	if err != nil {
		t.Fatal(err)
	}
	if len(pa.opaque) < 15 || !maps.EqualFunc(pa.opaque, pb.opaque, slices.Equal) {
		t.Errorf("signed opaque data differs (%d / %d fields)", len(pa.opaque), len(pb.opaque))
	}
	if slices.Equal(a.nonce, b.nonce) {
		t.Error("both captures answer the same nonce: not two collections")
	}
}

// TestG4LegacyOpaqueFormatNoField37: the G4 report (driver 595.91.07) uses the legacy opaque-data layout, version 1
// (field 34), every field without a value type, and has no field 37, the field NVIDIA's VBIOS RIM for this VBIOS
// sets a minimum SVN for (pkg/refvals appraises that; docs/DESIGN.md §13).
func TestG4LegacyOpaqueFormatNoField37(t *testing.T) {
	for _, name := range []string{g4NotReady, g4Ready} {
		c, v := g4(t, name)
		r, err := v.Verify(c.ev, c.nonce)
		if err != nil {
			t.Fatal(err)
		}
		if r.OpaqueFormat.NVDAOD || r.OpaqueFormat.String() != "legacy" || r.OpaqueVersion != 1 {
			t.Errorf("%s: format %s version %d, want legacy version 1", name, r.OpaqueFormat, r.OpaqueVersion)
		}
		if _, has := r.Opaque[37]; has {
			t.Errorf("%s: report has a field 37", name)
		}
		for typ, f := range r.Opaque {
			if f.ValueType != 0 {
				t.Errorf("%s: field %d has value type %#x in the legacy layout", name, typ, f.ValueType)
			}
		}
		if len(r.Opaque) != 17 {
			t.Errorf("%s: %d opaque fields, want 17", name, len(r.Opaque))
		}
	}
}
