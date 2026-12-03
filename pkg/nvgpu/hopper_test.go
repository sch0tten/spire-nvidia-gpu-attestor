package nvgpu

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
)

// Hopper reports carry no chip-info opaque field; the chip comes from the device identity certificate's common name.
// Only GH100 is accepted that way (live H100 SXM5, driver 595.91.07, GCP a3-highgpu-1g TDX, 2026-12-02).
func TestHopperChip(t *testing.T) {
	for cn, want := range map[string]string{
		"GH100 A01 GSP BROM": "GH100",
		"GH100":              "GH100",
		"GB202 A01 GSP BROM": "",
		"GH1000 A01":         "",
		" ":                  "",
		"":                   "",
	} {
		if got := hopperChip(cn); got != want {
			t.Errorf("hopperChip(%q) = %q, want %q", cn, got, want)
		}
	}
}

// h100 loads a real H100 capture (testdata/fixtures/gpu/h100-*: GCP TDX VMs, 2026-12-02, ready state not set) and a
// verifier whose clock is the capture time.
func h100(t *testing.T, name string) (capture, *Verifier) {
	t.Helper()
	v := verifier(t)
	at := fixtures.GroupOf(t, "gpu/"+name).Time(t)
	v.Clock = func() time.Time { return at }
	return load(t, name), v
}

// TestH100CapturesVerify: both real H100 reports verify (signature, chain to the pinned NVIDIA root, FWID, nonce), have
// no chip-info field, and give the chip, architecture and RIM ids from the device identity certificate and the signed
// opaque data.
func TestH100CapturesVerify(t *testing.T) {
	for _, tc := range []struct{ name, driver, driverRim, device string }{
		{"h100-580-c01", "580.178.04", "NV_GPU_DRIVER_GH100_580.178.04", "41F9275522AB528809"},
		{"h100-595-c01", "595.91.07", "NV_GPU_DRIVER_GH100_595.91.07", "41BEBB54D8CA146D3C"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, v := h100(t, tc.name)
			p, err := parse(c.ev.Report)
			if err != nil {
				t.Fatal(err)
			}
			if _, has := p.opaque[opChipInfo]; has {
				t.Fatal("H100 report carries a chip-info field: the Hopper path is not exercised")
			}
			r, err := v.Verify(c.ev, c.nonce)
			if err != nil {
				t.Fatalf("verify: %v", err)
			}
			got := map[string]string{"arch": r.Arch, "chip": r.ChipInfo, "driver": r.DriverVersion, "driver rim": r.DriverRimID,
				"vbios": r.VbiosVersion, "vbios rim": r.VbiosRimID, "device": r.DeviceID}
			want := map[string]string{"arch": "hopper", "chip": "GH100", "driver": tc.driver, "driver rim": tc.driverRim,
				"vbios": "96.00.db.00.02", "vbios rim": "NV_GPU_VBIOS_G520_0200_885_9600DB0002", "device": tc.device}
			for k := range want {
				if got[k] != want[k] {
					t.Errorf("%s = %q, want %q", k, got[k], want[k])
				}
			}
		})
	}
}

func TestH100WrongNonce(t *testing.T) {
	c, v := h100(t, "h100-580-c01")
	n := bytes.Clone(c.nonce)
	n[len(n)-1] ^= 1
	if _, err := v.Verify(c.ev, n); err == nil || !strings.Contains(err.Error(), "nonce does not match") {
		t.Fatalf("want nonce error, got %v", err)
	}
	other, _ := h100(t, "h100-595-c01")
	if _, err := v.Verify(c.ev, other.nonce); err == nil || !strings.Contains(err.Error(), "nonce does not match") {
		t.Fatalf("other capture's nonce: want nonce error, got %v", err)
	}
}

// TestH100FlippedByte: one byte changed anywhere signed (request nonce, a measurement, the opaque data) breaks the
// signature; so does one byte of the signature itself.
func TestH100FlippedByte(t *testing.T) {
	c, v := h100(t, "h100-595-c01")
	n := len(c.ev.Report)
	for name, off := range map[string]int{
		"request nonce":     4,
		"measurement block": requestLen + 8 + 10,
		"opaque data":       n - signatureLen - 5,
		"signature":         n - 1,
	} {
		t.Run(name, func(t *testing.T) {
			ev := c.ev
			ev.Report = bytes.Clone(c.ev.Report)
			ev.Report[off] ^= 0x01
			if _, err := v.Verify(ev, c.nonce); err == nil || !strings.Contains(err.Error(), "signature") {
				t.Fatalf("want signature error, got %v", err)
			}
		})
	}
}

// TestH100OtherCardsChain: two genuine H100 chains, but each report verifies only under its own card's chain.
func TestH100OtherCardsChain(t *testing.T) {
	a, v := h100(t, "h100-580-c01")
	b, _ := h100(t, "h100-595-c01")
	ev := a.ev
	ev.CertChain = b.ev.CertChain
	if _, err := v.Verify(ev, a.nonce); err == nil {
		t.Fatal("verify passed with another H100's certificate chain")
	}
}
