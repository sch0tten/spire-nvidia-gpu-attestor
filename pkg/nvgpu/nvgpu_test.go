package nvgpu

import (
	"bytes"
	"strings"
	"testing"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
)

// Fixtures are real captures from the author's lab boards (testdata/fixtures, provenance in its manifest.json).

type capture struct {
	ev    Evidence
	nonce []byte
}

func load(t testing.TB, name string) capture {
	t.Helper()
	rep, chain, n := fixtures.GPU(t, name)
	return capture{Evidence{Report: rep, CertChain: chain}, n}
}

func verifier(t testing.TB) *Verifier {
	t.Helper()
	v, err := NewVerifier()
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestServerEditionVerifies(t *testing.T) {
	c := load(t, "se-c01")
	r, err := verifier(t).Verify(c.ev, c.nonce)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	want := map[string]string{
		"arch": "blackwell", "vbios rim": "NV_GPU_VBIOS_G153_0210_895_98028D0001",
		"driver rim": "NV_GPU_CC_DRIVER_GB202_615.71.09", "vbios": "98.02.8d.00.01",
	}
	got := map[string]string{"arch": r.Arch, "vbios rim": r.VbiosRimID, "driver rim": r.DriverRimID, "vbios": r.VbiosVersion}
	for k := range want {
		if got[k] != want[k] {
			t.Errorf("%s = %q, want %q", k, got[k], want[k])
		}
	}
}

func TestMaxQVerifies(t *testing.T) {
	for _, name := range []string{"maxq-c01", "maxq-xeon-c09"} {
		c := load(t, name)
		r, err := verifier(t).Verify(c.ev, c.nonce)
		if err != nil {
			t.Fatalf("%s: verify: %v", name, err)
		}
		if r.VbiosRimID != "NV_GPU_VBIOS_G153_0520_865_98026A0003" || r.Arch != "blackwell" {
			t.Errorf("%s: got %s / %s", name, r.VbiosRimID, r.Arch)
		}
	}
}

func TestNonceOffByOneBit(t *testing.T) {
	c := load(t, "se-c01")
	n := bytes.Clone(c.nonce)
	n[0] ^= 1
	if _, err := verifier(t).Verify(c.ev, n); err == nil || !strings.Contains(err.Error(), "nonce") {
		t.Fatalf("want nonce error, got %v", err)
	}
}

func TestFlippedBitInSignedRegion(t *testing.T) {
	c := load(t, "se-c01")
	rep := bytes.Clone(c.ev.Report)
	rep[requestLen+8+10] ^= 0x01 // inside the first measurement block
	ev := c.ev
	ev.Report = rep
	if _, err := verifier(t).Verify(ev, c.nonce); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("want signature error, got %v", err)
	}
}

func TestChainWithoutLeaf(t *testing.T) {
	c := load(t, "se-c01")
	// drop the first PEM block (the leaf): the next certificate becomes "leaf" and cannot have signed the report
	s := string(c.ev.CertChain)
	i := strings.Index(s, "-----END CERTIFICATE-----")
	ev := c.ev
	ev.CertChain = []byte(strings.TrimLeft(s[i+len("-----END CERTIFICATE-----"):], "\r\n"))
	if _, err := verifier(t).Verify(ev, c.nonce); err == nil {
		t.Fatal("verify passed with the leaf removed")
	}
}

func TestOtherCardsChain(t *testing.T) {
	se, mq := load(t, "se-c01"), load(t, "maxq-c01")
	ev := se.ev
	ev.CertChain = mq.ev.CertChain // genuine NVIDIA chain, but not the one whose key signed this report
	if _, err := verifier(t).Verify(ev, se.nonce); err == nil {
		t.Fatal("verify passed with another card's certificate chain")
	}
}

func TestUntrustedRoot(t *testing.T) {
	c := load(t, "se-c01")
	v := verifier(t)
	v.Roots = nil // system roots: must not anchor an NVIDIA device chain
	if _, err := v.Verify(c.ev, c.nonce); err == nil {
		t.Fatal("verify passed without the pinned NVIDIA root")
	}
}
