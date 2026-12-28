package nvgpu

// v0.3.0 pre-release review (docs/REVIEWS.md), finding V2: the shape of a GPU certificate chain. The device
// identity certificate is a CA certificate without a path length, so a card's key can issue CA certificates of its
// own; the verifier must accept a device certificate directly above the leaf only. The end-to-end cases (a chosen
// device identity, one card counted twice, an OCSP status signed by the card) are in pkg/gpuattest.

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/bttest"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
)

// What the rule relies on, on every real chain of the fixtures (Blackwell and Hopper, lab and cloud): exactly one
// certificate above the leaf carries a subject serial number, it is the leaf's issuer, it is a CA certificate
// without a path length, and its serial number is the device identity in upper-case hex.
func TestREVIEW030_V2_RealChainsNameOneDeviceDirectlyAboveTheLeaf(t *testing.T) {
	hexID := regexp.MustCompile(`^[0-9A-F]{18}$`)
	n := 0
	for _, g := range fixtures.Groups(t, "gpu-capture") {
		_, pem, _ := fixtures.GPU(t, strings.TrimPrefix(g.Dir, "gpu/"))
		v, err := NewVerifier()
		if err != nil {
			t.Fatal(err)
		}
		v.Clock = func() time.Time { return g.Time(t) }
		chain, err := v.VerifiedChain(pem)
		if err != nil {
			t.Errorf("%s: %v", g.Dir, err)
			continue
		}
		n++
		dev := chain[1]
		if !hexID.MatchString(dev.Subject.SerialNumber) {
			t.Errorf("%s: device identity %q is not 18 upper-case hex digits", g.Dir, dev.Subject.SerialNumber)
		}
		if !dev.IsCA || dev.MaxPathLen != -1 || dev.MaxPathLenZero {
			t.Errorf("%s: the device identity certificate: CA %v, path length %d (the rule exists because it is an "+
				"unconstrained CA; if NVIDIA constrains it, say so in DESIGN §1)", g.Dir, dev.IsCA, dev.MaxPathLen)
		}
		for i, c := range chain[2:] {
			if c.Subject.SerialNumber != "" {
				t.Errorf("%s: certificate %d (%q) carries the subject serial number %q", g.Dir, i+2, c.Subject.CommonName, c.Subject.SerialNumber)
			}
		}
	}
	if n < 6 {
		t.Fatalf("%d real chains checked", n)
	}
}

// A chain that runs through a device certificate anywhere but directly above the leaf is refused, however deep, and
// so is a device identity that is not a plain identifier.
func TestREVIEW030_V2_ChainShape(t *testing.T) {
	ca := bttest.NewCA(t)
	dev := ca.NewDevice(t, "0C5B0001")
	v := &Verifier{Roots: ca.Pool(), Clock: btClock}
	valid := func(c *x509.Certificate) *x509.Certificate {
		c.NotBefore, c.NotAfter = btClock().Add(-time.Hour), btClock().Add(24*time.Hour)
		return c
	}
	subCA := func(name pkix.Name, issuer *x509.Certificate, key bttest.Responder) bttest.Responder {
		return ca.IssuedBy(t, valid(&x509.Certificate{Subject: name, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}), issuer, key.Key)
	}
	leafUnder := func(issuer bttest.Responder) *x509.Certificate {
		return ca.IssuedBy(t, valid(&x509.Certificate{Subject: pkix.Name{SerialNumber: "LEAF", CommonName: "BT GSP FMC LF"},
			KeyUsage: x509.KeyUsageDigitalSignature}), issuer.Cert, issuer.Key).Cert
	}
	device := bttest.Responder{Cert: dev.Brom, Key: dev.BromKey()}

	// the card's own chain
	chain, err := v.VerifiedChain(bttest.PEM(leafUnder(device), dev.Brom, ca.Prov, ca.Identity, ca.Root))
	if err != nil || len(chain) != 5 || chain[1].Subject.SerialNumber != "0C5B0001" {
		t.Fatalf("the card's own chain: %v", err)
	}

	own := subCA(pkix.Name{SerialNumber: "AAAA0001", CommonName: "GB20X A01 GSP BROM"}, dev.Brom, device)
	unnamed := subCA(pkix.Name{CommonName: "no serial number"}, dev.Brom, device)
	deeper := subCA(pkix.Name{SerialNumber: "AAAA0002", CommonName: "GB20X A01 GSP BROM"}, unnamed.Cert, unnamed)
	const want = "above the device identity certificate names a device"
	for name, tc := range map[string]struct {
		pem  []byte
		want string
	}{
		"a CA of the card's own that names another device": {bttest.PEM(leafUnder(own), own.Cert, dev.Brom, ca.Prov, ca.Identity, ca.Root), want},
		"two levels below the card":                        {bttest.PEM(leafUnder(deeper), deeper.Cert, unnamed.Cert, dev.Brom, ca.Prov, ca.Identity, ca.Root), want},
		"a CA of the card's own without a serial number":   {bttest.PEM(leafUnder(unnamed), unnamed.Cert, dev.Brom, ca.Prov, ca.Identity, ca.Root), "no device identity certificate with a serial number"},
	} {
		got, err := v.VerifiedChain(tc.pem)
		if err == nil {
			t.Errorf("%s: accepted, device identity %q", name, got[1].Subject.SerialNumber)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: refused for another reason: %v", name, err)
		}
	}

	// the device identity becomes a selector value and part of agent IDs
	for _, id := range []string{"0C5B 0001", "0C5B0001:gpu:ocsp:good", "0C5B0001\nlevel=info", strings.Repeat("A", 65), "a/b"} {
		d := ca.NewDevice(t, id)
		_, err := v.VerifiedChain(bttest.PEM(d.Leaf(t, "LEAF"), d.Brom, ca.Prov, ca.Identity, ca.Root))
		if err == nil || !strings.Contains(err.Error(), "device identity") {
			t.Errorf("device identity %q: %v", id, err)
		}
	}
}
