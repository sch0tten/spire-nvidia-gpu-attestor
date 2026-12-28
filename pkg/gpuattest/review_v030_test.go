package gpuattest

// v0.3.0 pre-release review (docs/REVIEWS.md), finding V2.
//
// NVIDIA's device identity certificate ("… GSP BROM") is a CA certificate without a path length: the card issues its
// leaf with it at each boot. The verifier took the certificate above the leaf as the device identity certificate.
// Whoever holds one card's device key (before NVIDIA has revoked it) could therefore put a CA certificate of their
// own between the leaf and the real device certificate:
//
//	leaf  <-  own CA (any subject serial number)  <-  real device certificate  <-  NVIDIA's CAs  <-  root
//
// and the server then (1) reported the device identity the attacker chose (gpu:device, allowed_gpu_devices, the
// GPU-only agent ID), (2) counted one card as several, and (3) with gpu_ocsp on, accepted for "the device identity
// certificate" a status the card's own key had signed, and emitted gpu:ocsp:good on it. A compromised device key
// speaks for its own card only: a chain that runs through a device certificate anywhere but directly above the leaf
// is refused.

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/bttest"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
)

// underOwnCA is evidence made with nothing but the device identity key of w.dev: a CA certificate that claims a
// device identity, a leaf under it, a report signed by that leaf, and OCSP responses for every certificate between
// the leaf and the root. The response about the attacker's CA is signed by the device key, which is that
// certificate's issuer; the others are what NVIDIA's responder answers about the real certificates.
func underOwnCA(t *testing.T, w *ocspWorld, claimed string) nvgpu.Evidence {
	t.Helper()
	raw, _, _ := fixtures.GPU(t, "se-c01")
	r := bttest.ParseReport(t, raw)
	r.SetNonce(btNonce)
	valid := func(c *x509.Certificate) *x509.Certificate {
		c.NotBefore, c.NotAfter = btClock().Add(-time.Hour), btClock().Add(24*time.Hour)
		return c
	}
	own := w.ca.IssuedBy(t, valid(&x509.Certificate{
		Subject: pkix.Name{SerialNumber: claimed, CommonName: "GB20X A01 GSP BROM"},
		IsCA:    true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}), w.dev.Brom, w.dev.BromKey())
	leaf := w.ca.IssuedBy(t, valid(&x509.Certificate{
		Subject:  pkix.Name{SerialNumber: "LEAF", CommonName: "GB20X A01 GSP FMC LF"},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtraExtensions: []pkix.Extension{bttest.AliasExt(t, r.OpaqueField(opFwid))},
	}), own.Cert, own.Key)

	unsigned := r.Unsigned()
	h := sha512.Sum384(unsigned)
	rr, ss, err := ecdsa.Sign(rand.Reader, leaf.Key, h[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 96)
	rr.FillBytes(sig[:48])
	ss.FillBytes(sig[48:])
	ev := nvgpu.Evidence{
		Report:    append(append([]byte(nil), unsigned...), sig...),
		CertChain: bttest.PEM(leaf.Cert, own.Cert, w.dev.Brom, w.ca.Prov, w.ca.Identity, w.ca.Root),
	}
	n := OCSPNonce(btNonce)
	self := bttest.OCSPResponse{
		Singles:    []bttest.OCSPSingle{{Cert: own.Cert, Issuer: w.dev.Brom, Reason: -1, ThisUpdate: btClock(), NextUpdate: btClock().Add(24 * time.Hour)}},
		ProducedAt: btClock(), Extensions: []pkix.Extension{bttest.OCSPNonceExt(t, n)}, Key: w.dev.BromKey(), Signer: w.dev.Brom,
	}
	ev.OCSP = [][]byte{self.DER(t)}
	for _, p := range [][2]*x509.Certificate{{w.dev.Brom, w.ca.Prov}, {w.ca.Prov, w.ca.Identity}, {w.ca.Identity, w.ca.Root}} {
		ev.OCSP = append(ev.OCSP, w.ca.GoodResponse(t, p[0], p[1], n, btClock()).DER(t))
	}
	return ev
}

const throughADevice = "above the device identity certificate names a device"

// The chain is refused whatever gpu_ocsp says, with and without responses: the defect was in the chain's shape, and
// the OCSP check relied on it.
func TestREVIEW030_V2_OwnCAUnderTheDeviceKeyRefused(t *testing.T) {
	const victim = "416CDBAC6F9CDB0C5A" // another card's identity; the attacker's card is 0C5B0001
	for _, mode := range []OCSPMode{OCSPOff, OCSPAccept, OCSPRequire} {
		w := newOCSPWorld(t, mode)
		ev := underOwnCA(t, w, victim)
		for name, e := range map[string]nvgpu.Evidence{"with responses": ev, "without responses": {Report: ev.Report, CertChain: ev.CertChain}} {
			res, err := w.a.Appraise([]nvgpu.Evidence{e}, nonce)
			if err == nil {
				t.Errorf("gpu_ocsp mode %d, %s: admitted with selectors %v", mode, name, res.Selectors)
				continue
			}
			if !strings.Contains(err.Error(), throughADevice) {
				t.Errorf("gpu_ocsp mode %d, %s: refused for another reason: %v", mode, name, err)
			}
			if strings.Contains(err.Error(), "gpu:device:"+victim) {
				t.Errorf("the claimed identity is reported as the device: %v", err)
			}
		}
		// the same card with its own chain is still admitted, under its own identity
		res, err := w.a.Appraise([]nvgpu.Evidence{w.good(t, w.ev)}, nonce)
		if err != nil {
			t.Fatalf("gpu_ocsp mode %d: the card's own chain: %v", mode, err)
		}
		if !slices.Contains(res.Selectors, "gpu:device:0C5B0001") || slices.Contains(res.Selectors, "gpu:device:"+victim) {
			t.Errorf("gpu_ocsp mode %d: selectors %v", mode, res.Selectors)
		}
	}
}

// One card does not pass as two.
func TestREVIEW030_V2_OneCardDoesNotCountAsTwo(t *testing.T) {
	w := newOCSPWorld(t, OCSPRequire)
	res, err := w.a.Appraise([]nvgpu.Evidence{underOwnCA(t, w, "AAAA0001"), underOwnCA(t, w, "AAAA0002")}, nonce)
	if err == nil {
		t.Fatalf("admitted: %v", res.Selectors)
	}
	if !strings.Contains(err.Error(), throughADevice) {
		t.Fatalf("refused for another reason: %v", err)
	}
	// nor next to its own chain
	res, err = w.a.Appraise([]nvgpu.Evidence{w.good(t, w.ev), underOwnCA(t, w, "AAAA0002")}, nonce)
	if err == nil {
		t.Fatalf("admitted next to its own chain: %v", res.Selectors)
	}
}

// The agent side refuses to ask NVIDIA about such a chain (it verifies the chain as the server does).
func TestREVIEW030_V2_AgentDoesNotStapleForSuchAChain(t *testing.T) {
	w := newOCSPWorld(t, OCSPRequire)
	ev := underOwnCA(t, w, "AAAA0001")
	if _, err := w.a.Verifier.VerifiedChain(ev.CertChain); err == nil || !strings.Contains(err.Error(), throughADevice) {
		t.Fatalf("VerifiedChain: %v", err)
	}
}
