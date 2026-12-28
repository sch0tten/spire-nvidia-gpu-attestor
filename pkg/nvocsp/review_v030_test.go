package nvocsp

// v0.3.0 pre-release review (docs/REVIEWS.md), findings V4 and V7, with the synthetic PKI and responder of
// nvocsp_test.go. None of these responses can be made without a responder's key (V4) or changes what a response says
// (V7); they are the cases in which the code did not do what its comments and DESIGN §14.2 said.

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/bttest"
)

// V4. The status is a CHOICE: one element. It was read as three optional fields, and "revoked is present" was taken
// to mean "its revocation time is not Go's zero time", so a response with both [0] good and [1] revoked at
// 0001-01-01T00:00:00Z counted as good, and a status that was only revoked at that time was not reported as revoked.
func TestREVIEW030_V4_TheStatusIsOneElementReadByItsTag(t *testing.T) {
	w := newWorld(t)
	gen := func(v time.Time) []byte {
		b, err := asn1.MarshalWithParams(v, "generalized")
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	null, err := asn1.Marshal(asn1.NullRawValue)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		edit    func(s *bttest.OCSPSingle)
		want    string
		revoked bool
	}{
		"good and revoked at the zero time": {func(s *bttest.OCSPSingle) {
			s.Status, s.RevokedAt, s.Reason = bttest.OCSPGoodAndRevoked, time.Time{}, 1
		}, "not a basic OCSP response", false},
		"revoked at the zero time": {func(s *bttest.OCSPSingle) { s.Status, s.RevokedAt, s.Reason = bttest.OCSPRevoked, time.Time{}, 1 },
			"certificate revoked by NVIDIA on 0001-01-01T00:00:00Z (keyCompromise)", true},
		"revoked, with details that do not parse": {func(s *bttest.OCSPSingle) { s.StatusDER = bttest.OCSPStatusDER(t, 1, true, null) },
			"certificate revoked by NVIDIA (the revocation details do not parse)", true},
		"revoked, with something after the details": {func(s *bttest.OCSPSingle) {
			s.StatusDER = bttest.OCSPStatusDER(t, 1, true, gen(now.Add(-time.Hour)), null)
		}, "certificate revoked by NVIDIA", true},
		"revoked, empty and primitive":            {func(s *bttest.OCSPSingle) { s.StatusDER = bttest.OCSPStatusDER(t, 1, false) }, "certificate revoked by NVIDIA", true},
		"a good status with content":              {func(s *bttest.OCSPSingle) { s.StatusDER = bttest.OCSPStatusDER(t, 0, false, []byte{0}) }, "good status is not empty", false},
		"a good status that is constructed":       {func(s *bttest.OCSPSingle) { s.StatusDER = bttest.OCSPStatusDER(t, 0, true, null) }, "good status is not empty", false},
		"a status RFC 6960 does not define ([3])": {func(s *bttest.OCSPSingle) { s.StatusDER = bttest.OCSPStatusDER(t, 3, false) }, "no certificate status this verifier knows (tag 3)", false},
		"a NULL in the place of the status":       {func(s *bttest.OCSPSingle) { s.StatusDER = null }, "carries no certificate status (class 0, tag 5)", false},
		"unknown, with content":                   {func(s *bttest.OCSPSingle) { s.StatusDER = bttest.OCSPStatusDER(t, 2, false, []byte{0}) }, "status unknown", false},
	} {
		r := w.device(t)
		tc.edit(&r.Singles[0])
		st, err := Verify(w.chain, w.with(t, r.DER(t)), nonce, now)
		if err == nil {
			t.Errorf("%s: accepted as good: %+v", name, st[0])
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: refused with %q, want %q", name, err, tc.want)
		}
		if errors.Is(err, ErrRevoked) != tc.revoked {
			t.Errorf("%s: ErrRevoked = %v, want %v (%v)", name, !tc.revoked, tc.revoked, err)
		}
	}
	// and the plain good status, written as raw bytes, is what a good response carries
	r := w.device(t)
	r.Singles[0].StatusDER = bttest.OCSPStatusDER(t, 0, false)
	if _, err := Verify(w.chain, w.with(t, r.DER(t)), nonce, now); err != nil {
		t.Fatalf("good: %v", err)
	}
}

// V7. What may sit in the part of a response the signature does not cover: the signature, the algorithm without
// parameters, and at most four certificates that the issuing CA signed (or its own). The certificate list was read
// as up to four elements of any type, and elements that were no certificate were skipped, so an accepted response
// could carry kilobytes of anything.
func TestREVIEW030_V7_TheUnsignedPartHoldsOnlyTheIssuersCertificates(t *testing.T) {
	w := newWorld(t)
	base := len(w.device(t).DER(t))
	blob, err := asn1.Marshal(bytes.Repeat([]byte("anything "), 300)) // an OCTET STRING of 2,700 bytes
	if err != nil {
		t.Fatal(err)
	}
	null, err := asn1.Marshal(asn1.NullRawValue)
	if err != nil {
		t.Fatal(err)
	}
	otherCA := bttest.NewCA(t)
	for name, tc := range map[string]struct {
		edit func(r *bttest.OCSPResponse)
		want string
	}{
		"2,700 bytes that are no certificate, before the responder": {func(r *bttest.OCSPResponse) {
			r.Signer, r.Certs = r.Certs[0], []*x509.Certificate{{Raw: blob}, r.Certs[0]}
		}, "holds something that is not a certificate (element 0)"},
		"the same after the responder": {func(r *bttest.OCSPResponse) {
			r.Signer, r.Certs = r.Certs[0], []*x509.Certificate{r.Certs[0], {Raw: blob}}
		}, "holds something that is not a certificate (element 1)"},
		"a certificate of another PKI after the responder": {func(r *bttest.OCSPResponse) {
			r.Signer, r.Certs = r.Certs[0], []*x509.Certificate{r.Certs[0], otherCA.Root}
		}, "is not a certificate that \"BATTLE-TEST Provisioner ICA\" issued"},
		"the CA above the issuer after the responder": {func(r *bttest.OCSPResponse) {
			r.Signer, r.Certs = r.Certs[0], []*x509.Certificate{r.Certs[0], w.ca.Identity}
		}, "is not a certificate that \"BATTLE-TEST Provisioner ICA\" issued"},
		"signed by the issuing CA, with something else in the list": {func(r *bttest.OCSPResponse) {
			r.Key, r.Signer, r.Certs = w.ca.KeyOf(w.ca.Prov), w.ca.Prov, []*x509.Certificate{{Raw: blob}}
		}, "holds something that is not a certificate (element 0)"},
		"NULL parameters after ecdsa-with-SHA384": {func(r *bttest.OCSPResponse) { r.SigParams = null },
			"the signature algorithm carries parameters"},
		"2,700 bytes as the algorithm's parameters": {func(r *bttest.OCSPResponse) { r.SigParams = blob },
			"the signature algorithm carries parameters"},
	} {
		r := w.device(t)
		tc.edit(&r)
		raw := r.DER(t)
		if len(raw) > MaxResponseSize {
			t.Fatalf("%s: %d bytes: over the size bound, which is not what this case is about", name, len(raw))
		}
		if _, err := Verify(w.chain, w.with(t, raw), nonce, now); err == nil {
			t.Errorf("%s: accepted a %d-byte response (the plain one is %d bytes)", name, len(raw), base)
		} else if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: refused with %q, want %q", name, err, tc.want)
		}
	}

	// what is still accepted: the responder's certificate, alone, more than once, or with the issuing CA's own
	for name, edit := range map[string]func(r *bttest.OCSPResponse){
		"the responder's certificate": func(*bttest.OCSPResponse) {},
		"the responder's certificate four times": func(r *bttest.OCSPResponse) {
			r.Certs = []*x509.Certificate{r.Certs[0], r.Certs[0], r.Certs[0], r.Certs[0]}
		},
		"the issuing CA's certificate first": func(r *bttest.OCSPResponse) {
			r.Signer, r.Certs = r.Certs[0], []*x509.Certificate{w.ca.Prov, r.Certs[0]}
		},
		"a device certificate of the same CA in the list (it cannot sign, and it is the CA's)": func(r *bttest.OCSPResponse) {
			r.Signer, r.Certs = r.Certs[0], []*x509.Certificate{r.Certs[0], w.chain[1]}
		},
	} {
		r := w.device(t)
		edit(&r)
		if _, err := Verify(w.chain, w.with(t, r.DER(t)), nonce, now); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
