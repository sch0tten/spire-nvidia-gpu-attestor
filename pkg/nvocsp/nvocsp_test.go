package nvocsp

// Tests on a synthetic NVIDIA-shaped PKI with its own OCSP responder (internal/bttest), so that every response
// NVIDIA's responder would never send can be built and signed. The real responses are in real_test.go.
//
// Naming: "HOLDS" tests assert a defence; "INFO" tests assert a documented limit (docs/DESIGN.md §14) and change
// only together with it.

import (
	"bytes"
	"crypto/elliptic"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/bttest"
)

var (
	now   = time.Date(2026, 12, 28, 2, 0, 0, 0, time.UTC)
	nonce = bytes.Repeat([]byte{0xA5}, NonceLen)
)

// world is one synthetic card under the synthetic CA: its chain as pkg/nvgpu returns it (leaf, device identity,
// provisioner CA, identity CA, root).
type world struct {
	ca    *bttest.CA
	dev   *bttest.Device
	chain []*x509.Certificate
}

func newWorld(t *testing.T) *world {
	t.Helper()
	ca := bttest.NewCA(t)
	d := ca.NewDevice(t, "D0")
	return &world{ca: ca, dev: d, chain: chainOf(t, ca, d)}
}

func chainOf(t *testing.T, ca *bttest.CA, d *bttest.Device) []*x509.Certificate {
	t.Helper()
	return []*x509.Certificate{d.Leaf(t, "LEAF"), d.Brom, ca.Prov, ca.Identity, ca.Root}
}

// card returns a world whose chain is d's.
func (w *world) card(t *testing.T, d *bttest.Device) *world {
	t.Helper()
	return &world{ca: w.ca, dev: d, chain: chainOf(t, w.ca, d)}
}

// device is the response about the device identity certificate (pair 0), as a correct responder gives it.
func (w *world) device(t *testing.T) bttest.OCSPResponse {
	t.Helper()
	return w.ca.GoodResponse(t, w.chain[1], w.chain[2], nonce, now)
}

// with returns the chain's good responses with the device's replaced by raw.
func (w *world) with(t *testing.T, raw []byte) [][]byte {
	t.Helper()
	all := w.ca.GoodOCSP(t, w.chain, nonce, now)
	all[0] = raw
	return all
}

func TestGoodChain(t *testing.T) {
	w := newWorld(t)
	st, err := Verify(w.chain, w.ca.GoodOCSP(t, w.chain, nonce, now), nonce, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(st) != 3 {
		t.Fatalf("%d statuses, want 3 (device identity, provisioner CA, identity CA)", len(st))
	}
	for i, want := range []*x509.Certificate{w.chain[1], w.chain[2], w.chain[3]} {
		s := st[i]
		if s.Subject != want.Subject.CommonName || s.Serial != strings.ToUpper(want.SerialNumber.Text(16)) {
			t.Errorf("status %d is about %q serial %s, want %q", i, s.Subject, s.Serial, want.Subject.CommonName)
		}
		if !strings.HasPrefix(s.Responder, "BATTLE-TEST OCSP Responder for ") || !s.ProducedAt.Equal(now) ||
			!s.ThisUpdate.Equal(now) || !s.NextUpdate.Equal(now.Add(24*time.Hour)) {
			t.Errorf("status %d: %+v", i, s)
		}
	}
}

// The leaf, which the device issues to itself, and the root are not asked about.
func TestPairs(t *testing.T) {
	w := newWorld(t)
	p := Pairs(w.chain)
	if len(p) != 3 || p[0].Cert != w.chain[1] || p[0].Issuer != w.chain[2] || p[2].Cert != w.chain[3] || p[2].Issuer != w.chain[4] {
		t.Fatalf("pairs %+v", p)
	}
	for _, c := range p {
		if c.Cert == w.chain[0] || c.Cert == w.chain[4] {
			t.Error("the leaf or the root is among the certificates to check")
		}
	}
	if len(Pairs(w.chain[:2])) != 0 || len(Pairs(nil)) != 0 {
		t.Error("a chain without a certificate between leaf and root has pairs")
	}
	if got := Pairs([]*x509.Certificate{w.chain[0], w.chain[1], w.chain[4]}); len(got) != 1 {
		t.Errorf("leaf, device, root: %d pairs, want 1", len(got))
	}
}

// One table for the single response: each case changes the device certificate's response and names what Verify must
// say. An empty want means the response must be accepted.
func TestSingleResponse(t *testing.T) {
	w := newWorld(t)
	other := w.card(t, w.ca.NewDevice(t, "D1"))
	unknownExt := pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}, Value: []byte{0x05, 0x00}}
	critical := unknownExt
	critical.Critical = true
	stray := x509.Certificate{Raw: []byte{0x30, 0x03, 0x02, 0x01, 0x01}} // DER, but no certificate

	cases := []struct {
		name string
		edit func(t *testing.T, r *bttest.OCSPResponse)
		at   time.Time // zero: now
		want string
	}{
		{name: "as NVIDIA's responder answers"},

		// the status
		{name: "revoked, key compromise", edit: func(_ *testing.T, r *bttest.OCSPResponse) {
			r.Singles[0].Status, r.Singles[0].RevokedAt, r.Singles[0].Reason = bttest.OCSPRevoked, now.Add(-48*time.Hour), 1
		}, want: "certificate revoked by NVIDIA on 2026-12-26T02:00:00Z (keyCompromise)"},
		{name: "revoked, certificate hold (NVIDIA's SDK can be told to allow it; this verifier never does)",
			edit: func(_ *testing.T, r *bttest.OCSPResponse) {
				r.Singles[0].Status, r.Singles[0].RevokedAt, r.Singles[0].Reason = bttest.OCSPRevoked, now.Add(-time.Hour), 6
			}, want: "(certificateHold)"},
		{name: "revoked without a reason", edit: func(_ *testing.T, r *bttest.OCSPResponse) {
			r.Singles[0].Status, r.Singles[0].RevokedAt, r.Singles[0].Reason = bttest.OCSPRevoked, now.Add(-time.Hour), -1
		}, want: "certificate revoked"},
		{name: "unknown", edit: func(_ *testing.T, r *bttest.OCSPResponse) { r.Singles[0].Status = bttest.OCSPUnknown },
			want: "status unknown"},
		// the status is one element: with none, or with two, what follows it is not where a response has it
		{name: "no status", edit: func(_ *testing.T, r *bttest.OCSPResponse) { r.Singles[0].Status = bttest.OCSPNoStatus },
			want: "not a basic OCSP response"},
		{name: "good and revoked at once", edit: func(_ *testing.T, r *bttest.OCSPResponse) {
			r.Singles[0].Status, r.Singles[0].RevokedAt = bttest.OCSPGoodAndRevoked, now.Add(-time.Hour)
		}, want: "not a basic OCSP response"},
		{name: "two statuses", edit: func(_ *testing.T, r *bttest.OCSPResponse) { r.Singles = append(r.Singles, r.Singles[0]) },
			want: "2 certificate statuses"},
		{name: "no statuses", edit: func(_ *testing.T, r *bttest.OCSPResponse) { r.Singles = nil }, want: "0 certificate statuses"},

		// what it is about
		{name: "another card's serial", edit: func(_ *testing.T, r *bttest.OCSPResponse) { r.Singles[0].Cert = other.chain[1] },
			want: "the response is about serial"},
		{name: "the same serial, another issuer in the CertID", edit: func(_ *testing.T, r *bttest.OCSPResponse) {
			r.Singles[0].Issuer = w.ca.Identity
		}, want: "about a certificate of another issuer"},
		{name: "CertID hashed with SHA-1", edit: func(_ *testing.T, r *bttest.OCSPResponse) { r.Singles[0].Hash = 3 /* crypto.SHA1 */ },
			want: "is not SHA-384"},
		{name: "CertID hashed with SHA-256", edit: func(_ *testing.T, r *bttest.OCSPResponse) { r.Singles[0].Hash = 5 /* crypto.SHA256 */ },
			want: "is not SHA-384"},

		// the nonce
		{name: "another attestation's nonce", edit: func(t *testing.T, r *bttest.OCSPResponse) {
			r.Extensions = []pkix.Extension{bttest.OCSPNonceExt(t, bytes.Repeat([]byte{0x5A}, NonceLen))}
		}, want: "nonce is not the one of this attestation"},
		{name: "no nonce", edit: func(_ *testing.T, r *bttest.OCSPResponse) { r.Extensions = nil }, want: "0 nonce extensions"},
		{name: "the nonce twice", edit: func(_ *testing.T, r *bttest.OCSPResponse) { r.Extensions = append(r.Extensions, r.Extensions[0]) },
			want: "2 nonce extensions"},
		{name: "the nonce among the single extensions only", edit: func(_ *testing.T, r *bttest.OCSPResponse) {
			r.Singles[0].Extensions, r.Extensions = r.Extensions, nil
		}, want: "0 nonce extensions"},
		{name: "a prefix of the nonce", edit: func(t *testing.T, r *bttest.OCSPResponse) {
			r.Extensions = []pkix.Extension{bttest.OCSPNonceExt(t, nonce[:16])}
		}, want: "nonce is not the one of this attestation"},
		{name: "the nonce not wrapped in an OCTET STRING", edit: func(_ *testing.T, r *bttest.OCSPResponse) {
			r.Extensions = []pkix.Extension{{Id: bttest.OIDOCSPNonce, Value: nonce}}
		}, want: "nonce is not the one of this attestation"},
		{name: "an unknown critical response extension", edit: func(_ *testing.T, r *bttest.OCSPResponse) {
			r.Extensions = append(r.Extensions, critical)
		}, want: "critical extension"},
		{name: "an unknown critical single extension", edit: func(_ *testing.T, r *bttest.OCSPResponse) {
			r.Singles[0].Extensions = []pkix.Extension{critical}
		}, want: "critical extension"},
		{name: "unknown extensions that are not critical", edit: func(_ *testing.T, r *bttest.OCSPResponse) {
			r.Extensions = append(r.Extensions, unknownExt)
			r.Singles[0].Extensions = []pkix.Extension{unknownExt}
		}},

		// the time
		{name: "expired", at: now.Add(24*time.Hour + time.Second), want: "the response expired at 2026-12-29T02:00:00Z"},
		{name: "at nextUpdate", at: now.Add(24 * time.Hour), want: "the response expired"},
		{name: "a second before nextUpdate", at: now.Add(24*time.Hour - time.Second)},
		{name: "thisUpdate ahead of the clock", edit: func(_ *testing.T, r *bttest.OCSPResponse) {
			r.Singles[0].ThisUpdate = now.Add(Skew + time.Second)
		}, want: "from the future"},
		{name: "producedAt ahead of the clock", edit: func(_ *testing.T, r *bttest.OCSPResponse) { r.ProducedAt = now.Add(Skew + time.Second) },
			want: "from the future"},
		{name: "the responder's clock ahead within the allowance", edit: func(_ *testing.T, r *bttest.OCSPResponse) {
			r.ProducedAt, r.Singles[0].ThisUpdate = now.Add(Skew), now.Add(Skew)
		}},
		{name: "no nextUpdate (the nonce still dates it)", edit: func(_ *testing.T, r *bttest.OCSPResponse) {
			r.Singles[0].NextUpdate = time.Time{}
		}},

		// who signed it
		{name: "signed by the issuing CA itself", edit: func(_ *testing.T, r *bttest.OCSPResponse) {
			r.Key, r.Certs, r.Signer = w.ca.KeyOf(w.ca.Prov), nil, w.ca.Prov
		}},
		{name: "a responder without the OCSP-signing usage", edit: func(t *testing.T, r *bttest.OCSPResponse) {
			sign(r, w.ca.NewResponder(t, w.ca.Prov, func(c *x509.Certificate) { c.ExtKeyUsage = nil }))
		}, want: "does not name OCSP signing"},
		{name: "a responder good for any usage", edit: func(t *testing.T, r *bttest.OCSPResponse) {
			sign(r, w.ca.NewResponder(t, w.ca.Prov, func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageAny} }))
		}, want: "does not name OCSP signing"},
		{name: "a responder for server authentication", edit: func(t *testing.T, r *bttest.OCSPResponse) {
			sign(r, w.ca.NewResponder(t, w.ca.Prov, func(c *x509.Certificate) {
				c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			}))
		}, want: "does not name OCSP signing"},
		{name: "an expired responder", edit: func(t *testing.T, r *bttest.OCSPResponse) {
			sign(r, w.ca.NewResponder(t, w.ca.Prov, func(c *x509.Certificate) { c.NotAfter = now.Add(-time.Second) }))
		}, want: "is not a responder that"},
		{name: "a responder that is not valid yet", edit: func(t *testing.T, r *bttest.OCSPResponse) {
			sign(r, w.ca.NewResponder(t, w.ca.Prov, func(c *x509.Certificate) { c.NotBefore = now.Add(time.Second) }))
		}, want: "is not a responder that"},
		{name: "a responder of the CA above (the root's responder speaks for the root's certificates only)",
			edit: func(t *testing.T, r *bttest.OCSPResponse) { sign(r, w.ca.NewResponder(t, w.ca.Identity, nil)) },
			want: "is not a certificate that"},
		{name: "a responder of the root", edit: func(t *testing.T, r *bttest.OCSPResponse) { sign(r, w.ca.NewResponder(t, w.ca.Root, nil)) },
			want: "is not a certificate that"},
		{name: "a responder issued by a responder", edit: func(t *testing.T, r *bttest.OCSPResponse) {
			first := w.ca.NewResponder(t, w.ca.Prov, nil)
			second := w.ca.IssuedBy(t, &x509.Certificate{Subject: pkix.Name{CommonName: "second"}, NotBefore: now.Add(-time.Hour),
				NotAfter: now.Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}}, first.Cert, first.Key)
			r.Key, r.Certs = second.Key, []*x509.Certificate{second.Cert, first.Cert}
		}, want: "is not a certificate that"},
		{name: "HOLDS: the card signs its own status (its certificate is a CA certificate the same CA issued)",
			edit: func(_ *testing.T, r *bttest.OCSPResponse) {
				r.Key, r.Certs = w.dev.BromKey(), []*x509.Certificate{w.chain[1]}
			},
			want: "does not name OCSP signing"},
		{name: "HOLDS: the card issues itself a responder", edit: func(t *testing.T, r *bttest.OCSPResponse) {
			own := w.ca.IssuedBy(t, &x509.Certificate{Subject: pkix.Name{CommonName: "the card's own responder"}, NotBefore: now.Add(-time.Hour),
				NotAfter: now.Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}}, w.chain[1], w.dev.BromKey())
			r.Key, r.Certs = own.Key, []*x509.Certificate{own.Cert, w.chain[1]}
		}, want: "is not a certificate that"},
		{name: "another key than the embedded responder's", edit: func(t *testing.T, r *bttest.OCSPResponse) {
			r.Key = w.ca.NewResponder(t, w.ca.Prov, nil).Key
		}, want: "the signature does not verify"},
		{name: "changed after signing", edit: func(_ *testing.T, r *bttest.OCSPResponse) {
			r.EditTBS = func(tbs []byte) { tbs[len(tbs)-1] ^= 1 }
		}, want: "the signature does not verify"},
		{name: "ecdsa-with-SHA256", edit: func(_ *testing.T, r *bttest.OCSPResponse) {
			r.SigAlg, r.SigHash = bttest.OIDECDSASHA256, 5 /* crypto.SHA256 */
		}, want: "is not ecdsa-with-SHA384"},
		{name: "a SHA-256 digest under the SHA-384 name", edit: func(_ *testing.T, r *bttest.OCSPResponse) { r.SigHash = 5 },
			want: "the signature does not verify"},
		{name: "a responder key on P-256", edit: func(t *testing.T, r *bttest.OCSPResponse) {
			sign(r, w.ca.NewResponderCurve(t, w.ca.Prov, elliptic.P256()))
		}, want: "its key is not ECDSA P-384"},
		{name: "no responder certificate", edit: func(_ *testing.T, r *bttest.OCSPResponse) { r.Signer, r.Certs = r.Certs[0], nil },
			want: "it carries no responder certificate"},
		{name: "five certificates", edit: func(_ *testing.T, r *bttest.OCSPResponse) {
			r.Certs = []*x509.Certificate{r.Certs[0], r.Certs[0], r.Certs[0], r.Certs[0], r.Certs[0]}
		}, want: "5 certificates in the response, limit 4"},
		{name: "something that is no certificate before the responder", edit: func(_ *testing.T, r *bttest.OCSPResponse) {
			r.Signer, r.Certs = r.Certs[0], []*x509.Certificate{&stray, r.Certs[0]}
		}, want: "holds something that is not a certificate"},
		{name: "the issuing CA's own certificate next to the responder's", edit: func(_ *testing.T, r *bttest.OCSPResponse) {
			r.Signer, r.Certs = r.Certs[0], []*x509.Certificate{r.Certs[0], w.ca.Prov}
		}},

		// the envelope
		{name: "tryLater", edit: func(_ *testing.T, r *bttest.OCSPResponse) { r.RespStatus = 3 }, want: "did not answer: tryLater"},
		{name: "unauthorized", edit: func(_ *testing.T, r *bttest.OCSPResponse) { r.RespStatus = 6 }, want: "did not answer: unauthorized"},
		{name: "malformedRequest", edit: func(_ *testing.T, r *bttest.OCSPResponse) { r.RespStatus = 1 }, want: "malformedRequest"},
		{name: "internalError", edit: func(_ *testing.T, r *bttest.OCSPResponse) { r.RespStatus = 2 }, want: "internalError"},
		{name: "sigRequired", edit: func(_ *testing.T, r *bttest.OCSPResponse) { r.RespStatus = 5 }, want: "sigRequired"},
		{name: "a status RFC 6960 does not define", edit: func(_ *testing.T, r *bttest.OCSPResponse) { r.RespStatus = 9 }, want: "status 9"},
		{name: "not a basic response", edit: func(_ *testing.T, r *bttest.OCSPResponse) {
			r.Type = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 99}
		}, want: "is not a basic OCSP response"},
		{name: "response data version 2", edit: func(_ *testing.T, r *bttest.OCSPResponse) { r.Version = 1 }, want: "response data version 2"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := w.device(t)
			if tc.edit != nil {
				tc.edit(t, &r)
			}
			at := tc.at
			if at.IsZero() {
				at = now
			}
			st, err := Verify(w.chain, w.with(t, r.DER(t)), nonce, at)
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("refused: %v", err)
			case tc.want == "":
				if len(st) != 3 {
					t.Fatalf("%d statuses", len(st))
				}
			case err == nil:
				t.Fatalf("accepted, want a refusal with %q", tc.want)
			case !strings.Contains(err.Error(), tc.want):
				t.Fatalf("refused with %q, want %q", err, tc.want)
			case !strings.Contains(err.Error(), "OCSP response 0, for \"BT GSP BROM\""):
				t.Fatalf("the refusal does not name the response and its certificate: %v", err)
			}
			if strings.Contains(tc.name, "revoked,") && !errors.Is(err, ErrRevoked) {
				t.Errorf("a revoked status is not ErrRevoked: %v", err)
			}
		})
	}
}

func sign(r *bttest.OCSPResponse, by bttest.Responder) {
	r.Key, r.Certs, r.Signer = by.Key, []*x509.Certificate{by.Cert}, nil
}

// INFO/HOLDS (docs/DESIGN.md §14): NVIDIA's responder answers good for a device serial it does not know under any
// CA it serves. Such an answer, obtained from the responder of ANOTHER NVIDIA CA for the serial of a revoked card,
// is a genuine, fresh, well-signed "good" for that serial. It must not pass: the CertID's issuer hashes and the
// signer's issuer are both checked against the CA that issued the card's certificate.
func TestHOLDS_GoodForTheSameSerialUnderAnotherCA(t *testing.T) {
	w := newWorld(t)
	// The identity CA's responder says good about (issuer = identity CA, serial = the card's): a serial that CA
	// never issued. Everything in it is what a correct responder would produce.
	r := w.ca.GoodResponse(t, w.chain[1], w.ca.Identity, nonce, now)
	_, err := Verify(w.chain, w.with(t, r.DER(t)), nonce, now)
	if err == nil || !strings.Contains(err.Error(), "is not signed by \"BATTLE-TEST Provisioner ICA\" or by a responder it issued") {
		t.Fatalf("got %v", err)
	}
	// And with the right signer but the other CA named in the CertID.
	r = w.device(t)
	r.Singles[0].Issuer = w.ca.Identity
	if _, err := Verify(w.chain, w.with(t, r.DER(t)), nonce, now); err == nil || !strings.Contains(err.Error(), "another issuer") {
		t.Fatalf("got %v", err)
	}
}

// The responses must be the chain's, one each, in chain order.
func TestChainOfResponses(t *testing.T) {
	w := newWorld(t)
	other := w.card(t, w.ca.NewDevice(t, "D1"))
	good := func() [][]byte { return w.ca.GoodOCSP(t, w.chain, nonce, now) }
	for name, tc := range map[string]struct {
		resp [][]byte
		want string
	}{
		"none":                   {nil, "0 OCSP responses for a chain that needs 3"},
		"one missing":            {good()[:2], "2 OCSP responses for a chain that needs 3"},
		"one too many":           {append(good(), good()[0]), "4 OCSP responses for a chain that needs 3"},
		"out of order":           {[][]byte{good()[1], good()[0], good()[2]}, "OCSP response 0"},
		"the device's, thrice":   {[][]byte{good()[0], good()[0], good()[0]}, "OCSP response 1"},
		"another card's":         {w.ca.GoodOCSP(t, other.chain, nonce, now), "the response is about serial"},
		"an empty response":      {[][]byte{good()[0], {}, good()[2]}, "response is 0 bytes"},
		"an oversized response":  {[][]byte{good()[0], make([]byte, MaxResponseSize+1), good()[2]}, "response is 4097 bytes (1-4096)"},
		"trailing bytes":         {[][]byte{append(good()[0], 0), good()[1], good()[2]}, "trailing bytes"},
		"a truncated response":   {[][]byte{good()[0][:200], good()[1], good()[2]}, "not an OCSP response"},
		"not DER":                {[][]byte{[]byte("good"), good()[1], good()[2]}, "not an OCSP response"},
		"a certificate instead":  {[][]byte{w.chain[1].Raw, good()[1], good()[2]}, "OCSP response 0"},
		"an intermediate's good": {[][]byte{good()[0], good()[2], good()[2]}, "OCSP response 1"},
	} {
		if _, err := Verify(w.chain, tc.resp, nonce, now); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want %q", name, err, tc.want)
		}
	}
	if _, err := Verify(w.chain[:2], nil, nonce, now); err == nil || !strings.Contains(err.Error(), "none between the leaf and the root") {
		t.Errorf("leaf and root only: %v", err)
	}
	for _, n := range [][]byte{nil, nonce[:31], append(bytes.Clone(nonce), 0)} {
		if _, err := Verify(w.chain, good(), n, now); err == nil || !strings.Contains(err.Error(), "OCSP nonce is") {
			t.Errorf("nonce of %d bytes: %v", len(n), err)
		}
	}
}

// A revoked intermediate CA refuses every card under it.
func TestRevokedIntermediate(t *testing.T) {
	w := newWorld(t)
	for i, name := range []string{"BATTLE-TEST Provisioner ICA", "BATTLE-TEST GB20X Identity"} {
		all := w.ca.GoodOCSP(t, w.chain, nonce, now)
		r := w.ca.GoodResponse(t, w.chain[i+2], w.chain[i+3], nonce, now)
		r.Singles[0].Status, r.Singles[0].RevokedAt, r.Singles[0].Reason = bttest.OCSPRevoked, now.Add(-time.Hour), 2
		all[i+1] = r.DER(t)
		_, err := Verify(w.chain, all, nonce, now)
		if !errors.Is(err, ErrRevoked) || !strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), "cACompromise") {
			t.Errorf("%s revoked: %v", name, err)
		}
	}
}

// The request is what NVIDIA's responder is asked by NVIDIA's own verifiers: one CertID, SHA-384, the nonce as an
// OCTET STRING in the nonce extension.
func TestRequest(t *testing.T) {
	w := newWorld(t)
	der, err := Request(w.chain[1], w.chain[2], nonce)
	if err != nil {
		t.Fatal(err)
	}
	var req ocspRequest
	if rest, err := asn1.Unmarshal(der, &req); err != nil || len(rest) != 0 {
		t.Fatalf("%v, %d trailing bytes", err, len(rest))
	}
	if len(req.TBSRequest.RequestList) != 1 || len(req.TBSRequest.Extensions) != 1 {
		t.Fatalf("request %+v", req)
	}
	id := req.TBSRequest.RequestList[0].Cert
	name, key, err := issuerHashes(w.chain[2])
	if err != nil {
		t.Fatal(err)
	}
	if !id.HashAlgorithm.Algorithm.Equal(oidSHA384) || !bytes.Equal(id.NameHash, name) || !bytes.Equal(id.IssuerKeyHash, key) ||
		id.SerialNumber.Cmp(w.chain[1].SerialNumber) != 0 || len(name) != 48 || len(key) != 48 {
		t.Errorf("CertID %+v", id)
	}
	e := req.TBSRequest.Extensions[0]
	if !e.Id.Equal(oidNonce) || e.Critical || !bytes.Equal(e.Value, append([]byte{0x04, NonceLen}, nonce...)) {
		t.Errorf("nonce extension %+v", e)
	}
	if _, err := Request(w.chain[1], w.chain[2], nonce[:16]); err == nil {
		t.Error("a 16-byte nonce is accepted")
	}
}

func FuzzVerify(f *testing.F) {
	ca := bttest.NewCA(f)
	d := ca.NewDevice(f, "D0")
	chain := []*x509.Certificate{d.Leaf(f, "LEAF"), d.Brom, ca.Prov, ca.Identity, ca.Root}
	good := ca.GoodOCSP(f, chain, nonce, now)
	for _, g := range good {
		f.Add(g)
	}
	revoked := ca.GoodResponse(f, chain[1], chain[2], nonce, now)
	revoked.Singles[0].Status, revoked.Singles[0].RevokedAt = bttest.OCSPRevoked, now
	f.Add(revoked.DER(f))
	f.Add(bttest.OCSPResponse{RespStatus: 3}.DER(f))
	f.Add([]byte{0x30, 0x03, 0x0a, 0x01, 0x00})
	f.Fuzz(func(t *testing.T, raw []byte) {
		// Whatever the bytes, no panic; and a response accepted for the device certificate is the genuine one:
		// nothing else is signed by the provisioner CA's responder for this nonce.
		st, err := verifyOne(raw, Pairs(chain)[0], nonce, now)
		if err == nil && (st.Serial != strings.ToUpper(chain[1].SerialNumber.Text(16)) || !bytes.Equal(raw, good[0])) {
			// ECDSA signatures and DER lengths can be re-encoded; the signed response data cannot differ
			var a, b ocspResponse
			var ab, bb basicResponse
			_, _ = asn1.Unmarshal(raw, &a)
			_, _ = asn1.Unmarshal(good[0], &b)
			_, _ = asn1.Unmarshal(a.Response.Response, &ab)
			_, _ = asn1.Unmarshal(b.Response.Response, &bb)
			if !bytes.Equal(ab.TBSResponseData.Raw, bb.TBSResponseData.Raw) {
				t.Fatalf("accepted a response with other signed data: %x", raw)
			}
		}
	})
}
