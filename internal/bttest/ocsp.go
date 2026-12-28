package bttest

// A synthetic OCSP responder for the synthetic PKI: it encodes RFC 6960 responses field by field, with its own
// structures (nothing of pkg/nvocsp), so that tests can build the responses NVIDIA's responder sends and every
// variant it never would (revoked, another issuer's, unsigned usage, stale, a status signed by the device itself).

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6960 names a responder by the SHA-1 of its key; no security rests on it
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"io"
	"math/big"
	"net/http"
	"sync"
	"testing"
	"time"
)

// OIDs of RFC 6960 and of the algorithms the tests vary.
var (
	OIDOCSPBasic   = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}
	OIDOCSPNonce   = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 2}
	OIDECDSASHA384 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
	OIDECDSASHA256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidSHA1        = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidSHA256      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
)

// The statuses of an OCSPSingle.
const (
	OCSPGood    = "good"
	OCSPRevoked = "revoked"
	OCSPUnknown = "unknown"
	// OCSPNoStatus leaves the status out; OCSPGoodAndRevoked writes two.
	OCSPNoStatus       = "none"
	OCSPGoodAndRevoked = "good+revoked"
)

// OCSPSingle is one certificate status of a synthetic response.
type OCSPSingle struct {
	Cert, Issuer *x509.Certificate // what the CertID names
	Hash         crypto.Hash       // of the CertID; 0 means SHA-384 (NVIDIA's)
	Status       string            // OCSPGood when empty
	StatusDER    []byte            // when set, written in place of the status as it is (any element)
	RevokedAt    time.Time
	Reason       int // CRLReason of a revoked status; negative: none
	ThisUpdate   time.Time
	NextUpdate   time.Time // zero: left out
	Extensions   []pkix.Extension
}

// OCSPResponse is a synthetic OCSP response; DER encodes and signs it.
type OCSPResponse struct {
	Singles    []OCSPSingle
	Version    int // 0 is v1 and is left out, as DER requires
	ProducedAt time.Time
	Extensions []pkix.Extension      // response extensions (OCSPNonceExt)
	SigAlg     asn1.ObjectIdentifier // nil: ecdsa-with-SHA384
	SigParams  []byte                // DER written after the algorithm as its parameters; nil: none, as ECDSA has
	SigHash    crypto.Hash           // 0: SHA-384
	Key        *ecdsa.PrivateKey     // signs the response data
	Signer     *x509.Certificate     // names the responder (by key hash); nil: the first of Certs
	Certs      []*x509.Certificate   // embedded in the response
	RespStatus int                   // OCSPResponseStatus; other than 0 (successful) the response has no body
	Type       asn1.ObjectIdentifier // nil: id-pkix-ocsp-basic
	// EditTBS changes the signed response data after signing (a tampered response).
	EditTBS func(tbs []byte)
}

func der(t testing.TB, v any, params ...string) []byte {
	t.Helper()
	p := ""
	if len(params) > 0 {
		p = params[0]
	}
	b, err := asn1.MarshalWithParams(v, p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func tlv(t testing.TB, class, tag int, compound bool, content ...[]byte) []byte {
	t.Helper()
	var all []byte
	for _, c := range content {
		all = append(all, c...)
	}
	return der(t, asn1.RawValue{Class: class, Tag: tag, IsCompound: compound, Bytes: all})
}

func seq(t testing.TB, content ...[]byte) []byte {
	return tlv(t, asn1.ClassUniversal, asn1.TagSequence, true, content...)
}

func explicit(t testing.TB, tag int, content ...[]byte) []byte {
	return tlv(t, asn1.ClassContextSpecific, tag, true, content...)
}

func hashOID(h crypto.Hash) asn1.ObjectIdentifier {
	switch h {
	case crypto.SHA1:
		return oidSHA1
	case crypto.SHA256:
		return oidSHA256
	}
	return oidSHA384
}

func sum(h crypto.Hash, b []byte) []byte {
	if h == 0 {
		h = crypto.SHA384
	}
	d := h.New()
	d.Write(b)
	return d.Sum(nil)
}

func keyBits(t testing.TB, c *x509.Certificate) []byte {
	t.Helper()
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(c.RawSubjectPublicKeyInfo, &spki); err != nil {
		t.Fatal(err)
	}
	return spki.PublicKey.RightAlign()
}

func extensions(t testing.TB, exts []pkix.Extension) []byte {
	t.Helper()
	var all [][]byte
	for _, e := range exts {
		all = append(all, der(t, e))
	}
	return seq(t, all...)
}

// OCSPNonceExt is the nonce extension as RFC 8954 encodes it: the value is an OCTET STRING holding the nonce.
func OCSPNonceExt(t testing.TB, nonce []byte) pkix.Extension {
	t.Helper()
	return pkix.Extension{Id: OIDOCSPNonce, Value: der(t, nonce)}
}

func (s OCSPSingle) der(t testing.TB) []byte {
	t.Helper()
	certID := seq(t,
		seq(t, der(t, hashOID(s.Hash)), der(t, asn1.NullRawValue)),
		der(t, sum(s.Hash, s.Issuer.RawSubject)),
		der(t, sum(s.Hash, keyBits(t, s.Issuer))),
		der(t, s.Cert.SerialNumber))
	good := tlv(t, asn1.ClassContextSpecific, 0, false)
	revokedBody := [][]byte{der(t, s.RevokedAt, "generalized")}
	if s.Reason >= 0 {
		revokedBody = append(revokedBody, explicit(t, 0, der(t, asn1.Enumerated(s.Reason))))
	}
	revoked := tlv(t, asn1.ClassContextSpecific, 1, true, revokedBody...)
	parts := [][]byte{certID}
	switch {
	case s.StatusDER != nil:
		parts = append(parts, s.StatusDER)
	default:
		parts = append(parts, s.status(t, good, revoked)...)
	}
	parts = append(parts, der(t, s.ThisUpdate, "generalized"))
	if !s.NextUpdate.IsZero() {
		parts = append(parts, explicit(t, 0, der(t, s.NextUpdate, "generalized")))
	}
	if len(s.Extensions) > 0 {
		parts = append(parts, explicit(t, 1, extensions(t, s.Extensions)))
	}
	return seq(t, parts...)
}

// OCSPStatusDER is one DER element of the context-specific class, for a status RFC 6960 does not define
// (OCSPSingle.StatusDER).
func OCSPStatusDER(t testing.TB, tag int, compound bool, body ...[]byte) []byte {
	t.Helper()
	return tlv(t, asn1.ClassContextSpecific, tag, compound, body...)
}

func (s OCSPSingle) status(t testing.TB, good, revoked []byte) [][]byte {
	t.Helper()
	var parts [][]byte
	switch s.Status {
	case "", OCSPGood:
		parts = append(parts, good)
	case OCSPRevoked:
		parts = append(parts, revoked)
	case OCSPUnknown:
		parts = append(parts, tlv(t, asn1.ClassContextSpecific, 2, false))
	case OCSPGoodAndRevoked:
		parts = append(parts, good, revoked)
	case OCSPNoStatus:
	default:
		t.Fatalf("OCSP status %q", s.Status)
	}
	return parts
}

// DER encodes the response and signs its response data with Key.
func (r OCSPResponse) DER(t testing.TB) []byte {
	t.Helper()
	if r.RespStatus != 0 {
		return seq(t, der(t, asn1.Enumerated(r.RespStatus)))
	}
	signer := r.Signer
	if signer == nil && len(r.Certs) > 0 {
		signer = r.Certs[0]
	}
	var parts [][]byte
	if r.Version != 0 {
		parts = append(parts, explicit(t, 0, der(t, r.Version)))
	}
	keyHash := make([]byte, sha1.Size)
	if signer != nil {
		h := sha1.Sum(keyBits(t, signer)) //nolint:gosec // see the import
		keyHash = h[:]
	}
	parts = append(parts, explicit(t, 2, der(t, keyHash)), der(t, r.ProducedAt, "generalized"))
	var singles [][]byte
	for _, s := range r.Singles {
		singles = append(singles, s.der(t))
	}
	parts = append(parts, seq(t, singles...))
	if len(r.Extensions) > 0 {
		parts = append(parts, explicit(t, 1, extensions(t, r.Extensions)))
	}
	tbs := seq(t, parts...)

	sigAlg, sigHash := r.SigAlg, r.SigHash
	if sigAlg == nil {
		sigAlg = OIDECDSASHA384
	}
	if sigHash == 0 {
		sigHash = crypto.SHA384
	}
	sig, err := ecdsa.SignASN1(rand.Reader, r.Key, sum(sigHash, tbs))
	if err != nil {
		t.Fatal(err)
	}
	if r.EditTBS != nil {
		r.EditTBS(tbs)
	}
	alg := [][]byte{der(t, sigAlg)}
	if r.SigParams != nil {
		alg = append(alg, r.SigParams)
	}
	basic := [][]byte{tbs, seq(t, alg...), der(t, asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)})}
	if len(r.Certs) > 0 {
		var certs [][]byte
		for _, c := range r.Certs {
			certs = append(certs, c.Raw)
		}
		basic = append(basic, explicit(t, 0, seq(t, certs...)))
	}
	typ := r.Type
	if typ == nil {
		typ = OIDOCSPBasic
	}
	return seq(t, der(t, asn1.Enumerated(0)), explicit(t, 0, seq(t, der(t, typ), der(t, seq(t, basic...)))))
}

// Responder is a delegated OCSP responder: a certificate issued by a CA for signing statuses, and its key.
type Responder struct {
	Cert *x509.Certificate
	Key  *ecdsa.PrivateKey
}

// KeyOf returns the private key of one of the synthetic CA certificates (Root, Identity, Prov); nil for any other.
func (c *CA) KeyOf(cert *x509.Certificate) *ecdsa.PrivateKey {
	switch {
	case cert.Equal(c.Root):
		return c.rootKey
	case cert.Equal(c.Identity):
		return c.identKey
	case cert.Equal(c.Prov):
		return c.provKey
	}
	return nil
}

// BromKey is the key of the device identity certificate: what a compromised card holds.
func (d *Device) BromKey() *ecdsa.PrivateKey { return d.bromKey }

// IssuedBy issues a certificate from tmpl for a new P-384 key, signed by issuer with signer.
func (c *CA) IssuedBy(t testing.TB, tmpl, issuer *x509.Certificate, signer *ecdsa.PrivateKey) Responder {
	t.Helper()
	k := key(t)
	if tmpl.SerialNumber == nil {
		tmpl.SerialNumber = c.next()
	}
	return Responder{mk(t, tmpl, issuer, &k.PublicKey, signer), k}
}

// NewResponder issues a responder certificate under one of the CA certificates, shaped like NVIDIA's (not a CA,
// digital signature, a critical extended key usage of OCSP signing, valid for three years around the tests' clock);
// edit, when not nil, changes the template first.
func (c *CA) NewResponder(t testing.TB, issuer *x509.Certificate, edit func(tmpl *x509.Certificate)) Responder {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: c.next(), Subject: pkix.Name{CommonName: "BATTLE-TEST OCSP Responder for " + issuer.Subject.CommonName},
		NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2029, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning},
		BasicConstraintsValid: true,
	}
	if edit != nil {
		edit(tmpl)
	}
	signer := c.KeyOf(issuer)
	if signer == nil {
		t.Fatalf("no key for issuer %q", issuer.Subject.CommonName)
	}
	return c.IssuedBy(t, tmpl, issuer, signer)
}

// NewResponderCurve is NewResponder with the responder's key on another curve than P-384.
func (c *CA) NewResponderCurve(t testing.TB, issuer *x509.Certificate, curve elliptic.Curve) Responder {
	t.Helper()
	r := c.NewResponder(t, issuer, nil)
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: c.next(), Subject: r.Cert.Subject, NotBefore: r.Cert.NotBefore, NotAfter: r.Cert.NotAfter,
		KeyUsage: r.Cert.KeyUsage, ExtKeyUsage: r.Cert.ExtKeyUsage, BasicConstraintsValid: true}
	return Responder{mk(t, tmpl, issuer, &k.PublicKey, c.KeyOf(issuer)), k}
}

// GoodResponse is what a correct responder answers about cert (issued by issuer, one of the CA certificates) for
// nonce at now: good, valid for a day, signed by a delegated responder of the issuing CA.
func (c *CA) GoodResponse(t testing.TB, cert, issuer *x509.Certificate, nonce []byte, now time.Time) OCSPResponse {
	t.Helper()
	r := c.responder(t, issuer)
	return OCSPResponse{
		Singles:    []OCSPSingle{{Cert: cert, Issuer: issuer, Reason: -1, ThisUpdate: now, NextUpdate: now.Add(24 * time.Hour)}},
		ProducedAt: now, Extensions: []pkix.Extension{OCSPNonceExt(t, nonce)}, Key: r.Key, Certs: []*x509.Certificate{r.Cert},
	}
}

// GoodOCSP returns the responses for a verified chain (leaf first, root last): one GoodResponse for every
// certificate between the leaf and the root, in chain order.
func (c *CA) GoodOCSP(t testing.TB, chain []*x509.Certificate, nonce []byte, now time.Time) [][]byte {
	t.Helper()
	var out [][]byte
	for i := 1; i+1 < len(chain); i++ {
		out = append(out, c.GoodResponse(t, chain[i], chain[i+1], nonce, now).DER(t))
	}
	return out
}

var (
	respMu     sync.Mutex
	responders = map[*CA]map[string]Responder{}
)

// responder returns the CA's standing responder for an issuer (one per issuer, as NVIDIA has).
func (c *CA) responder(t testing.TB, issuer *x509.Certificate) Responder {
	t.Helper()
	respMu.Lock()
	defer respMu.Unlock()
	if responders[c] == nil {
		responders[c] = map[string]Responder{}
	}
	r, ok := responders[c][string(issuer.Raw)]
	if !ok {
		r = c.NewResponder(t, issuer, nil)
		responders[c][string(issuer.Raw)] = r
	}
	return r
}

// OCSPService is an HTTP handler that answers OCSP requests about the synthetic PKI's certificates the way NVIDIA's
// responder does (one status per request, the request's nonce echoed), for the agent side's tests.
type OCSPService struct {
	CA  *CA
	Now func() time.Time
	// Revoked lists certificate serials (decimal) the service reports revoked.
	Revoked map[string]bool
	// Edit, when not nil, changes a response before it is encoded (a misbehaving responder).
	Edit func(r *OCSPResponse)
	// Status, when not 0, is the HTTP status the service answers with instead.
	Status int

	mu       sync.Mutex
	requests int
	t        testing.TB
}

// NewOCSPService returns the service for ca with the given clock.
func (c *CA) NewOCSPService(t testing.TB, now func() time.Time) *OCSPService {
	return &OCSPService{CA: c, Now: now, Revoked: map[string]bool{}, t: t}
}

// Requests is the number of requests answered so far.
func (s *OCSPService) Requests() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requests
}

// The request structures of RFC 6960 §4.1.1, as the service reads them.
type (
	reqCertID struct {
		HashAlgorithm pkix.AlgorithmIdentifier
		NameHash      []byte
		IssuerKeyHash []byte
		SerialNumber  *big.Int
	}
	reqSingle struct {
		Cert reqCertID
	}
	reqTBS struct {
		Version     int `asn1:"explicit,tag:0,default:0,optional"`
		RequestList []reqSingle
		Extensions  []pkix.Extension `asn1:"explicit,tag:2,optional"`
	}
	reqOCSP struct {
		TBS reqTBS
	}
)

func (s *OCSPService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.requests++
	s.mu.Unlock()
	if s.Status != 0 {
		http.Error(w, "unavailable", s.Status)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	if err != nil || r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/ocsp-request" {
		http.Error(w, "want a POST of application/ocsp-request", http.StatusBadRequest)
		return
	}
	var req reqOCSP
	if rest, err := asn1.Unmarshal(body, &req); err != nil || len(rest) != 0 || len(req.TBS.RequestList) != 1 {
		w.Header().Set("Content-Type", "application/ocsp-response")
		_, _ = w.Write(OCSPResponse{RespStatus: 1}.DER(s.t)) // malformedRequest
		return
	}
	id := req.TBS.RequestList[0].Cert
	var issuer *x509.Certificate
	for _, c := range []*x509.Certificate{s.CA.Prov, s.CA.Identity, s.CA.Root} {
		if string(sum(crypto.SHA384, c.RawSubject)) == string(id.NameHash) && string(sum(crypto.SHA384, keyBits(s.t, c))) == string(id.IssuerKeyHash) {
			issuer = c
		}
	}
	w.Header().Set("Content-Type", "application/ocsp-response")
	if issuer == nil {
		_, _ = w.Write(OCSPResponse{RespStatus: 6}.DER(s.t)) // unauthorized: not a CA this responder serves
		return
	}
	now := s.Now()
	resp := s.CA.GoodResponse(s.t, &x509.Certificate{SerialNumber: id.SerialNumber}, issuer, nil, now)
	resp.Extensions = nil
	for _, e := range req.TBS.Extensions {
		if e.Id.Equal(OIDOCSPNonce) {
			resp.Extensions = []pkix.Extension{{Id: OIDOCSPNonce, Value: e.Value}}
		}
	}
	if s.Revoked[id.SerialNumber.String()] {
		resp.Singles[0].Status, resp.Singles[0].RevokedAt, resp.Singles[0].Reason = OCSPRevoked, now.Add(-time.Hour), 1
	}
	if s.Edit != nil {
		s.Edit(&resp)
	}
	_, _ = w.Write(resp.DER(s.t))
}
