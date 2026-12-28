// Package nvocsp checks the certificates of an NVIDIA GPU's attestation chain for revocation with OCSP responses
// (RFC 6960) that the agent staples into its evidence, so the server makes no network call.
//
// The agent asks NVIDIA's OCSP responder about every certificate of the chain but the leaf and the root, with a
// nonce derived from the server's challenge (Fetcher), and sends the responses along. The server verifies each one
// offline (Verify):
//
//   - it is a successful basic response with exactly one status, for exactly this certificate: the CertID's issuer
//     name hash, issuer key hash (SHA-384) and serial number are those of the certificate and of its issuer in the
//     chain the server has verified;
//   - the status is good (revoked, a certificate hold included, and unknown are refused);
//   - it carries the nonce of this attestation, so the responder produced it after the server issued its challenge;
//   - it is signed (ECDSA P-384 over SHA-384) by the issuing CA itself or by a responder certificate that the same CA
//     issued for OCSP signing and that is valid now (RFC 6960 §4.2.2.2); NVIDIA uses such a responder at every level;
//   - its validity window contains now.
//
// What a pass says: when this attestation ran, NVIDIA had not revoked the device identity certificate or any
// intermediate CA above it. What it does not say is in docs/DESIGN.md §14; the points that matter most: NVIDIA's
// responder answers good for a device serial number it has never issued, so good means "not revoked" (that the
// certificate was issued is what the chain's signatures show); the leaf certificate, which the device issues to
// itself, has no responder and is not covered; and the responder's own certificate is not checked for revocation
// (NVIDIA marks it as not to be checked).
package nvocsp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"time"
)

const (
	// ResponderURL is NVIDIA's OCSP responder for device certificates.
	ResponderURL = "https://ocsp.ndis.nvidia.com/"
	// NonceLen is the length of the nonce in a request and its response (the most RFC 8954 allows).
	NonceLen = 32
	// MaxResponseSize bounds one DER response (NVIDIA's are about 1.1 KiB, with the responder certificate inside).
	MaxResponseSize = 4 << 10
	// MaxResponses is the most responses one GPU can need: a chain of pkg/nvgpu's MaxChainCerts certificates under
	// the pinned root, every one but the leaf. Real chains need three.
	MaxResponses = 7
	// Skew is how far a responder's clock may be ahead of the verifier's.
	Skew = 5 * time.Minute
	// maxEmbeddedCerts bounds the certificates looked at inside one response (NVIDIA sends one).
	maxEmbeddedCerts = 4
)

var (
	oidBasicResponse = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}
	oidNonce         = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 2}
	oidSHA384        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidECDSASHA384   = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
)

// ErrRevoked is in the chain of the error Verify returns when the responder reports a certificate revoked.
var ErrRevoked = errors.New("certificate revoked")

// The structures of RFC 6960 §4.1.1 and §4.2.1, as encoding/asn1 reads and writes them.
type (
	certID struct {
		HashAlgorithm pkix.AlgorithmIdentifier
		NameHash      []byte
		IssuerKeyHash []byte
		SerialNumber  *big.Int
	}
	singleRequest struct {
		Cert certID
	}
	tbsRequest struct {
		Version     int `asn1:"explicit,tag:0,default:0,optional"`
		RequestList []singleRequest
		Extensions  []pkix.Extension `asn1:"explicit,tag:2,optional"`
	}
	ocspRequest struct {
		TBSRequest tbsRequest
	}
	ocspResponse struct {
		Status   asn1.Enumerated
		Response responseBytes `asn1:"explicit,tag:0,optional"`
	}
	responseBytes struct {
		ResponseType asn1.ObjectIdentifier
		Response     []byte
	}
	basicResponse struct {
		TBSResponseData    responseData
		SignatureAlgorithm pkix.AlgorithmIdentifier
		Signature          asn1.BitString
		Certificates       []asn1.RawValue `asn1:"explicit,tag:0,optional"`
	}
	responseData struct {
		Raw                asn1.RawContent
		Version            int `asn1:"optional,default:0,explicit,tag:0"`
		RawResponderID     asn1.RawValue
		ProducedAt         time.Time `asn1:"generalized"`
		Responses          []singleResponse
		ResponseExtensions []pkix.Extension `asn1:"explicit,tag:1,optional"`
	}
	// The status is a CHOICE of [0] good, [1] revoked, [2] unknown: one element, told apart by its tag (certStatus).
	// Reading it as three optional fields would let a response carry two of them.
	singleResponse struct {
		CertID           certID
		Status           asn1.RawValue
		ThisUpdate       time.Time        `asn1:"generalized"`
		NextUpdate       time.Time        `asn1:"generalized,explicit,tag:0,optional"`
		SingleExtensions []pkix.Extension `asn1:"explicit,tag:1,optional"`
	}
	revokedInfo struct {
		RevocationTime time.Time       `asn1:"generalized"`
		Reason         asn1.Enumerated `asn1:"explicit,tag:0,optional"`
	}
)

// responseStatus names an OCSPResponseStatus other than successful (RFC 6960 §4.2.1).
func responseStatus(s asn1.Enumerated) string {
	switch s {
	case 1:
		return "malformedRequest"
	case 2:
		return "internalError"
	case 3:
		return "tryLater"
	case 5:
		return "sigRequired"
	case 6:
		return "unauthorized"
	}
	return fmt.Sprintf("status %d", int(s))
}

// reason names a CRLReason (RFC 5280 §5.3.1).
func reason(r asn1.Enumerated) string {
	names := map[asn1.Enumerated]string{0: "unspecified", 1: "keyCompromise", 2: "cACompromise", 3: "affiliationChanged",
		4: "superseded", 5: "cessationOfOperation", 6: "certificateHold", 8: "removeFromCRL", 9: "privilegeWithdrawn", 10: "aACompromise"}
	if n, ok := names[r]; ok {
		return n
	}
	return fmt.Sprintf("reason %d", int(r))
}

// Pair is a certificate to check and the certificate of the CA that issued it.
type Pair struct {
	Cert, Issuer *x509.Certificate
}

// Pairs returns what a GPU chain (leaf first, root last) needs responses for, in order: every certificate but the
// leaf, which the device issues to itself and no responder knows, and the root.
func Pairs(chain []*x509.Certificate) []Pair {
	var out []Pair
	for i := 1; i+1 < len(chain); i++ {
		out = append(out, Pair{chain[i], chain[i+1]})
	}
	return out
}

// issuerHashes are the SHA-384 hashes a CertID carries: of the issuer's DER subject name and of its public key (the
// content of the subjectPublicKey BIT STRING).
func issuerHashes(issuer *x509.Certificate) (name, key []byte, err error) {
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if rest, err := asn1.Unmarshal(issuer.RawSubjectPublicKeyInfo, &spki); err != nil || len(rest) != 0 {
		return nil, nil, fmt.Errorf("issuer %q: its public key does not parse", issuer.Subject.CommonName)
	}
	n := sha512.Sum384(issuer.RawSubject)
	k := sha512.Sum384(spki.PublicKey.RightAlign())
	return n[:], k[:], nil
}

// nonceExtension is the nonce as the extension's value: an OCTET STRING (RFC 8954).
func nonceExtension(nonce []byte) ([]byte, error) {
	if len(nonce) != NonceLen {
		return nil, fmt.Errorf("OCSP nonce is %d bytes, want %d", len(nonce), NonceLen)
	}
	return asn1.Marshal(nonce)
}

// Request builds the DER request about cert, issued by issuer, with the nonce: one CertID with SHA-384 hashes, as
// NVIDIA's own verifiers send it.
func Request(cert, issuer *x509.Certificate, nonce []byte) ([]byte, error) {
	name, key, err := issuerHashes(issuer)
	if err != nil {
		return nil, err
	}
	nv, err := nonceExtension(nonce)
	if err != nil {
		return nil, err
	}
	if cert.SerialNumber == nil || cert.SerialNumber.Sign() < 0 {
		return nil, fmt.Errorf("certificate %q has no usable serial number", cert.Subject.CommonName)
	}
	return asn1.Marshal(ocspRequest{tbsRequest{
		RequestList: []singleRequest{{certID{pkix.AlgorithmIdentifier{Algorithm: oidSHA384, Parameters: asn1.NullRawValue}, name, key, cert.SerialNumber}}},
		Extensions:  []pkix.Extension{{Id: oidNonce, Value: nv}},
	}})
}

// Status is what one verified response says about a certificate that is not revoked.
type Status struct {
	Subject    string    // the certificate's common name
	Serial     string    // its serial number, upper-case hex
	Responder  string    // common name of the certificate whose key signed the response
	ProducedAt time.Time // when the responder signed it
	ThisUpdate time.Time
	NextUpdate time.Time // zero: the response names none
}

// Verify checks the stapled responses of one GPU against its verified chain (leaf first, root last, as pkg/nvgpu
// returns it): one response for each of Pairs(chain), in that order, each for this nonce and good at now. Nothing is
// taken from a response before its signature has been verified, except to find out who may have signed it.
func Verify(chain []*x509.Certificate, responses [][]byte, nonce []byte, now time.Time) ([]Status, error) {
	pairs := Pairs(chain)
	if len(pairs) == 0 {
		return nil, fmt.Errorf("a chain of %d certificates has none between the leaf and the root to check", len(chain))
	}
	if len(responses) != len(pairs) {
		return nil, fmt.Errorf("%d OCSP responses for a chain that needs %d (every certificate but the leaf and the root, in chain order)",
			len(responses), len(pairs))
	}
	out := make([]Status, 0, len(pairs))
	for i, p := range pairs {
		st, err := verifyOne(responses[i], p, nonce, now)
		if err != nil {
			return nil, fmt.Errorf("OCSP response %d, for %q (serial %X): %w", i, p.Cert.Subject.CommonName, p.Cert.SerialNumber, err)
		}
		out = append(out, *st)
	}
	return out, nil
}

func verifyOne(raw []byte, p Pair, nonce []byte, now time.Time) (*Status, error) {
	if len(raw) == 0 || len(raw) > MaxResponseSize {
		return nil, fmt.Errorf("response is %d bytes (1-%d)", len(raw), MaxResponseSize)
	}
	var outer ocspResponse
	rest, err := asn1.Unmarshal(raw, &outer)
	if err != nil {
		return nil, fmt.Errorf("not an OCSP response: %w", err)
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("not an OCSP response: %d trailing bytes", len(rest))
	}
	if outer.Status != 0 {
		return nil, fmt.Errorf("the responder did not answer: %s", responseStatus(outer.Status))
	}
	if !outer.Response.ResponseType.Equal(oidBasicResponse) {
		return nil, fmt.Errorf("response type %v is not a basic OCSP response", outer.Response.ResponseType)
	}
	var basic basicResponse
	if rest, err = asn1.Unmarshal(outer.Response.Response, &basic); err != nil {
		return nil, fmt.Errorf("not a basic OCSP response: %w", err)
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("not a basic OCSP response: %d trailing bytes", len(rest))
	}
	// The envelope around the response data is not signed, and encoding/asn1 reads it leniently: it ignores the
	// length of an explicit tag and any element after the ones it knows. A response is therefore held to the one DER
	// encoding of what was read from it (RFC 6960 Appendix A.1 sends DER). What the envelope may then hold besides
	// the signature is checked below: no algorithm parameters, and certificates of the issuing CA only.
	if b, err := asn1.Marshal(basic); err != nil || !bytes.Equal(b, outer.Response.Response) {
		return nil, errors.New("the response is not the DER encoding of its content (its unsigned envelope carries something else)")
	}
	if b, err := asn1.Marshal(outer); err != nil || !bytes.Equal(b, raw) {
		return nil, errors.New("the response is not the DER encoding of its content (its unsigned envelope carries something else)")
	}

	// Who signed it: the issuing CA, or a responder that CA issued for OCSP signing.
	if !basic.SignatureAlgorithm.Algorithm.Equal(oidECDSASHA384) {
		return nil, fmt.Errorf("signature algorithm %v is not ecdsa-with-SHA384", basic.SignatureAlgorithm.Algorithm)
	}
	if len(basic.SignatureAlgorithm.Parameters.FullBytes) != 0 { // RFC 5758 §3.2: absent for ECDSA; and unsigned here
		return nil, errors.New("the signature algorithm carries parameters (ecdsa-with-SHA384 has none)")
	}
	if basic.Signature.BitLength%8 != 0 {
		return nil, errors.New("the signature is not a whole number of bytes")
	}
	signer, err := authorizedSigner(basic.Certificates, p.Issuer, basic.TBSResponseData.Raw, basic.Signature.Bytes, now)
	if err != nil {
		return nil, err
	}

	// From here on the response data is authentic.
	d := basic.TBSResponseData
	if d.Version != 0 {
		return nil, fmt.Errorf("response data version %d", d.Version+1)
	}
	if len(d.Responses) != 1 {
		return nil, fmt.Errorf("%d certificate statuses in the response, want 1", len(d.Responses))
	}
	s := d.Responses[0]

	// For this certificate, of this issuer. The serial alone is not enough: NVIDIA's responder answers good for a
	// device serial it does not know, so a response about the same serial under another NVIDIA CA must not pass.
	name, key, err := issuerHashes(p.Issuer)
	if err != nil {
		return nil, err
	}
	if !s.CertID.HashAlgorithm.Algorithm.Equal(oidSHA384) {
		return nil, fmt.Errorf("CertID hash algorithm %v is not SHA-384", s.CertID.HashAlgorithm.Algorithm)
	}
	if !bytes.Equal(s.CertID.NameHash, name) || !bytes.Equal(s.CertID.IssuerKeyHash, key) {
		return nil, fmt.Errorf("the response is about a certificate of another issuer than %q", p.Issuer.Subject.CommonName)
	}
	if s.CertID.SerialNumber == nil || s.CertID.SerialNumber.Cmp(p.Cert.SerialNumber) != 0 {
		return nil, fmt.Errorf("the response is about serial %X", s.CertID.SerialNumber)
	}

	// The status: good, and nothing else.
	if err := certStatus(s.Status); err != nil {
		return nil, err
	}

	// For this attestation: the nonce, once, among the response's extensions.
	want, err := nonceExtension(nonce)
	if err != nil {
		return nil, err
	}
	nonces := 0
	for _, e := range d.ResponseExtensions {
		switch {
		case e.Id.Equal(oidNonce):
			nonces++
			if !bytes.Equal(e.Value, want) {
				return nil, errors.New("the response's nonce is not the one of this attestation (a response to another request)")
			}
		case e.Critical:
			return nil, fmt.Errorf("critical extension %v is not understood", e.Id)
		}
	}
	for _, e := range s.SingleExtensions {
		if e.Critical {
			return nil, fmt.Errorf("critical extension %v is not understood", e.Id)
		}
	}
	if nonces != 1 {
		return nil, fmt.Errorf("%d nonce extensions in the response, want 1 (the nonce ties it to this attestation)", nonces)
	}

	// Current.
	if s.ThisUpdate.After(now.Add(Skew)) || d.ProducedAt.After(now.Add(Skew)) {
		return nil, fmt.Errorf("the response is from the future (produced %s, thisUpdate %s, the clock says %s)",
			d.ProducedAt.UTC().Format(time.RFC3339), s.ThisUpdate.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	}
	if !s.NextUpdate.IsZero() && !now.Before(s.NextUpdate) {
		return nil, fmt.Errorf("the response expired at %s (the clock says %s)", s.NextUpdate.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	}
	return &Status{Subject: p.Cert.Subject.CommonName, Serial: fmt.Sprintf("%X", p.Cert.SerialNumber), Responder: signer.Subject.CommonName,
		ProducedAt: d.ProducedAt, ThisUpdate: s.ThisUpdate, NextUpdate: s.NextUpdate}, nil
}

// certStatus reads the CertStatus CHOICE of RFC 6960 §4.2.1 by its tag and returns nil for good only:
//
//	good    [0] IMPLICIT NULL
//	revoked [1] IMPLICIT RevokedInfo
//	unknown [2] IMPLICIT UnknownInfo (NULL)
//
// A status tagged revoked is a revocation whatever its content says (a revocation time that does not parse, or the
// year 1, is still a revocation).
func certStatus(st asn1.RawValue) error {
	if st.Class != asn1.ClassContextSpecific {
		return fmt.Errorf("the response carries no certificate status (class %d, tag %d)", st.Class, st.Tag)
	}
	switch st.Tag {
	case 0:
		if st.IsCompound || len(st.Bytes) != 0 {
			return errors.New("the response's good status is not empty")
		}
		return nil
	case 1:
		var info revokedInfo
		if rest, err := asn1.UnmarshalWithParams(st.FullBytes, &info, "tag:1"); err != nil || len(rest) != 0 {
			return fmt.Errorf("%w by NVIDIA (the revocation details do not parse)", ErrRevoked)
		}
		return fmt.Errorf("%w by NVIDIA on %s (%s)", ErrRevoked, info.RevocationTime.UTC().Format(time.RFC3339), reason(info.Reason))
	case 2:
		return errors.New("the responder does not know the certificate (status unknown)")
	}
	return fmt.Errorf("the response carries no certificate status this verifier knows (tag %d)", st.Tag)
}

// signedBy reports whether sig is c's ECDSA P-384 signature over the SHA-384 digest of tbs.
func signedBy(c *x509.Certificate, tbs, sig []byte) error {
	pub, ok := c.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P384() {
		return errors.New("its key is not ECDSA P-384")
	}
	return c.CheckSignature(x509.ECDSAWithSHA384, tbs, sig)
}

// authorizedSigner returns the certificate whose key signed tbs and that may speak for issuer's certificates (RFC
// 6960 §4.2.2.2): issuer itself, or a certificate inside the response that issuer issued directly, that names OCSP
// signing among its extended key usages and that is valid at now.
func authorizedSigner(embedded []asn1.RawValue, issuer *x509.Certificate, tbs, sig []byte, now time.Time) (*x509.Certificate, error) {
	if len(embedded) > maxEmbeddedCerts {
		return nil, fmt.Errorf("%d certificates in the response, limit %d", len(embedded), maxEmbeddedCerts)
	}
	// The list is outside the signature. It may hold certificates that the issuing CA signed (the responder's), or
	// the CA's own, and nothing else: an element that is no certificate, or a certificate of another issuer, would
	// be bytes of anybody's choosing inside an accepted response.
	certs := make([]*x509.Certificate, 0, len(embedded))
	for i, e := range embedded {
		c, err := x509.ParseCertificate(e.FullBytes)
		if err != nil {
			return nil, fmt.Errorf("the response's certificate list holds something that is not a certificate (element %d): %w", i, err)
		}
		if !bytes.Equal(c.Raw, issuer.Raw) {
			if err := c.CheckSignatureFrom(issuer); err != nil {
				return nil, fmt.Errorf("the response is not signed by %q or by a responder it issued: %q in the response is not a "+
					"certificate that %q issued: %w", issuer.Subject.CommonName, c.Subject.CommonName, issuer.Subject.CommonName, err)
			}
		}
		certs = append(certs, c)
	}
	if signedBy(issuer, tbs, sig) == nil {
		return issuer, nil
	}
	roots := x509.NewCertPool()
	roots.AddCert(issuer)
	var why []string
	for _, c := range certs {
		// The usage must be named: a certificate without extended key usages (a device identity certificate, which
		// the same CA issues) is good for any usage in the path check below, and must not sign a status.
		if !slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageOCSPSigning) {
			why = append(why, fmt.Sprintf("%q does not name OCSP signing among its extended key usages", c.Subject.CommonName))
			continue
		}
		// One step to the issuing CA, nothing in between; the standard path checks apply (the CA's signature,
		// validity at now, critical extensions, key usage).
		if _, err := c.Verify(x509.VerifyOptions{Roots: roots, Intermediates: x509.NewCertPool(), CurrentTime: now,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}}); err != nil {
			why = append(why, fmt.Sprintf("%q is not a responder that %q issued and that is valid now: %v",
				c.Subject.CommonName, issuer.Subject.CommonName, err))
			continue
		}
		if err := signedBy(c, tbs, sig); err != nil {
			why = append(why, fmt.Sprintf("the signature does not verify with %q: %v", c.Subject.CommonName, err))
			continue
		}
		return c, nil
	}
	if len(why) == 0 {
		why = append(why, "it carries no responder certificate")
	}
	return nil, fmt.Errorf("the response is not signed by %q or by a responder it issued: %s", issuer.Subject.CommonName, why[0])
}

// Fetcher asks an OCSP responder on the agent's side. One Fetcher serves one attestation: answers are kept by
// certificate, so the intermediates that several GPUs share are asked about once.
type Fetcher struct {
	// Client makes the requests (NewClient).
	Client *http.Client
	// URL is the responder (ResponderURL).
	URL string
	// Nonce goes into every request; the server expects it in every response.
	Nonce []byte
	// Now is the clock for the check of what came back (nil: time.Now).
	Now func() time.Time

	answers map[string][]byte
}

// NewClient returns an HTTP client for a responder: a timeout for each exchange, and redirects followed over HTTPS
// and to the responder's own host only. A response is not trusted for the channel it came over; the request does
// name the device (its certificate serial) and carries the attestation's nonce, which is why it does not travel in
// the clear and is not sent on to a host the operator did not configure.
func NewClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 3 {
			return errors.New("stopped after 3 redirects")
		}
		if req.URL.Scheme != "https" {
			return fmt.Errorf("refusing a redirect to %s://%s: not HTTPS", req.URL.Scheme, req.URL.Host)
		}
		if first := via[0].URL; req.URL.Host != first.Host {
			return fmt.Errorf("refusing a redirect from %s to another host, %s", first.Host, req.URL.Host)
		}
		return nil
	}}
}

// CheckURL refuses a responder URL that is not HTTPS.
func CheckURL(u string) error {
	if pu, err := url.Parse(u); err != nil || pu.Scheme != "https" || pu.Host == "" || pu.User != nil {
		return fmt.Errorf("OCSP responder URL %q is not an https URL", u)
	}
	return nil
}

// Chain returns the responses to staple for one GPU's verified chain (leaf first, root last: nvgpu's
// Verifier.VerifiedChain): one for each of Pairs, in order. Each is verified here as the server will verify it, so
// that a revoked certificate, an unreachable responder or a wrong clock shows in the agent's own log.
func (f *Fetcher) Chain(ctx context.Context, certs []*x509.Certificate) ([][]byte, error) {
	pairs := Pairs(certs)
	if len(pairs) == 0 || len(pairs) > MaxResponses {
		return nil, fmt.Errorf("a chain of %d certificates: want 3-%d (leaf, certificates to check, root)", len(certs), MaxResponses+2)
	}
	if err := CheckURL(f.URL); err != nil {
		return nil, err
	}
	now := time.Now()
	if f.Now != nil {
		now = f.Now()
	}
	var out [][]byte
	for _, p := range pairs {
		name, key, err := issuerHashes(p.Issuer)
		if err != nil {
			return nil, err
		}
		id := hex.EncodeToString(name) + hex.EncodeToString(key) + p.Cert.SerialNumber.Text(16)
		raw, known := f.answers[id]
		if !known {
			if raw, err = f.ask(ctx, p); err != nil {
				return nil, fmt.Errorf("OCSP for %q (serial %X): %w", p.Cert.Subject.CommonName, p.Cert.SerialNumber, err)
			}
			if _, err := verifyOne(raw, p, f.Nonce, now); err != nil {
				return nil, fmt.Errorf("OCSP for %q (serial %X): %w", p.Cert.Subject.CommonName, p.Cert.SerialNumber, err)
			}
			if f.answers == nil {
				f.answers = map[string][]byte{}
			}
			f.answers[id] = raw
		}
		out = append(out, raw)
	}
	return out, nil
}

func (f *Fetcher) ask(ctx context.Context, p Pair) ([]byte, error) {
	der, err := Request(p.Cert, p.Issuer, f.Nonce)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.URL, bytes.NewReader(der))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/ocsp-request")
	req.Header.Set("Accept", "application/ocsp-response")
	resp, err := f.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the responder answered HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseSize+1))
	if err != nil {
		return nil, err
	}
	if len(body) > MaxResponseSize {
		return nil, fmt.Errorf("the responder's answer is over %d bytes", MaxResponseSize)
	}
	return body, nil
}
