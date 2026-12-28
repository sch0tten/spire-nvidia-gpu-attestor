package tdx

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/google/go-tdx-guest/pcs"
	"github.com/google/go-tdx-guest/verify/trust"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/jsonstrict"
)

// BundleFormat is the version of the collateral file layout.
const BundleFormat = 1

// MaxBundleSize bounds one collateral file (Intel's responses are a few KiB each; the PCK CRL grows over time).
const MaxBundleSize = 4 << 20

// Bundle is one platform family's Intel collateral, saved from Intel's PCS (cmd/tdx-collateral fetch) so the server
// never calls Intel during an attestation. Bodies are kept byte for byte: Intel signs the raw tcbInfo and
// enclaveIdentity JSON inside them. Those signatures and the CRLs' are verified when the file is loaded, and again by
// go-tdx-guest at every attestation.
type Bundle struct {
	Format    int    `json:"format"`
	FetchedAt string `json:"fetched_at"` // RFC 3339, informational
	// FMSPC (6 bytes, lower-case hex) names the platform family the TCB info is for; CA is the PCK CA ("platform" or
	// "processor") whose CRL this bundle carries.
	FMSPC string `json:"fmspc"`
	CA    string `json:"ca"`
	// Note is free text (e.g. "SYNTHETIC" for test bundles); never interpreted.
	Note       string   `json:"note,omitempty"`
	TCBInfo    Response `json:"tcb_info"`
	QEIdentity Response `json:"qe_identity"`
	PCKCRL     Response `json:"pck_crl"`
	RootCACRL  Response `json:"root_ca_crl"`
}

// Response is one PCS response: the URL it came from, the issuer chain Intel sends in a response header (URL-decoded
// PEM: signing certificate, then root), and the exact body.
type Response struct {
	URL         string `json:"url"`
	IssuerChain string `json:"issuer_chain,omitempty"`
	Body        []byte `json:"body"`
}

var bundleKeys = map[string]bool{
	"format": true, "fetched_at": true, "fmspc": true, "ca": true, "note": true,
	"tcb_info": true, "qe_identity": true, "pck_crl": true, "root_ca_crl": true,
	"url": true, "issuer_chain": true, "body": true,
}

// loaded is a checked bundle with what the verifier needs parsed out of it.
type loaded struct {
	Bundle
	path    string
	tcbInfo pcs.TdxTcbInfo
	qeID    pcs.QeIdentity
	pckCRL  *x509.RevocationList
	rootCRL *x509.RevocationList
}

// Store holds the collateral for every platform family the server accepts, keyed by FMSPC.
type Store struct {
	byFMSPC map[string]*loaded
}

// LoadStore reads collateral files. Each must be a valid bundle whose issuer chains lead to roots; files for the same
// FMSPC twice are refused (which one wins would be undefined).
func LoadStore(roots *x509.CertPool, paths ...string) (*Store, error) {
	if len(paths) == 0 {
		return nil, errors.New("no Intel collateral file")
	}
	s := &Store{byFMSPC: map[string]*loaded{}}
	for _, p := range paths {
		l, err := loadBundle(p, roots)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		if prev, dup := s.byFMSPC[l.FMSPC]; dup {
			return nil, fmt.Errorf("%s: FMSPC %s already loaded from %s", p, l.FMSPC, prev.path)
		}
		s.byFMSPC[l.FMSPC] = l
	}
	return s, nil
}

// FMSPCs returns the platform families in the store.
func (s *Store) FMSPCs() []string {
	var out []string
	for f := range s.byFMSPC {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

// NextUpdate returns the earliest time at which some collateral of the store stops being current (TCB info, QE
// identity or a CRL past its nextUpdate, or an issuer certificate expired): attestations fail from then on until the
// operator fetches fresh collateral.
func (s *Store) NextUpdate() (time.Time, string) {
	var t time.Time
	var what string
	for _, l := range s.byFMSPC {
		for name, u := range l.deadlines() {
			if t.IsZero() || u.Before(t) {
				t, what = u, l.FMSPC+" "+name
			}
		}
	}
	return t, what
}

// stale returns the first document (by name) whose nextUpdate is not after now, or "".
func (l *loaded) stale(now time.Time) (string, time.Time) {
	d := l.deadlines()
	names := make([]string, 0, len(d))
	for n := range d {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if !now.Before(d[n]) {
			return n, d[n]
		}
	}
	return "", time.Time{}
}

func (l *loaded) deadlines() map[string]time.Time {
	return map[string]time.Time{
		"tcb_info.nextUpdate":    l.tcbInfo.TcbInfo.NextUpdate,
		"qe_identity.nextUpdate": l.qeID.EnclaveIdentity.NextUpdate,
		"pck_crl.nextUpdate":     l.pckCRL.NextUpdate,
		"root_ca_crl.nextUpdate": l.rootCRL.NextUpdate,
	}
}

// DecodeBundle parses a collateral file strictly (exact keys, each once, no trailing data).
func DecodeBundle(raw []byte) (*Bundle, error) {
	if len(raw) > MaxBundleSize {
		return nil, fmt.Errorf("collateral file is %d bytes, limit %d", len(raw), MaxBundleSize)
	}
	if err := jsonstrict.CheckKeys(raw, bundleKeys); err != nil {
		return nil, err
	}
	b := new(Bundle)
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(b); err != nil {
		return nil, err
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data after the JSON value")
	}
	return b, nil
}

func loadBundle(path string, roots *x509.CertPool) (*loaded, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, MaxBundleSize+1))
	if err != nil {
		return nil, err
	}
	b, err := DecodeBundle(raw)
	if err != nil {
		return nil, err
	}
	l, err := check(b, roots)
	if err != nil {
		return nil, err
	}
	l.path = path
	return l, nil
}

// check validates a bundle's shape, verifies its signatures and parses it: the issuer chains lead to roots, Intel's
// signatures over the TCB info and the QE identity verify with their chains' signing certificates, and each CRL is
// signed by the CA it is for. go-tdx-guest verifies the same bytes again at every attestation; checking here makes a
// file that was edited or damaged after the fetch fail at configuration (and in `tdx-collateral check`) rather than
// at the first attestation (v0.3.0 audit, A5, docs/REVIEWS.md). Validity periods are not checked here: they depend
// on the attestation clock (stale, and go-tdx-guest).
func check(b *Bundle, roots *x509.CertPool) (*loaded, error) {
	if b.Format != BundleFormat {
		return nil, fmt.Errorf("collateral format %d, this version reads %d", b.Format, BundleFormat)
	}
	if fm, err := hex.DecodeString(b.FMSPC); err != nil || len(fm) != 6 || b.FMSPC != strings.ToLower(b.FMSPC) {
		return nil, fmt.Errorf("fmspc %q is not 6 bytes in lower-case hex", b.FMSPC)
	}
	if b.CA != "platform" && b.CA != "processor" {
		return nil, fmt.Errorf("ca %q: want \"platform\" or \"processor\"", b.CA)
	}
	signers := map[string]*x509.Certificate{} // the signing certificate of each response's issuer chain
	var rootCA *x509.Certificate              // the pinned root, as the issuer chains carry it
	for _, r := range []struct {
		name, want string
		got        Response
		chain      bool
	}{
		{"tcb_info", pcs.TcbInfoURL(b.FMSPC), b.TCBInfo, true},
		{"qe_identity", pcs.QeIdentityURL(), b.QEIdentity, true},
		{"pck_crl", pcs.PckCrlURL(b.CA), b.PCKCRL, true},
		{"root_ca_crl", "", b.RootCACRL, false},
	} {
		if r.want != "" && r.got.URL != r.want {
			return nil, fmt.Errorf("%s: url %q, want %q", r.name, r.got.URL, r.want)
		}
		if u, err := url.Parse(r.got.URL); err != nil || u.Scheme != "https" || u.Host == "" {
			return nil, fmt.Errorf("%s: url %q is not an https URL", r.name, r.got.URL)
		}
		if len(r.got.Body) == 0 {
			return nil, fmt.Errorf("%s: empty body", r.name)
		}
		if r.chain {
			signer, root, err := checkIssuerChain(r.got.IssuerChain, roots)
			if err != nil {
				return nil, fmt.Errorf("%s issuer chain: %w", r.name, err)
			}
			signers[r.name], rootCA = signer, root
		} else if r.got.IssuerChain != "" {
			return nil, fmt.Errorf("%s: unexpected issuer chain", r.name)
		}
	}
	for _, d := range []struct {
		name, key string
		body      []byte
	}{
		{"tcb_info", "tcbInfo", b.TCBInfo.Body},
		{"qe_identity", "enclaveIdentity", b.QEIdentity.Body},
	} {
		if err := signedShape(d.body, d.key); err != nil {
			return nil, fmt.Errorf("%s: %w", d.name, err)
		}
		if err := verifySigned(d.body, d.key, signers[d.name]); err != nil {
			return nil, fmt.Errorf("%s: Intel's signature: %w", d.name, err)
		}
	}
	l := &loaded{Bundle: *b}
	if err := json.Unmarshal(b.TCBInfo.Body, &l.tcbInfo); err != nil {
		return nil, fmt.Errorf("tcb_info: %w", err)
	}
	if !strings.EqualFold(l.tcbInfo.TcbInfo.Fmspc, b.FMSPC) {
		return nil, fmt.Errorf("tcb_info is for FMSPC %q, the bundle says %q", l.tcbInfo.TcbInfo.Fmspc, b.FMSPC)
	}
	if l.tcbInfo.TcbInfo.ID != "TDX" {
		return nil, fmt.Errorf("tcb_info id %q: want TDX (an SGX TCB info is not TDX collateral)", l.tcbInfo.TcbInfo.ID)
	}
	if err := json.Unmarshal(b.QEIdentity.Body, &l.qeID); err != nil {
		return nil, fmt.Errorf("qe_identity: %w", err)
	}
	if l.qeID.EnclaveIdentity.ID != "TD_QE" {
		return nil, fmt.Errorf("qe_identity id %q: want TD_QE", l.qeID.EnclaveIdentity.ID)
	}
	var err error
	if l.pckCRL, err = x509.ParseRevocationList(b.PCKCRL.Body); err != nil {
		return nil, fmt.Errorf("pck_crl: %w", err)
	}
	if l.rootCRL, err = x509.ParseRevocationList(b.RootCACRL.Body); err != nil {
		return nil, fmt.Errorf("root_ca_crl: %w", err)
	}
	// The PCK CRL is issued by the PCK CA (the signing certificate of its issuer chain), the root CA CRL by the root.
	if err := l.pckCRL.CheckSignatureFrom(signers["pck_crl"]); err != nil {
		return nil, fmt.Errorf("pck_crl: not signed by the PCK CA of its issuer chain (%s): %w", signers["pck_crl"].Subject.CommonName, err)
	}
	if err := l.rootCRL.CheckSignatureFrom(rootCA); err != nil {
		return nil, fmt.Errorf("root_ca_crl: not signed by the pinned root: %w", err)
	}
	return l, nil
}

// verifySigned verifies Intel's signature in a PCS body {"<key>": {...}, "signature": "<hex r||s>"}: ECDSA P-256 over
// SHA-256 of the raw bytes of the value under key, with the signing certificate of the response's issuer chain. It is
// what go-tdx-guest checks at every attestation, over the same bytes; signedShape has made sure there is one
// spelling of each key.
func verifySigned(body []byte, key string, signer *x509.Certificate) error {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(body, &top); err != nil {
		return err
	}
	var sigHex string
	if err := json.Unmarshal(top["signature"], &sigHex); err != nil {
		return fmt.Errorf("the signature is not a string: %w", err)
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil || len(sig) != 64 {
		return fmt.Errorf("the signature is not 64 bytes in hex (%d characters)", len(sigHex))
	}
	pub, ok := signer.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return fmt.Errorf("the signing certificate %q does not hold an ECDSA P-256 key", signer.Subject.CommonName)
	}
	digest := sha256.Sum256(top[key])
	if !ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return fmt.Errorf("does not verify with the signing certificate %q: the document is not the one Intel signed "+
			"(edited or damaged after the fetch)", signer.Subject.CommonName)
	}
	return nil
}

// signedShape refuses an Intel PCS body that is not exactly {"<key>": {...}, "signature": "<hex>"} with no repeated
// key anywhere, also when the spellings differ only in case. Intel's signature covers the raw value under the exact
// key; go-tdx-guest (and this package) then decode the body with encoding/json, which matches keys case-insensitively
// and lets the last one win. A second, unsigned "TcbInfo" or "EnclaveIdentity" after the signed one would pass the
// signature check and be the copy every policy decision reads (TCB levels, nextUpdate, QE identity, FMSPC): found by
// the v0.2.0 review (H1, docs/REVIEWS.md). With one spelling of each key, the decoded value is the signed one.
func signedShape(body []byte, key string) error {
	if err := jsonstrict.CheckKeys(body, nil); err != nil {
		return fmt.Errorf("not a well-formed Intel-signed document: %w", err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(body, &top); err != nil {
		return err
	}
	if len(top) != 2 || top[key] == nil || top["signature"] == nil {
		keys := make([]string, 0, len(top))
		for k := range top {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		return fmt.Errorf("top-level keys %q, want exactly [%q \"signature\"]", keys, key)
	}
	return nil
}

// checkIssuerChain: exactly two PEM certificates (signing certificate, root); the root is one of the pinned roots and
// the signing certificate verifies to them. It returns both.
func checkIssuerChain(chain string, roots *x509.CertPool) (signer, root *x509.Certificate, err error) {
	var certs []*x509.Certificate
	rest := []byte(chain)
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			return nil, nil, fmt.Errorf("PEM block %q", blk.Type)
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, nil, err
		}
		certs = append(certs, c)
	}
	if len(certs) != 2 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, nil, fmt.Errorf("want two PEM certificates (signing, root), found %d", len(certs))
	}
	// Validity is checked at attestation time (go-tdx-guest, with the attestation clock); here only the chain.
	for i, c := range certs {
		_, err := c.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: c.NotBefore.Add(time.Second),
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
		if err != nil {
			return nil, nil, fmt.Errorf("%s certificate does not chain to the pinned root: %w", [2]string{"signing", "root"}[i], err)
		}
	}
	if err := certs[0].CheckSignatureFrom(certs[1]); err != nil {
		return nil, nil, fmt.Errorf("signing certificate is not issued by the chain's root: %w", err)
	}
	return certs[0], certs[1], nil
}

// getter serves one bundle to go-tdx-guest in place of Intel's PCS: the URLs go-tdx-guest asks for map to the stored
// responses, and anything else is an error. No network access happens.
type getter struct{ b *loaded }

var _ trust.HTTPSGetter = getter{}

// Get implements trust.HTTPSGetter.
func (g getter) Get(u string) (map[string][]string, []byte, error) {
	esc := func(pemChain string) []string { return []string{url.QueryEscape(pemChain)} }
	switch u {
	case g.b.TCBInfo.URL:
		return map[string][]string{pcs.TcbInfoIssuerChainPhrase: esc(g.b.TCBInfo.IssuerChain)}, g.b.TCBInfo.Body, nil
	case g.b.QEIdentity.URL:
		return map[string][]string{pcs.SgxQeIdentityIssuerChainPhrase: esc(g.b.QEIdentity.IssuerChain)}, g.b.QEIdentity.Body, nil
	case g.b.PCKCRL.URL:
		return map[string][]string{pcs.SgxPckCrlIssuerChainPhrase: esc(g.b.PCKCRL.IssuerChain)}, g.b.PCKCRL.Body, nil
	case g.b.RootCACRL.URL:
		return map[string][]string{}, g.b.RootCACRL.Body, nil
	}
	return nil, nil, fmt.Errorf("no stored Intel collateral for %s (FMSPC %s, CA %s; the server never calls Intel's PCS)", u, g.b.FMSPC, g.b.CA)
}

// Fetch downloads one platform family's collateral from Intel's PCS through get (trust.DefaultHTTPSGetter for the
// real service). It is the only code that talks to Intel; the server never calls it.
func Fetch(get trust.HTTPSGetter, fmspc, ca string, now time.Time) (*Bundle, error) {
	fmspc = strings.ToLower(fmspc)
	b := &Bundle{Format: BundleFormat, FetchedAt: now.UTC().Format(time.RFC3339), FMSPC: fmspc, CA: ca}
	var err error
	if b.TCBInfo, err = fetchOne(get, pcs.TcbInfoURL(fmspc), pcs.TcbInfoIssuerChainPhrase); err != nil {
		return nil, err
	}
	if b.QEIdentity, err = fetchOne(get, pcs.QeIdentityURL(), pcs.SgxQeIdentityIssuerChainPhrase); err != nil {
		return nil, err
	}
	if b.PCKCRL, err = fetchOne(get, pcs.PckCrlURL(ca), pcs.SgxPckCrlIssuerChainPhrase); err != nil {
		return nil, err
	}
	// The root CA CRL's location is the one go-tdx-guest uses: the CRL distribution point of the QE identity issuer
	// chain's root.
	root, err := chainRoot(b.QEIdentity.IssuerChain)
	if err != nil {
		return nil, fmt.Errorf("qe_identity issuer chain: %w", err)
	}
	if len(root.CRLDistributionPoints) == 0 {
		return nil, errors.New("the root certificate names no CRL distribution point")
	}
	if b.RootCACRL, err = fetchOne(get, root.CRLDistributionPoints[0], ""); err != nil {
		return nil, err
	}
	return b, nil
}

func fetchOne(get trust.HTTPSGetter, u, chainHeader string) (Response, error) {
	hdr, body, err := get.Get(u)
	if err != nil {
		return Response{}, fmt.Errorf("GET %s: %w", u, err)
	}
	r := Response{URL: u, Body: body}
	if chainHeader != "" {
		v := hdr[chainHeader]
		if len(v) != 1 {
			return Response{}, fmt.Errorf("GET %s: %d %s headers, want 1", u, len(v), chainHeader)
		}
		if r.IssuerChain, err = url.QueryUnescape(v[0]); err != nil {
			return Response{}, fmt.Errorf("GET %s: %s: %w", u, chainHeader, err)
		}
	}
	return r, nil
}

func chainRoot(chain string) (*x509.Certificate, error) {
	var last *pem.Block
	rest := []byte(chain)
	for {
		blk, r := pem.Decode(rest)
		if blk == nil {
			break
		}
		last, rest = blk, r
	}
	if last == nil {
		return nil, errors.New("no certificate")
	}
	return x509.ParseCertificate(last.Bytes)
}
