// Package tdxtest is TEST SUPPORT for the TDX half (never linked into a plugin binary). Everything it makes is
// SYNTHETIC: a stand-in for Intel's TDX attestation PKI with our own keys (root, PCK platform CA, PCK certificate,
// TCB signing certificate, CRLs), collateral signed by it, and TDX quotes signed by it. It exists so tests can reach
// the code that runs after the signature checks with inputs no real platform produced (wrong report_data, DEBUG set,
// an OutOfDate TCB level, a revoked PCK, ...). Nothing here weakens the production verifier: the synthetic root is
// trusted only where a test puts it in tdx.Verifier.Roots or tdx.LoadStore; with the pinned Intel root, everything
// made here is refused (tested).
//
// The certificate subjects carry Intel's common names because go-tdx-guest checks them by name; every one also carries
// the organisation "SYNTHETIC TEST PKI (not Intel)". Templates come from go-tdx-guest's own test data (module
// github.com/google/go-tdx-guest, testing/testdata): the quote layout and QE report from tdx_prod_quote_SPR_E4.dat,
// the PCK certificate's SGX extension (FMSPC 50806f000000), the TCB info and QE identity JSON. IntelSample returns
// that test data itself, Intel-signed, unmodified.
package tdxtest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/go-tdx-guest/abi"
	"github.com/google/go-tdx-guest/pcs"
	pb "github.com/google/go-tdx-guest/proto/tdx"
	tdxtesting "github.com/google/go-tdx-guest/testing"
	"github.com/google/go-tdx-guest/testing/testdata"
	"github.com/google/go-tdx-guest/verify"
	"google.golang.org/protobuf/proto"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/tdx"
)

// Org marks every synthetic certificate.
const Org = "SYNTHETIC TEST PKI (not Intel)"

// RootCRLURL is the synthetic root's CRL distribution point (never fetched: the bundle carries the CRL).
const RootCRLURL = "https://synthetic.invalid/IntelSGXRootCA.der"

// SampleFMSPC is the FMSPC in the template PCK certificate's SGX extension.
const SampleFMSPC = "50806f000000"

// IntelSampleTime is a time at which go-tdx-guest's Intel-signed sample collateral and quote are valid.
var IntelSampleTime = time.Date(2023, time.July, 1, 1, 0, 0, 0, time.UTC)

var (
	notBefore = time.Date(2023, 6, 20, 0, 0, 0, 0, time.UTC)
	notAfter  = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
)

// PKI is the synthetic Intel-shaped PKI.
type PKI struct {
	Root, PlatformCA, PCK, TCBSigning *x509.Certificate
	rootKey, caKey, pckKey, tcbKey    *ecdsa.PrivateKey
	serial                            int64
}

func key(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func (p *PKI) next() *big.Int { p.serial++; return big.NewInt(p.serial + 5000) }

func name(cn string) pkix.Name {
	return pkix.Name{CommonName: cn, Organization: []string{Org}}
}

func mk(t testing.TB, tmpl, parent *x509.Certificate, pub *ecdsa.PublicKey, signer *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// samplePCK is the PCK certificate inside go-tdx-guest's sample quote (Intel-issued, public).
func samplePCK(t testing.TB) *x509.Certificate {
	t.Helper()
	q, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := verify.ExtractChainFromQuote(q)
	if err != nil {
		t.Fatal(err)
	}
	return ch.PCKCertificate
}

// NewPKI builds the synthetic PKI. The PCK certificate copies the template's extensions (the SGX extension with
// FMSPC, PCEID, PPID and TCB components; key usage; basic constraints) except its authority key ID.
func NewPKI(t testing.TB) *PKI {
	t.Helper()
	p := &PKI{rootKey: key(t), caKey: key(t), pckKey: key(t), tcbKey: key(t)}
	rt := &x509.Certificate{SerialNumber: p.next(), Subject: name("Intel SGX Root CA"), NotBefore: notBefore, NotAfter: notAfter,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		CRLDistributionPoints: []string{RootCRLURL}}
	p.Root = mk(t, rt, rt, &p.rootKey.PublicKey, p.rootKey)
	ca := &x509.Certificate{SerialNumber: p.next(), Subject: name("Intel SGX PCK Platform CA"), NotBefore: notBefore, NotAfter: notAfter,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	p.PlatformCA = mk(t, ca, p.Root, &p.caKey.PublicKey, p.rootKey)
	p.PCK = p.IssuePCK(t, p.next())
	ts := &x509.Certificate{SerialNumber: p.next(), Subject: name("Intel SGX TCB Signing"), NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature}
	p.TCBSigning = mk(t, ts, p.Root, &p.tcbKey.PublicKey, p.rootKey)
	return p
}

// IssuePCK issues a PCK certificate with the given serial for the PCK key (to test revocation by serial).
func (p *PKI) IssuePCK(t testing.TB, serial *big.Int) *x509.Certificate {
	t.Helper()
	var exts []pkix.Extension
	for _, e := range samplePCK(t).Extensions {
		if e.Id.Equal([]int{2, 5, 29, 35}) { // authority key ID: Go sets the synthetic CA's
			continue
		}
		exts = append(exts, e)
	}
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: name("Intel SGX PCK Certificate"), NotBefore: notBefore,
		NotAfter: notAfter, ExtraExtensions: exts}
	return mk(t, tmpl, p.PlatformCA, &p.pckKey.PublicKey, p.caKey)
}

// Pool returns the synthetic root as the only trust anchor.
func (p *PKI) Pool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(p.Root)
	return pool
}

func pemOf(cs ...*x509.Certificate) string {
	var b bytes.Buffer
	for _, c := range cs {
		_ = pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	return b.String()
}

// Level is one TCB info level: SGX components (16), PCESVN, TDX components (16), status.
type Level struct {
	SGX      [16]byte
	PCESVN   uint16
	TDX      [16]byte
	Status   string
	Advisory []string
}

// ModuleLevel is one TDX module identity level.
type ModuleLevel struct {
	ISVSVN uint32
	Status string
}

// Collateral describes the synthetic collateral.
type Collateral struct {
	Now   time.Time // issue time; nextUpdate is Now + 30 days, CRLs likewise
	FMSPC string    // default SampleFMSPC
	// Levels default to one all-zero UpToDate level.
	Levels []Level
	// ModuleID and ModuleLevels add a TDX module identity (e.g. "TDX_01"), used when TEE_TCB_SVN[1] > 0.
	ModuleID     string
	ModuleLevels []ModuleLevel
	// QEStatus is the status of the QE identity level matching the template QE (ISVSVN 4); default UpToDate.
	QEStatus string
	// RevokePCK lists PCK serials in the PCK CRL; RevokeCA revokes the platform CA in the root CA CRL.
	RevokePCK []*big.Int
	RevokeCA  bool
}

func (p *PKI) sign(t testing.TB, k *ecdsa.PrivateKey, msg []byte) string {
	t.Helper()
	h := sha256.Sum256(msg)
	r, s, err := ecdsa.Sign(rand.Reader, k, h[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return hex.EncodeToString(sig)
}

// jsonOf decodes a template JSON object, keeping numbers as written.
func jsonOf(t testing.TB, raw []byte) map[string]any {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	m := map[string]any{}
	if err := d.Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

func comps(v [16]byte) []map[string]any {
	out := make([]map[string]any, 16)
	for i, s := range v {
		out[i] = map[string]any{"svn": s}
	}
	return out
}

func (p *PKI) signedDoc(t testing.TB, field string, inner map[string]any) []byte {
	t.Helper()
	raw, err := json.Marshal(inner)
	if err != nil {
		t.Fatal(err)
	}
	sig := p.sign(t, p.tcbKey, raw)
	return []byte(`{"` + field + `":` + string(raw) + `,"signature":"` + sig + `"}`)
}

func (p *PKI) crl(t testing.TB, issuer *x509.Certificate, k *ecdsa.PrivateKey, now time.Time, revoked []*big.Int) []byte {
	t.Helper()
	var entries []x509.RevocationListEntry
	for _, s := range revoked {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: s, RevocationTime: now.Add(-time.Hour)})
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now.Add(-time.Hour),
		NextUpdate: now.Add(30 * 24 * time.Hour), RevokedCertificateEntries: entries}, issuer, k)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// Bundle makes a collateral bundle signed by the synthetic PKI.
func (p *PKI) Bundle(t testing.TB, c Collateral) *tdx.Bundle {
	t.Helper()
	if c.FMSPC == "" {
		c.FMSPC = SampleFMSPC
	}
	if c.Levels == nil {
		c.Levels = []Level{{Status: tdx.StatusUpToDate}}
	}
	if c.QEStatus == "" {
		c.QEStatus = tdx.StatusUpToDate
	}
	issue, next := c.Now.Add(-24*time.Hour).UTC().Format(time.RFC3339), c.Now.Add(30*24*time.Hour).UTC().Format(time.RFC3339)

	ti := jsonOf(t, testdata.TcbInfoBody)["tcbInfo"].(map[string]any)
	ti["issueDate"], ti["nextUpdate"], ti["fmspc"] = issue, next, c.FMSPC
	var lv []map[string]any
	for _, l := range c.Levels {
		lv = append(lv, map[string]any{"tcb": map[string]any{"sgxtcbcomponents": comps(l.SGX), "pcesvn": l.PCESVN,
			"tdxtcbcomponents": comps(l.TDX)}, "tcbDate": "2023-02-15T00:00:00Z", "tcbStatus": l.Status, "advisoryIDs": l.Advisory})
	}
	ti["tcbLevels"] = lv
	if c.ModuleID != "" {
		var ml []map[string]any
		for _, l := range c.ModuleLevels {
			ml = append(ml, map[string]any{"tcb": map[string]any{"isvsvn": l.ISVSVN}, "tcbDate": "2023-02-15T00:00:00Z", "tcbStatus": l.Status})
		}
		ti["tdxModuleIdentities"] = []map[string]any{{"id": c.ModuleID, "mrsigner": hex.EncodeToString(make([]byte, 48)),
			"attributes": "0000000000000000", "attributesMask": "FFFFFFFFFFFFFFFF", "tcbLevels": ml}}
	}
	qe := jsonOf(t, testdata.QeIdentityBody)["enclaveIdentity"].(map[string]any)
	qe["issueDate"], qe["nextUpdate"] = issue, next
	qe["tcbLevels"] = []map[string]any{{"tcb": map[string]any{"isvsvn": 4}, "tcbDate": "2023-02-15T00:00:00Z", "tcbStatus": c.QEStatus}}

	var rootRevoked []*big.Int
	if c.RevokeCA {
		rootRevoked = []*big.Int{p.PlatformCA.SerialNumber}
	}
	return &tdx.Bundle{
		Format: tdx.BundleFormat, FetchedAt: c.Now.UTC().Format(time.RFC3339), FMSPC: c.FMSPC, CA: "platform",
		Note:       "SYNTHETIC: signed by internal/tdxtest's test PKI, not by Intel",
		TCBInfo:    tdx.Response{URL: pcs.TcbInfoURL(c.FMSPC), IssuerChain: pemOf(p.TCBSigning, p.Root), Body: p.signedDoc(t, "tcbInfo", ti)},
		QEIdentity: tdx.Response{URL: pcs.QeIdentityURL(), IssuerChain: pemOf(p.TCBSigning, p.Root), Body: p.signedDoc(t, "enclaveIdentity", qe)},
		PCKCRL:     tdx.Response{URL: pcs.PckCrlURL("platform"), IssuerChain: pemOf(p.PlatformCA, p.Root), Body: p.crl(t, p.PlatformCA, p.caKey, c.Now, c.RevokePCK)},
		RootCACRL:  tdx.Response{URL: RootCRLURL, Body: p.crl(t, p.Root, p.rootKey, c.Now, rootRevoked)},
	}
}

// IntelSample is go-tdx-guest's Intel-signed sample collateral (testing/testdata: sample_tcbInfo_response,
// sample_qeIdentity_response, pckcrl, rootcrl.der, with the issuer chains of testing/test_cases.go), unmodified, as a
// bundle. It matches testdata.RawQuote (tdx_prod_quote_SPR_E4.dat) and is current at IntelSampleTime.
func IntelSample(t testing.TB) *tdx.Bundle {
	t.Helper()
	unesc := func(h map[string][]string, k string) string {
		s, err := url.QueryUnescape(h[k][0])
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	return &tdx.Bundle{
		Format: tdx.BundleFormat, FetchedAt: "2023-06-18T08:42:58Z", FMSPC: SampleFMSPC, CA: "platform",
		Note:       "go-tdx-guest testing/testdata (Intel-signed sample collateral)",
		TCBInfo:    tdx.Response{URL: pcs.TcbInfoURL(SampleFMSPC), IssuerChain: unesc(tdxtesting.TcbInfoHeader, pcs.TcbInfoIssuerChainPhrase), Body: testdata.TcbInfoBody},
		QEIdentity: tdx.Response{URL: pcs.QeIdentityURL(), IssuerChain: unesc(tdxtesting.QeIdentityHeader, pcs.SgxQeIdentityIssuerChainPhrase), Body: testdata.QeIdentityBody},
		PCKCRL:     tdx.Response{URL: pcs.PckCrlURL("platform"), IssuerChain: unesc(tdxtesting.PckCrlHeader, pcs.SgxPckCrlIssuerChainPhrase), Body: testdata.PckCrlBody},
		RootCACRL:  tdx.Response{URL: "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der", Body: testdata.RootCrlBody},
	}
}

// WriteBundle writes a bundle as a collateral file in a test temp dir and returns its path.
func WriteBundle(t testing.TB, b *tdx.Bundle) string {
	t.Helper()
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "collateral-"+b.FMSPC+".json")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// Store loads bundles with the synthetic root.
func (p *PKI) Store(t testing.TB, bs ...*tdx.Bundle) *tdx.Store {
	t.Helper()
	var paths []string
	for _, b := range bs {
		paths = append(paths, WriteBundle(t, b))
	}
	s, err := tdx.LoadStore(p.Pool(), paths...)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Verifier is a tdx.Verifier trusting only the synthetic root, at clock now.
func (p *PKI) Verifier(t testing.TB, now time.Time, bs ...*tdx.Bundle) *tdx.Verifier {
	t.Helper()
	return &tdx.Verifier{Roots: p.Pool(), Store: p.Store(t, bs...), Clock: func() time.Time { return now }}
}

// Body sets the TD quote body fields of a synthetic quote. Zero values keep the template's, except TDAttributes,
// which defaults to SEPT_VE_DISABLE only (a production-shaped TD).
type Body struct {
	ReportData   []byte // 64
	TDAttributes uint64
	XFAM         uint64
	MRTD         []byte
	RTMRs        [][]byte
	MRConfigID   []byte
	MROwner      []byte
	MROwnerCfg   []byte
	TeeTCBSVN    []byte
}

// MRTD is the template's MRTD (go-tdx-guest's sample quote).
func MRTD(t testing.TB) string {
	t.Helper()
	q, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(q.(*pb.QuoteV4).GetTdQuoteBody().GetMrTd())
}

// Quote makes a format-4 quote with body b, signed by a fresh attestation key that a QE report signed by the
// synthetic PCK certificate binds, carrying the synthetic PCK chain.
func (p *PKI) Quote(t testing.TB, b Body) []byte {
	t.Helper()
	q, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	quote := proto.Clone(q.(*pb.QuoteV4)).(*pb.QuoteV4)
	quote.ExtraBytes = nil
	body := quote.GetTdQuoteBody()
	attrs := b.TDAttributes
	if attrs == 0 {
		attrs = tdx.AttrSeptVEDisable
	}
	body.TdAttributes = binary.LittleEndian.AppendUint64(nil, attrs)
	if b.XFAM != 0 {
		body.Xfam = binary.LittleEndian.AppendUint64(nil, b.XFAM)
	}
	set := func(dst *[]byte, v []byte) {
		if v != nil {
			*dst = append([]byte(nil), v...)
		}
	}
	set(&body.ReportData, b.ReportData)
	set(&body.MrTd, b.MRTD)
	set(&body.MrConfigId, b.MRConfigID)
	set(&body.MrOwner, b.MROwner)
	set(&body.MrOwnerConfig, b.MROwnerCfg)
	set(&body.TeeTcbSvn, b.TeeTCBSVN)
	if b.RTMRs != nil {
		body.Rtmrs = b.RTMRs
	}

	ak := key(t)
	pub, err := ak.PublicKey.Bytes() // 0x04 ‖ X ‖ Y
	if err != nil {
		t.Fatal(err)
	}
	akRaw := pub[1:]
	sd := quote.GetSignedData()
	sd.EcdsaAttestationKey = akRaw
	cd := sd.GetCertificationData()
	qrc := cd.GetQeReportCertificationData()
	h := sha256.Sum256(append(append([]byte(nil), akRaw...), qrc.GetQeAuthData().GetData()...))
	qrc.GetQeReport().ReportData = append(h[:], make([]byte, 32)...)
	qr, err := abi.EnclaveReportToAbiBytes(qrc.GetQeReport())
	if err != nil {
		t.Fatal(err)
	}
	qrc.QeReportSignature = mustHex(t, p.sign(t, p.pckKey, qr))
	chain := []byte(pemOf(p.PCK, p.PlatformCA, p.Root))
	qrc.PckCertificateChainData.PckCertChain = chain
	cdSize := 384 + 64 + 2 + len(qrc.GetQeAuthData().GetData()) + 6 + len(chain)
	if cdSize > math.MaxUint16 { // far below uint32; quotes are bounded by tdx.MaxQuoteSize anyway
		t.Fatalf("certification data of %d bytes", cdSize)
	}
	qrc.PckCertificateChainData.Size = uint32(len(chain)) //nolint:gosec // bounded above
	cd.Size = uint32(cdSize)                              //nolint:gosec // bounded above
	quote.SignedDataSize = 64 + 64 + 6 + cd.Size

	hdr, err := abi.HeaderToAbiBytes(quote.GetHeader())
	if err != nil {
		t.Fatal(err)
	}
	bd, err := abi.TdQuoteBodyToAbiBytes(body)
	if err != nil {
		t.Fatal(err)
	}
	sd.Signature = mustHex(t, p.sign(t, ak, append(hdr, bd...)))
	raw, err := abi.QuoteToAbiBytes(quote)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func mustHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// ReportDataOffset is the offset of report_data in a format-4 quote (header 48 + body offset 520).
const ReportDataOffset = 48 + 520

// IntelSampleQuote is go-tdx-guest's Intel-signed sample quote (testdata.RawQuote) as a TD returns it: go-tdx-guest
// appends 39 bytes of test text ("extra bytes(only for testing purpose)") after the signed data, which pkg/tdx refuses
// (only zero padding may follow a quote); this cuts them.
func IntelSampleQuote(t testing.TB) []byte {
	t.Helper()
	q, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	extra := q.(*pb.QuoteV4).GetExtraBytes()
	if !bytes.Contains(extra, []byte("only for testing purpose")) {
		t.Fatalf("go-tdx-guest's sample quote has %d extra bytes %q, not its test text", len(extra), extra)
	}
	return bytes.Clone(testdata.RawQuote[:len(testdata.RawQuote)-len(extra)])
}
