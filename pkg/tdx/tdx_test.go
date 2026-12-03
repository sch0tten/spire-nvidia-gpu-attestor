package tdx_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-tdx-guest/abi"
	pb "github.com/google/go-tdx-guest/proto/tdx"
	tdxtesting "github.com/google/go-tdx-guest/testing"
	"github.com/google/go-tdx-guest/testing/testdata"
	"github.com/google/go-tdx-guest/verify"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/tdxtest"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/tdx"
)

// now is the synthetic tests' clock.
var now = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

var rd = bytes.Repeat([]byte{0x42}, 64)

func mustFail(t *testing.T, err error, why, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: accepted", why)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("%s: refused for the wrong reason: %v (want %q)", why, err, want)
	}
}

func intelVerifier(t *testing.T, accepted ...string) *tdx.Verifier {
	t.Helper()
	roots, err := tdx.IntelRoots()
	if err != nil {
		t.Fatal(err)
	}
	s, err := tdx.LoadStore(roots, tdxtest.WriteBundle(t, tdxtest.IntelSample(t)))
	if err != nil {
		t.Fatalf("Intel sample collateral: %v", err)
	}
	v := &tdx.Verifier{Roots: roots, Store: s, Clock: func() time.Time { return tdxtest.IntelSampleTime }}
	if len(accepted) > 0 {
		v.Accepted = map[string]bool{}
		for _, a := range accepted {
			v.Accepted[a] = true
		}
	}
	return v
}

// TestIntelRootPinned: the embedded root is Intel's SGX Root CA, the one in the Intel-signed sample quote's chain.
func TestIntelRootPinned(t *testing.T) {
	q, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := verify.ExtractChainFromQuote(q)
	if err != nil {
		t.Fatal(err)
	}
	if fp := sha256.Sum256(ch.RootCertificate.Raw); hex.EncodeToString(fp[:]) != "44a0196b2b99f889b8e149e95b807a350e7424964399e885a7cbb8ccfab674d3" {
		t.Fatalf("sample quote root fingerprint %x", fp)
	}
	roots, err := tdx.IntelRoots()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ch.PCKCertificate.Verify(x509Opts(roots, ch)); err != nil {
		t.Fatalf("the sample's Intel PCK certificate does not chain to the embedded root: %v", err)
	}
}

// TestIntelSampleSignaturesAndCollateral runs Intel's own evidence (go-tdx-guest testing/testdata: the
// tdx_prod_quote_SPR_E4.dat quote and Intel's TCB info, QE identity, PCK CRL and root CA CRL of that time) through
// the verifier, with the pinned Intel root and the offline store. It shows the parts this data can show: every
// signature, chain, CRL and collateral check passes; the platform matches no TCB level of that TCB info (go-tdx-guest
// reports the same, TestNegativeRawQuoteVerifyWithCollateral upstream), and the TD has SEPT_VE_DISABLE clear, so
// the full verification refuses it. A real pass on Intel-signed data needs a current quote and collateral (a TDX
// machine); the pass path is tested with the synthetic PKI.
func TestIntelSampleSignaturesAndCollateral(t *testing.T) {
	sample := tdxtest.IntelSampleQuote(t)
	all := intelVerifier(t, tdx.AcceptableStatuses...)
	// as go-tdx-guest ships it, with its test text after the signed data: refused (only zero padding may follow)
	mustFail(t, all.Authenticate(testdata.RawQuote), "Intel sample with test text appended", "39 bytes after the signed data are not zero padding")
	if err := all.Authenticate(sample); err != nil {
		t.Fatalf("Intel sample quote and collateral (TCB status not enforced): %v", err)
	}
	_, _, err := all.Levels(sample)
	mustFail(t, err, "Intel sample TCB level", "no TCB level of the TCB info matches this platform")
	strict := intelVerifier(t)
	mustFail(t, strict.Authenticate(sample), "Intel sample, strict", "no matching TCB level found")
	q, _ := abi.QuoteToProto(sample)
	_, err = all.Verify(sample, q.(*pb.QuoteV4).GetTdQuoteBody().GetReportData())
	mustFail(t, err, "Intel sample, full", "SEPT_VE_DISABLE is clear")

	// collateral past its nextUpdate (the PCK CRL's, 2023-07-08, comes before the TCB info's, 2023-07-18)
	late := intelVerifier(t, tdx.AcceptableStatuses...)
	late.Clock = func() time.Time { return time.Date(2023, 8, 1, 0, 0, 0, 0, time.UTC) }
	mustFail(t, late.Authenticate(sample), "expired collateral", "is not current: pck_crl.nextUpdate was due 2023-07-08")
	// one byte of the signed TD quote body changed
	bad := append([]byte(nil), sample...)
	bad[tdxtest.ReportDataOffset] ^= 1
	mustFail(t, all.Authenticate(bad), "body bit flip", "unable to verify message digest")
}

// TestSyntheticRefusedUnderIntelRoot: evidence and collateral of the synthetic PKI are refused with the pinned root.
func TestSyntheticRefusedUnderIntelRoot(t *testing.T) {
	p := tdxtest.NewPKI(t)
	roots, _ := tdx.IntelRoots()
	_, err := tdx.LoadStore(roots, tdxtest.WriteBundle(t, p.Bundle(t, tdxtest.Collateral{Now: now})))
	mustFail(t, err, "synthetic collateral under the Intel root", "does not chain to the pinned root")
	// synthetic quote, Intel collateral store: the PCK chain does not lead to Intel's root
	v := intelVerifier(t, tdx.AcceptableStatuses...)
	v.Clock = func() time.Time { return tdxtest.IntelSampleTime }
	_, err = v.Verify(p.Quote(t, tdxtest.Body{ReportData: rd}), rd)
	mustFail(t, err, "synthetic quote under the Intel root", "certificate signed by unknown authority")
}

func TestSyntheticPass(t *testing.T) {
	p := tdxtest.NewPKI(t)
	v := p.Verifier(t, now, p.Bundle(t, tdxtest.Collateral{Now: now}))
	raw := p.Quote(t, tdxtest.Body{ReportData: rd})
	r, err := v.Verify(raw, rd)
	if err != nil {
		t.Fatal(err)
	}
	if r.MRTD != tdxtest.MRTD(t) || r.TCBStatus != tdx.StatusUpToDate || r.QETCBStatus != tdx.StatusUpToDate ||
		r.TDXModuleTCBStatus != "" || r.TDAttributes != tdx.AttrSeptVEDisable || r.FMSPC != tdxtest.SampleFMSPC ||
		len(r.PPID) != 32 || r.QuoteVersion != 4 {
		t.Fatalf("result %+v", r)
	}
	if r.RTMRs[3] != strings.Repeat("0", 96) || r.RTMRs[0] == r.RTMRs[3] {
		t.Fatalf("RTMRs %v", r.RTMRs)
	}
}

func TestSyntheticHostile(t *testing.T) {
	p := tdxtest.NewPKI(t)
	good := p.Bundle(t, tdxtest.Collateral{Now: now})
	v := p.Verifier(t, now, good)
	q := func(b tdxtest.Body) []byte {
		if b.ReportData == nil {
			b.ReportData = rd
		}
		return p.Quote(t, b)
	}
	cases := []struct {
		name string
		raw  []byte
		want string
	}{
		{"wrong report_data", q(tdxtest.Body{ReportData: bytes.Repeat([]byte{1}, 64)}), "report_data does not match the expected binding value (got 0101010101010101…, want "},
		{"DEBUG", q(tdxtest.Body{TDAttributes: tdx.AttrDebug | tdx.AttrSeptVEDisable}), "DEBUG bit is set"},
		{"MIGRATABLE", q(tdxtest.Body{TDAttributes: tdx.AttrMigratable | tdx.AttrSeptVEDisable}), "MIGRATABLE bit is set"},
		{"SEPT_VE_DISABLE clear", q(tdxtest.Body{TDAttributes: 1 << 30}), "SEPT_VE_DISABLE is clear"},
		{"unknown attribute bit", q(tdxtest.Body{TDAttributes: tdx.AttrSeptVEDisable | 1<<31}), "unauthorized tdAttributes"},
		{"XFAM outside fixed bits", q(tdxtest.Body{XFAM: 0x3 | 1<<40}), "unauthorized xfam"},
		{"truncated", q(tdxtest.Body{})[:tdx.MinQuoteSize-1], "bytes ("},
		{"truncated signed data", q(tdxtest.Body{})[:2000], "parse TDX quote"},
		{"oversized", append(q(tdxtest.Body{}), make([]byte, tdx.MaxQuoteSize)...), "bytes ("},
		{"empty", nil, "bytes ("},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := v.Verify(c.raw, rd)
			mustFail(t, err, c.name, c.want)
		})
	}
	t.Run("bit flips in every signed region", func(t *testing.T) {
		raw := q(tdxtest.Body{})
		// header, body (report_data, MRTD), quote signature, attestation key, QE report, QE report signature
		for _, off := range []int{8, 48 + 136, tdxtest.ReportDataOffset + 5, 636, 636 + 64, 636 + 128 + 6 + 10, 636 + 128 + 6 + 384 + 3} {
			bad := append([]byte(nil), raw...)
			bad[off] ^= 0x40
			if _, err := v.Verify(bad, rd); err == nil {
				t.Errorf("flip at %d accepted", off)
			}
		}
	})
	t.Run("expected report_data of the wrong size", func(t *testing.T) {
		_, err := v.Verify(q(tdxtest.Body{}), rd[:32])
		mustFail(t, err, "short expected", "expected report_data is 32 bytes")
	})
}

func TestTCBStatus(t *testing.T) {
	p := tdxtest.NewPKI(t)
	raw := p.Quote(t, tdxtest.Body{ReportData: rd})
	outOfDate := tdxtest.Collateral{Now: now, Levels: []tdxtest.Level{{Status: tdx.StatusOutOfDate, Advisory: []string{"INTEL-SA-00000"}}}}

	_, err := p.Verifier(t, now, p.Bundle(t, outOfDate)).Verify(raw, rd)
	mustFail(t, err, "OutOfDate platform, default", "TDX TCB info reported by Intel PCS failed TCB status check")

	v := p.Verifier(t, now, p.Bundle(t, outOfDate))
	v.Accepted = map[string]bool{tdx.StatusUpToDate: true, tdx.StatusOutOfDate: true}
	r, err := v.Verify(raw, rd)
	if err != nil {
		t.Fatalf("OutOfDate accepted by policy: %v", err)
	}
	if r.TCBStatus != tdx.StatusOutOfDate || len(r.AdvisoryIDs) != 1 {
		t.Fatalf("result %+v", r)
	}

	v.Accepted = map[string]bool{tdx.StatusUpToDate: true, tdx.StatusSWHardeningNeeded: true}
	_, err = v.Verify(raw, rd)
	mustFail(t, err, "OutOfDate, not in the list", "tcb_status OutOfDate is not accepted")

	// the newest level the platform meets wins: a higher UpToDate level it does not meet, then an OutOfDate one
	var hi [16]byte
	hi[2] = 0xff
	twoLevels := tdxtest.Collateral{Now: now, Levels: []tdxtest.Level{{TDX: hi, Status: tdx.StatusUpToDate}, {Status: tdx.StatusOutOfDate}}}
	_, err = p.Verifier(t, now, p.Bundle(t, twoLevels)).Verify(raw, rd)
	mustFail(t, err, "below the UpToDate level", "TDX TCB info reported by Intel PCS failed TCB status check")

	qe := tdxtest.Collateral{Now: now, QEStatus: tdx.StatusOutOfDate}
	_, err = p.Verifier(t, now, p.Bundle(t, qe)).Verify(raw, rd)
	mustFail(t, err, "QE OutOfDate", "QE Identity reported by Intel PCS failed TCB status check")
	v = p.Verifier(t, now, p.Bundle(t, qe))
	v.Accepted = map[string]bool{tdx.StatusUpToDate: true, tdx.StatusSWHardeningNeeded: true}
	_, err = v.Verify(raw, rd)
	mustFail(t, err, "QE OutOfDate, not in the list", "qe_tcb_status OutOfDate is not accepted")

	// Revoked is never acceptable, whatever the list
	rev := p.Verifier(t, now, p.Bundle(t, tdxtest.Collateral{Now: now, Levels: []tdxtest.Level{{Status: tdx.StatusRevoked}}}))
	rev.Accepted = map[string]bool{}
	for _, s := range tdx.AcceptableStatuses {
		rev.Accepted[s] = true
	}
	_, err = rev.Verify(raw, rd)
	mustFail(t, err, "Revoked level", "tcb_status Revoked is not accepted")
}

func TestTDXModuleTCB(t *testing.T) {
	p := tdxtest.NewPKI(t)
	svn := []byte{3, 1, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0} // module SVN 3, major version 1
	raw := p.Quote(t, tdxtest.Body{ReportData: rd, TeeTCBSVN: svn})
	col := func(st string) tdxtest.Collateral {
		return tdxtest.Collateral{Now: now, ModuleID: "TDX_01", ModuleLevels: []tdxtest.ModuleLevel{{ISVSVN: 5, Status: tdx.StatusUpToDate}, {ISVSVN: 2, Status: st}}}
	}
	_, err := p.Verifier(t, now, p.Bundle(t, col(tdx.StatusOutOfDate))).Verify(raw, rd)
	mustFail(t, err, "module OutOfDate", "TDX TCB info reported by Intel PCS failed TCB status check")
	v := p.Verifier(t, now, p.Bundle(t, col(tdx.StatusOutOfDate)))
	v.Accepted = map[string]bool{tdx.StatusUpToDate: true, tdx.StatusOutOfDate: true}
	r, err := v.Verify(raw, rd)
	if err != nil {
		t.Fatal(err)
	}
	if r.TDXModuleTCBStatus != tdx.StatusOutOfDate || r.TCBStatus != tdx.StatusUpToDate {
		t.Fatalf("statuses %+v", r.Statuses())
	}
	r, err = p.Verifier(t, now, p.Bundle(t, col(tdx.StatusUpToDate))).Verify(raw, rd)
	if err != nil || r.TDXModuleTCBStatus != tdx.StatusUpToDate {
		t.Fatalf("module UpToDate: %v %+v", err, r)
	}
	_, err = p.Verifier(t, now, p.Bundle(t, tdxtest.Collateral{Now: now})).Verify(raw, rd)
	mustFail(t, err, "no module identity", "TDX_01")
}

func TestRevocationAndFreshness(t *testing.T) {
	p := tdxtest.NewPKI(t)
	raw := p.Quote(t, tdxtest.Body{ReportData: rd})
	_, err := p.Verifier(t, now, p.Bundle(t, tdxtest.Collateral{Now: now, RevokePCK: []*big.Int{p.PCK.SerialNumber}})).Verify(raw, rd)
	mustFail(t, err, "revoked PCK", "PCK Leaf certificate in PCK certificate chain was revoked")
	_, err = p.Verifier(t, now, p.Bundle(t, tdxtest.Collateral{Now: now, RevokeCA: true})).Verify(raw, rd)
	mustFail(t, err, "revoked platform CA", "was revoked")
	_, err = p.Verifier(t, now.Add(31*24*time.Hour), p.Bundle(t, tdxtest.Collateral{Now: now})).Verify(raw, rd)
	mustFail(t, err, "stale collateral", "is not current: pck_crl.nextUpdate was due")
	other := p.Bundle(t, tdxtest.Collateral{Now: now, FMSPC: "00a06f000000"})
	_, err = p.Verifier(t, now, other).Verify(raw, rd)
	mustFail(t, err, "no collateral for the FMSPC", "no Intel collateral for this platform's FMSPC 50806f000000")
	// collateral of another PKI (same names, other keys) under this PKI's root: refused at load
	q := tdxtest.NewPKI(t)
	_, err = tdx.LoadStore(p.Pool(), tdxtest.WriteBundle(t, q.Bundle(t, tdxtest.Collateral{Now: now})))
	mustFail(t, err, "foreign collateral", "does not chain to the pinned root")
}

func TestStoreNextUpdate(t *testing.T) {
	p := tdxtest.NewPKI(t)
	s := p.Store(t, p.Bundle(t, tdxtest.Collateral{Now: now}))
	when, what := s.NextUpdate()
	if !when.Equal(now.Add(30*24*time.Hour)) || !strings.HasPrefix(what, tdxtest.SampleFMSPC) {
		t.Fatalf("next update %v %q", when, what)
	}
	_, err := tdx.LoadStore(p.Pool(), tdxtest.WriteBundle(t, p.Bundle(t, tdxtest.Collateral{Now: now})),
		tdxtest.WriteBundle(t, p.Bundle(t, tdxtest.Collateral{Now: now})))
	mustFail(t, err, "same FMSPC twice", "already loaded")
	_, err = tdx.LoadStore(p.Pool())
	mustFail(t, err, "no file", "no Intel collateral file")
}

func TestDecodeBundleStrict(t *testing.T) {
	p := tdxtest.NewPKI(t)
	raw, err := json.Marshal(p.Bundle(t, tdxtest.Collateral{Now: now}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tdx.DecodeBundle(raw); err != nil {
		t.Fatal(err)
	}
	edit := func(f func(m map[string]any)) []byte {
		m := map[string]any{}
		_ = json.Unmarshal(raw, &m)
		f(m)
		b, _ := json.Marshal(m)
		return b
	}
	for name, c := range map[string]struct {
		raw  []byte
		want string
	}{
		"unknown key":   {edit(func(m map[string]any) { m["extra"] = 1 }), "unexpected key"},
		"case variant":  {bytes.Replace(raw, []byte(`"fmspc"`), []byte(`"FMSPC"`), 1), "unexpected key"},
		"repeated key":  {bytes.Replace(raw, []byte(`{"format":1,`), []byte(`{"format":1,"format":1,`), 1), "more than once"},
		"trailing data": {append(append([]byte(nil), raw...), []byte(" {}")...), "trailing data"},
		"too big":       {make([]byte, tdx.MaxBundleSize+1), "limit"},
	} {
		if _, err := tdx.DecodeBundle(c.raw); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v (want %q)", name, err, c.want)
		}
	}
	// shape checks at load
	for name, c := range map[string]struct {
		f    func(b *tdx.Bundle)
		want string
	}{
		"format":         {func(b *tdx.Bundle) { b.Format = 2 }, "collateral format 2"},
		"fmspc case":     {func(b *tdx.Bundle) { b.FMSPC = strings.ToUpper(b.FMSPC) }, "lower-case hex"},
		"ca":             {func(b *tdx.Bundle) { b.CA = "other" }, "ca \"other\""},
		"tcb url":        {func(b *tdx.Bundle) { b.TCBInfo.URL += "x" }, "tcb_info: url"},
		"root crl http":  {func(b *tdx.Bundle) { b.RootCACRL.URL = "http://x/y" }, "not an https URL"},
		"empty body":     {func(b *tdx.Bundle) { b.QEIdentity.Body = nil }, "qe_identity: empty body"},
		"one-cert chain": {func(b *tdx.Bundle) { b.TCBInfo.IssuerChain = b.TCBInfo.IssuerChain[:len(b.TCBInfo.IssuerChain)/2] }, "issuer chain"},
		"bad crl":        {func(b *tdx.Bundle) { b.PCKCRL.Body = []byte("x") }, "pck_crl"},
		"fmspc mismatch": {func(b *tdx.Bundle) {
			b.FMSPC = "00a06f000000"
			b.TCBInfo.URL = strings.Replace(b.TCBInfo.URL, tdxtest.SampleFMSPC, b.FMSPC, 1)
		}, "tcb_info is for FMSPC"},
		"chain on root crl": {func(b *tdx.Bundle) { b.RootCACRL.IssuerChain = b.PCKCRL.IssuerChain }, "unexpected issuer chain"},
	} {
		b := p.Bundle(t, tdxtest.Collateral{Now: now})
		c.f(b)
		_, err := tdx.LoadStore(p.Pool(), tdxtest.WriteBundle(t, b))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v (want %q)", name, err, c.want)
		}
	}
	_, err = tdx.LoadStore(p.Pool(), filepath.Join(t.TempDir(), "missing.json"))
	if !os.IsNotExist(unwrapAll(err)) {
		t.Errorf("missing file: %v", err)
	}
}

func unwrapAll(err error) error {
	for {
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return err
		}
		err = u.Unwrap()
	}
}

// TestFetch runs the PCS download against go-tdx-guest's fake PCS (the Intel sample responses): the bundle equals the
// one built from the same data, loads under the Intel root, and verifies the sample quote's signatures.
func TestFetch(t *testing.T) {
	b, err := tdx.Fetch(tdxtesting.TestGetter, "50806F000000", "platform", tdxtest.IntelSampleTime)
	if err != nil {
		t.Fatal(err)
	}
	want := tdxtest.IntelSample(t)
	for name, pair := range map[string][2]tdx.Response{
		"tcb_info": {b.TCBInfo, want.TCBInfo}, "qe_identity": {b.QEIdentity, want.QEIdentity},
		"pck_crl": {b.PCKCRL, want.PCKCRL}, "root_ca_crl": {b.RootCACRL, want.RootCACRL},
	} {
		if pair[0].URL != pair[1].URL || pair[0].IssuerChain != pair[1].IssuerChain || !bytes.Equal(pair[0].Body, pair[1].Body) {
			t.Errorf("%s differs", name)
		}
	}
	if b.FMSPC != tdxtest.SampleFMSPC || b.CA != "platform" {
		t.Fatalf("bundle %s %s", b.FMSPC, b.CA)
	}
	roots, _ := tdx.IntelRoots()
	s, err := tdx.LoadStore(roots, tdxtest.WriteBundle(t, b))
	if err != nil {
		t.Fatal(err)
	}
	v := &tdx.Verifier{Roots: roots, Store: s, Clock: func() time.Time { return tdxtest.IntelSampleTime },
		Accepted: map[string]bool{tdx.StatusUpToDate: true, tdx.StatusOutOfDate: true}}
	if err := v.Authenticate(tdxtest.IntelSampleQuote(t)); err != nil {
		t.Fatal(err)
	}
	_, err = tdx.Fetch(tdxtesting.TestGetter, "00a06f000000", "platform", now)
	mustFail(t, err, "unknown FMSPC", "GET https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=00a06f000000")
}

// TestQuoteV5Parses: the format-5 sample (TDX 1.5) parses and its signatures verify without collateral (no
// collateral matching it exists in go-tdx-guest's test data); the verifier reads its body like format 4's.
func TestQuoteV5Parses(t *testing.T) {
	q, err := abi.QuoteToProto(testdata.RawQuoteV5)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := q.(*pb.QuoteV5); !ok {
		t.Fatalf("type %T", q)
	}
	at := time.Date(2026, 2, 3, 1, 0, 0, 0, time.UTC)
	if err := verify.TdxQuote(q, &verify.Options{Now: &verify.TimeSet{PckCertChain: at, TcbInfo: at, QeIdentity: at, PckCrl: at, RootCaCrl: at}}); err != nil {
		t.Fatal(err)
	}
	p := tdxtest.NewPKI(t)
	v := p.Verifier(t, now, p.Bundle(t, tdxtest.Collateral{Now: now, FMSPC: "90c06f000000"}))
	_, err = v.Verify(testdata.RawQuoteV5, rd)
	mustFail(t, err, "format 5 under the synthetic root", "certificate signed by unknown authority")
}

func x509Opts(roots *x509.CertPool, ch *verify.PCKCertificateChain) x509.VerifyOptions {
	inter := x509.NewCertPool()
	inter.AddCert(ch.IntermediateCertificate)
	return x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: tdxtest.IntelSampleTime,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}
}
