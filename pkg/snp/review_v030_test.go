package snp

// v0.3.0 pre-release review (docs/REVIEWS.md), findings V1, V5 and V6: what the AMD revocation check is anchored on,
// and what counts as a complete list.
//
// V1. For Milan, Genoa and Turin reports go-sev-guest verifies the VCEK against its built-in ARK and ASK and does not
// look at the ASK and ARK handed to it. The list was verified against the configured ARK file and looked up for the
// configured ASK file, which nothing tied to the chain that had verified the VCEK. The data here is go-sev-guest's
// own real Milan attestation and VCEK (verify/testdata), which takes that path; the repository's SNP fixture is a
// Siena report and takes the other one.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/google/go-sev-guest/abi"
	spb "github.com/google/go-sev-guest/proto/sevsnp"
	sgtestdata "github.com/google/go-sev-guest/verify/testdata"
	"github.com/google/go-sev-guest/verify/trust"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
)

func milanReport(t *testing.T) (raw, reportData []byte) {
	t.Helper()
	rep, err := abi.ReportToProto(sgtestdata.AttestationBytes)
	if err != nil {
		t.Fatal(err)
	}
	return sgtestdata.AttestationBytes, rep.ReportData
}

func milanVerifier(ask, ark []byte, list *CRL) *CertVerifier {
	return &CertVerifier{Vcek: sgtestdata.VcekBytes, Ask: ask, Ark: ark, Product: spb.SevProduct_SEV_PRODUCT_MILAN, CRL: list,
		Clock: func() time.Time { return crlNow }}
}

func milanList(t *testing.T) (*CRL, *x509.Certificate, *x509.Certificate) {
	t.Helper()
	ark, ask := builtin(t, spb.SevProduct_SEV_PRODUCT_MILAN)
	list, err := ParseCRL(fixtures.Read(t, "amd-crl", "milan.crl"), ark)
	if err != nil {
		t.Fatal(err)
	}
	return list, ark, ask
}

// The standard path with a list: a real Milan report, Milan's chain and AMD's Milan list pass; without a list the
// same report passes whatever the ASK and ARK files hold, as in v0.2.0 (go-sev-guest does not use them).
func TestREVIEW030_V1_StandardPathWithTheRightChainAndList(t *testing.T) {
	raw, rd := milanReport(t)
	list, ark, ask := milanList(t)
	res, err := milanVerifier(ask.Raw, ark.Raw, list).Verify(raw, rd)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.ChipID) == 0 {
		t.Error("no chip ID")
	}
	gArk, gAsk := builtin(t, spb.SevProduct_SEV_PRODUCT_GENOA)
	if _, err := milanVerifier(gAsk.Raw, gArk.Raw, nil).Verify(raw, rd); err != nil {
		t.Errorf("INFO: without a list the ASK and ARK files of another product line no longer pass on this path: %v "+
			"(a behaviour change for v0.2.0 configurations: say so in the changelog)", err)
	}
}

// amd_product = milan with Genoa's ASK, ARK and list: the Milan ASK that signed the VCEK was never looked up.
func TestREVIEW030_V1_AnotherProductLinesChainAndListRefused(t *testing.T) {
	raw, rd := milanReport(t)
	gArk, gAsk := builtin(t, spb.SevProduct_SEV_PRODUCT_GENOA)
	list, err := ParseCRL(fixtures.Read(t, "amd-crl", "genoa.crl"), gArk)
	if err != nil {
		t.Fatal(err)
	}
	_, err = milanVerifier(gAsk.Raw, gArk.Raw, list).Verify(raw, rd)
	mustFailWith(t, err, "Genoa's chain and list for a Milan report", "SNP revocation check: the configured ARK is not AMD's ARK of product line Milan")

	// Milan's files with Genoa's list: the list was verified against another ARK than the reports are
	_, mArk, mAsk := milanList(t)
	_, err = milanVerifier(mAsk.Raw, mArk.Raw, list).Verify(raw, rd)
	mustFailWith(t, err, "Genoa's list for Milan's chain", "SNP revocation check: the CRL was not verified against the ARK")

	// Milan's ARK with Genoa's ASK
	mList, _, _ := milanList(t)
	_, err = milanVerifier(gAsk.Raw, mArk.Raw, mList).Verify(raw, rd)
	mustFailWith(t, err, "Genoa's ASK under Milan's ARK", "SNP revocation check: the configured ASK is not AMD's ASK of product line Milan")
}

// A self-made ARK and ASK with a list signed by that ARK load through ParseCRL; the report is refused all the same.
func TestREVIEW030_V1_SelfMadeARKAndListRefused(t *testing.T) {
	raw, rd := milanReport(t)
	arkKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	arkT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "not AMD"}, NotBefore: crlIssued.AddDate(-1, 0, 0),
		NotAfter: crlExpires.AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId: []byte{9, 9, 9}}
	arkDER, err := x509.CreateCertificate(rand.Reader, arkT, arkT, &arkKey.PublicKey, arkKey)
	if err != nil {
		t.Fatal(err)
	}
	ark, err := x509.ParseCertificate(arkDER)
	if err != nil {
		t.Fatal(err)
	}
	askKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	askT := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "not AMD either"}, NotBefore: arkT.NotBefore,
		NotAfter: arkT.NotAfter, IsCA: true, BasicConstraintsValid: true}
	askDER, err := x509.CreateCertificate(rand.Reader, askT, ark, &askKey.PublicKey, arkKey)
	if err != nil {
		t.Fatal(err)
	}
	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: crlIssued, NextUpdate: crlExpires}, ark, arkKey)
	if err != nil {
		t.Fatal(err)
	}
	list, err := ParseCRL(crlDER, ark)
	if err != nil {
		t.Fatalf("the self-made list does not load under its own ARK: %v", err)
	}
	_, err = milanVerifier(askDER, arkDER, list).Verify(raw, rd)
	mustFailWith(t, err, "a self-made ARK, ASK and list", "SNP revocation check: the configured ARK is not AMD's ARK")
}

// The certificate looked up is the ASK that signed the VCEK, not whatever the ASK file holds: with Milan's ASVK (the
// VLEK signing key, same issuer) as the ASK file, a list that names the ASK refuses, and so does the configuration.
func TestREVIEW030_V1_TheASKLookedUpIsTheOneThatSignedTheVCEK(t *testing.T) {
	raw, rd := milanReport(t)
	_, ark, ask := milanList(t)
	var asvk *x509.Certificate
	for rest := trust.AskArkMilanVlekBytes; ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		if c.Subject.CommonName == "SEV-VLEK-Milan" {
			asvk = c
		}
	}
	if asvk == nil {
		t.Fatal("no ASVK in go-sev-guest's Milan VLEK bundle")
	}
	// AMD's key cannot sign a list that names the current ASK, so one is put in place past ParseCRL, which refuses
	// it (TestCRL_OnlyTheARKsSignatureCounts).
	forged, err := x509.ParseRevocationList(forgedList(t, ark, crlIssued, crlExpires, ask.SerialNumber.Int64()))
	if err != nil {
		t.Fatal(err)
	}
	naming := &CRL{list: forged, ark: ark}
	_, err = milanVerifier(ask.Raw, ark.Raw, naming).Verify(raw, rd)
	mustFailWith(t, err, "the ASK on the list", `SNP revocation check: AMD revoked "SEV-Milan" (serial 0x10001)`)
	_, err = milanVerifier(asvk.Raw, ark.Raw, naming).Verify(raw, rd)
	mustFailWith(t, err, "the ASVK as the ASK file, the ASK on the list", "SNP revocation check: the configured ASK is not AMD's ASK of product line Milan")
}

// CRLSubject, the statement the check rests on: the built-in ARK and ASK of the product line, the same certificates
// in the files, and a VCEK that the ASK signed.
func TestREVIEW030_V1_CRLSubject(t *testing.T) {
	_, mArk, mAsk := milanList(t)
	gArk, gAsk := builtin(t, spb.SevProduct_SEV_PRODUCT_GENOA)

	ark, ask, err := milanVerifier(mAsk.Raw, mArk.Raw, nil).CRLSubject()
	if err != nil || !ark.Equal(mArk) || !ask.Equal(mAsk) {
		t.Fatalf("Milan: %v", err)
	}
	// the lab's Siena chip: Genoa's chain
	v := verifier(t, spb.SevProduct_SEV_PRODUCT_GENOA)
	if ark, ask, err = v.CRLSubject(); err != nil || !ark.Equal(gArk) || !ask.Equal(gAsk) {
		t.Fatalf("the fixture's chain: %v", err)
	}

	// a VCEK of another product line under the right files: no ASK of this line signed it
	other := &CertVerifier{Vcek: sgtestdata.VcekBytes, Ask: gAsk.Raw, Ark: gArk.Raw, Product: spb.SevProduct_SEV_PRODUCT_GENOA}
	_, _, err = other.CRLSubject()
	mustFailWith(t, err, "a Milan VCEK with Genoa's chain", "the configured VCEK is not signed by AMD's ASK of product line Genoa")

	unset := &CertVerifier{Vcek: sgtestdata.VcekBytes, Ask: mAsk.Raw, Ark: mArk.Raw}
	_, _, err = unset.CRLSubject()
	mustFailWith(t, err, "no product line", "the AMD product line is not set")

	bad := &CertVerifier{Vcek: []byte("not a certificate"), Ask: mAsk.Raw, Ark: mArk.Raw, Product: spb.SevProduct_SEV_PRODUCT_MILAN}
	_, _, err = bad.CRLSubject()
	mustFailWith(t, err, "a VCEK that does not parse", "VCEK:")
}

// V5: whether a list names a certificate does not depend on the list being current.
func TestREVIEW030_V5_RevokedIsSaidOfAnExpiredListToo(t *testing.T) {
	c, ark, ask := genoaCRL(t)
	old := &x509.Certificate{RawIssuer: ark.RawSubject, Issuer: ark.Subject, Subject: ask.Subject, SerialNumber: big.NewInt(0x020001)}
	mustFailWith(t, c.Revoked(old), "the ASK AMD revoked in 2022", `AMD revoked "SEV-Genoa" (serial 0x20001) on 2022-10-31T17:00:00Z`)
	if err := c.Revoked(ask); err != nil {
		t.Errorf("the current ASK: %v", err)
	}
	// past nextUpdate, Check reports the list; Revoked still reports the certificate
	mustFailWith(t, c.Check(old, crlExpires.Add(time.Hour)), "an expired list", "is not current")
	mustFailWith(t, c.Revoked(old), "Revoked, whatever the time", "AMD revoked")
	_, milanASK := builtin(t, spb.SevProduct_SEV_PRODUCT_MILAN)
	mustFailWith(t, c.Revoked(milanASK), "another issuer's certificate", "the list does not cover it")
}

// V5 at start-up: UseCRL, which the server calls when it loads amd_crl, refuses a list that names the ASK whether or
// not the list is still current, and a list verified against another ARK. (Only AMD can sign such a list for a
// current ASK, so it is put in place past ParseCRL, which refuses it: TestCRL_OnlyTheARKsSignatureCounts.)
func TestREVIEW030_V5_UseCRLRefusesAListThatNamesTheASKEvenWhenExpired(t *testing.T) {
	good, ark, ask := milanList(t)
	for name, window := range map[string][2]time.Time{
		"current": {crlIssued, crlExpires},
		"expired": {crlIssued.AddDate(-2, 0, 0), crlIssued.AddDate(-1, 0, 0)},
	} {
		forged, err := x509.ParseRevocationList(forgedList(t, ark, window[0], window[1], ask.SerialNumber.Int64()))
		if err != nil {
			t.Fatal(err)
		}
		v := milanVerifier(ask.Raw, ark.Raw, nil)
		mustFailWith(t, v.UseCRL(&CRL{list: forged, ark: ark}), "a "+name+" list that names the ASK", `AMD revoked "SEV-Milan" (serial 0x10001)`)
		if v.CRL != nil {
			t.Errorf("%s: the refused list is in use", name)
		}
	}
	v := milanVerifier(ask.Raw, ark.Raw, nil)
	if err := v.UseCRL(good); err != nil || v.CRL != good {
		t.Fatalf("AMD's Milan list: %v", err)
	}
	// a list verified against another ARK, and a list that was never verified
	gList, _, _ := genoaCRL(t)
	mustFailWith(t, milanVerifier(ask.Raw, ark.Raw, nil).UseCRL(gList), "Genoa's list", "was not verified against the ARK")
	mustFailWith(t, milanVerifier(ask.Raw, ark.Raw, nil).UseCRL(&CRL{list: gList.list}), "an unverified list", "was not verified against the ARK")
	mustFailWith(t, milanVerifier(ask.Raw, ark.Raw, nil).UseCRL(nil), "no list", "was not verified against the ARK")
	// files that are not the chain: nothing to anchor a list on
	gArk, gAsk := builtin(t, spb.SevProduct_SEV_PRODUCT_GENOA)
	mustFailWith(t, milanVerifier(gAsk.Raw, gArk.Raw, nil).UseCRL(good), "Genoa's files under Milan", "the configured ARK is not AMD's ARK of product line Milan")
}

// V6: a list is used only when it is a complete list of the ARK's revocations. RFC 5280 §5.2: a CRL with a critical
// extension the application cannot process must not be used to determine the status of certificates.
func TestREVIEW030_V6_OnlyACompleteListLoads(t *testing.T) {
	ark, _ := builtin(t, spb.SevProduct_SEV_PRODUCT_GENOA)
	ca, key := testCA(t, ark) // the ARK's name with a test key: stands in for the signer, which ParseCRL verifies
	idp, err := asn1.Marshal(struct {
		OnlyUser bool `asn1:"tag:1"`
	}{true})
	if err != nil {
		t.Fatal(err)
	}
	base, err := asn1.Marshal(big.NewInt(12))
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte("other-ca.example.org")}})
	if err != nil {
		t.Fatal(err)
	}
	mk := func(l *x509.RevocationList) []byte {
		l.Number, l.ThisUpdate, l.NextUpdate = big.NewInt(13), crlIssued, crlExpires
		der, err := x509.CreateRevocationList(rand.Reader, l, ca, key)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	entry := func(exts ...pkix.Extension) []x509.RevocationListEntry {
		return []x509.RevocationListEntry{{SerialNumber: big.NewInt(77), RevocationTime: crlIssued, ExtraExtensions: exts}}
	}
	unknown := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}
	ext := func(id asn1.ObjectIdentifier, critical bool, value []byte) []pkix.Extension {
		return []pkix.Extension{{Id: id, Critical: critical, Value: value}}
	}
	loads := func(name string, l *x509.RevocationList) {
		t.Helper()
		if _, err := ParseCRL(mk(l), ca); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	refused := func(name, want string, l *x509.RevocationList) {
		t.Helper()
		_, err := ParseCRL(mk(l), ca)
		mustFailWith(t, err, name, want)
	}
	loads("a plain list", &x509.RevocationList{})
	loads("a list with one entry", &x509.RevocationList{RevokedCertificateEntries: entry()})
	loads("an entry with a reason", &x509.RevocationList{RevokedCertificateEntries: []x509.RevocationListEntry{
		{SerialNumber: big.NewInt(77), RevocationTime: crlIssued, ReasonCode: 1}}})
	loads("an unknown extension that is not critical", &x509.RevocationList{ExtraExtensions: ext(unknown, false, []byte{5, 0})})

	refused("a delta CRL", "delta CRL", &x509.RevocationList{ExtraExtensions: ext(oidDeltaCRLIndicator, true, base)})
	refused("a delta CRL not marked critical", "delta CRL", &x509.RevocationList{ExtraExtensions: ext(oidDeltaCRLIndicator, false, base)})
	refused("a list for one distribution point", "issuingDistributionPoint",
		&x509.RevocationList{ExtraExtensions: ext(oidIssuingDistributionPoint, true, idp)})
	refused("an unknown critical extension", "critical extension", &x509.RevocationList{ExtraExtensions: ext(unknown, true, []byte{5, 0})})
	refused("an entry about another issuer's certificate", "has an extension this verifier does not apply",
		&x509.RevocationList{RevokedCertificateEntries: entry(ext(oidCertificateIssuer, true, issuer)...)})
	refused("an entry with an unknown critical extension", "has an extension this verifier does not apply",
		&x509.RevocationList{RevokedCertificateEntries: entry(ext(unknown, true, []byte{5, 0})...)})

	// AMD's real lists carry no such extension, and nothing after the list
	for _, f := range []string{"genoa.crl", "milan.crl", "turin.crl"} {
		raw := fixtures.Read(t, "amd-crl", f)
		line := map[string]spb.SevProduct_SevProductName{"genoa.crl": spb.SevProduct_SEV_PRODUCT_GENOA, "milan.crl": spb.SevProduct_SEV_PRODUCT_MILAN,
			"turin.crl": spb.SevProduct_SEV_PRODUCT_TURIN}[f]
		a, _ := builtin(t, line)
		if _, err := ParseCRL(raw, a); err != nil {
			t.Errorf("%s: %v", f, err)
		}
		_, err := ParseCRL(append(append([]byte(nil), raw...), []byte("anything after the list")...), a)
		mustFailWith(t, err, f+" followed by other bytes", "bytes of data after the CRL")
	}
}
