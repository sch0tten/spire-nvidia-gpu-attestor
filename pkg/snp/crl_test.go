package snp

// AMD's revocation list (crl.go, docs/DESIGN.md §14). Real data: the lists AMD served on 2026-12-28 for Genoa, Milan
// and Turin (testdata/fixtures/amd-crl), the lab host's ARK/ASK/VCEK and its report (testdata/fixtures/snp). The Genoa
// list names one certificate AMD really revoked, an earlier SEV-Genoa ASK (serial 0x020001): the tests use it as the
// revoked case. A list that names the current ASK does not exist, so that case uses a list of the same issuer name
// signed by a test key, put in place past the signature check (same package).

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	spb "github.com/google/go-sev-guest/proto/sevsnp"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
)

var (
	crlIssued  = time.Date(2026, 11, 24, 3, 56, 4, 0, time.UTC)  // genoa.crl thisUpdate
	crlExpires = time.Date(2027, 1, 9, 1, 0, 0, 0, time.UTC)     // nextUpdate of all three lists
	crlNow     = time.Date(2026, 12, 28, 1, 46, 16, 0, time.UTC) // when they were fetched
)

func mustFailWith(t *testing.T, err error, what, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: accepted", what)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("%s: refused, but not for the expected reason: %v (want %q)", what, err, want)
	}
}

func builtin(t testing.TB, p spb.SevProduct_SevProductName) (ark, ask *x509.Certificate) {
	t.Helper()
	ark, ask, err := BuiltinChain(p)
	if err != nil {
		t.Fatal(err)
	}
	return ark, ask
}

func genoaCRL(t testing.TB) (*CRL, *x509.Certificate, *x509.Certificate) {
	t.Helper()
	ark, ask := builtin(t, spb.SevProduct_SEV_PRODUCT_GENOA)
	c, err := ParseCRL(fixtures.Read(t, "amd-crl", "genoa.crl"), ark)
	if err != nil {
		t.Fatal(err)
	}
	return c, ark, ask
}

// Each real list verifies under the ARK built in for its product line, is the one the ASK's distribution point
// names, and does not list that line's ASK.
func TestCRL_RealListsVerify(t *testing.T) {
	for _, tc := range []struct {
		file, line string
		product    spb.SevProduct_SevProductName
		entries    int
	}{
		{"genoa.crl", "Genoa", spb.SevProduct_SEV_PRODUCT_GENOA, 1},
		{"milan.crl", "Milan", spb.SevProduct_SEV_PRODUCT_MILAN, 0},
		{"turin.crl", "Turin", spb.SevProduct_SEV_PRODUCT_TURIN, 0},
	} {
		t.Run(tc.line, func(t *testing.T) {
			ark, ask := builtin(t, tc.product)
			c, err := ParseCRL(fixtures.Read(t, "amd-crl", tc.file), ark)
			if err != nil {
				t.Fatal(err)
			}
			if c.Issuer() != "ARK-"+tc.line || c.Entries() != tc.entries {
				t.Errorf("issuer %q, %d entries", c.Issuer(), c.Entries())
			}
			if _, next := c.Window(); !next.Equal(crlExpires) {
				t.Errorf("nextUpdate %s", next)
			}
			if err := c.Check(ask, crlNow); err != nil {
				t.Errorf("the current ASK: %v", err)
			}
			u, err := CRLURL(ask)
			if err != nil || u != "https://kdsintf.amd.com/vcek/v1/"+tc.line+"/crl" {
				t.Errorf("CRL URL %q, %v", u, err)
			}
		})
	}
}

// The operator's certificate files of the lab host are the built-in Genoa chain (Siena is signed under it), so a list
// verified with either is verified with both.
func TestCRL_FixtureChainIsTheBuiltinGenoaChain(t *testing.T) {
	ark, ask := builtin(t, spb.SevProduct_SEV_PRODUCT_GENOA)
	v := verifier(t, spb.SevProduct_SEV_PRODUCT_GENOA)
	if !bytes.Equal(v.Ark, ark.Raw) || !bytes.Equal(v.Ask, ask.Raw) {
		t.Fatal("testdata/fixtures/snp ARK/ASK differ from go-sev-guest's built-in Genoa chain")
	}
	for _, n := range []string{"siena", "bergamo", "genoa"} {
		if p, err := ProductByName(n); err != nil || p != spb.SevProduct_SEV_PRODUCT_GENOA {
			t.Errorf("%s -> %v, %v", n, p, err)
		}
	}
}

// AMD really revoked an earlier SEV-Genoa ASK (serial 0x020001, 2022-10-31): the real list refuses it.
func TestCRL_RealRevokedASKRefused(t *testing.T) {
	c, ark, ask := genoaCRL(t)
	old := &x509.Certificate{RawIssuer: ark.RawSubject, Issuer: ark.Subject, Subject: ask.Subject, SerialNumber: big.NewInt(0x020001)}
	err := c.Check(old, crlNow)
	mustFailWith(t, err, "the ASK AMD revoked in 2022", `AMD revoked "SEV-Genoa" (serial 0x20001) on 2022-10-31T17:00:00Z`)
	if ask.SerialNumber.Cmp(big.NewInt(0x020002)) != 0 {
		t.Fatalf("the current ASK's serial is %#x", ask.SerialNumber)
	}
}

// The window: current from thisUpdate up to, not including, nextUpdate.
func TestCRL_Window(t *testing.T) {
	c, _, ask := genoaCRL(t)
	for _, at := range []time.Time{crlIssued, crlNow, crlExpires.Add(-time.Second)} {
		if err := c.Check(ask, at); err != nil {
			t.Errorf("at %s: %v", at, err)
		}
	}
	mustFailWith(t, c.Check(ask, crlIssued.Add(-time.Second)), "before thisUpdate", "is not valid before 2026-11-24T03:56:04Z")
	mustFailWith(t, c.Check(ask, crlExpires), "at nextUpdate", "is not current: its nextUpdate was 2027-01-09T01:00:00Z")
	mustFailWith(t, c.Check(ask, crlExpires.AddDate(1, 0, 0)), "a year later", "is not current")
	mustFailWith(t, c.Current(crlExpires), "Current at nextUpdate", "is not current")
}

// A list says nothing about a certificate of another issuer: Milan's ASK against Genoa's list is refused, not passed.
func TestCRL_CertificateOfAnotherIssuerIsNotCovered(t *testing.T) {
	c, _, _ := genoaCRL(t)
	_, milanASK := builtin(t, spb.SevProduct_SEV_PRODUCT_MILAN)
	mustFailWith(t, c.Check(milanASK, crlNow), "Milan's ASK against Genoa's list", "the list does not cover it")
}

// testCA is a CA certificate with the subject of real, and its own key.
func testCA(t *testing.T, real *x509.Certificate) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), RawSubject: real.RawSubject, NotBefore: crlIssued.AddDate(-1, 0, 0),
		NotAfter: crlExpires.AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: []byte{1, 2, 3, 4}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ca.RawSubject, real.RawSubject) {
		t.Fatal("the test CA does not carry the real subject")
	}
	return ca, k
}

// forgedList is a list with the real ARK's name, signed by a test key, that names serials.
func forgedList(t *testing.T, real *x509.Certificate, this, next time.Time, serials ...int64) []byte {
	t.Helper()
	ca, k := testCA(t, real)
	var entries []x509.RevocationListEntry
	for _, s := range serials {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: big.NewInt(s), RevocationTime: this})
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(99), ThisUpdate: this, NextUpdate: next,
		RevokedCertificateEntries: entries}, ca, k)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// What authenticates a list is the ARK's signature: another product line's ARK, a key that merely carries the ARK's
// name, and a changed byte are all refused when the list is loaded.
func TestCRL_OnlyTheARKsSignatureCounts(t *testing.T) {
	ark, _ := builtin(t, spb.SevProduct_SEV_PRODUCT_GENOA)
	milanARK, _ := builtin(t, spb.SevProduct_SEV_PRODUCT_MILAN)
	real := fixtures.Read(t, "amd-crl", "genoa.crl")

	_, err := ParseCRL(real, milanARK)
	mustFailWith(t, err, "Genoa's list under Milan's ARK", "is not the ARK")

	_, err = ParseCRL(forgedList(t, ark, crlIssued, crlExpires), ark)
	mustFailWith(t, err, "a list with the ARK's name and another key", `is not signed by the ARK "ARK-Genoa"`)

	for _, off := range []int{len(real) - 1, len(real) / 2, 40} {
		bad := bytes.Clone(real)
		bad[off] ^= 0x01
		if _, err := ParseCRL(bad, ark); err == nil {
			t.Errorf("a list with byte %d changed loaded", off)
		}
	}
}

// Encodings and bounds: DER and PEM load; another PEM type, data after the PEM block and an oversized file do not.
func TestCRL_Encodings(t *testing.T) {
	ark, ask := builtin(t, spb.SevProduct_SEV_PRODUCT_GENOA)
	der := fixtures.Read(t, "amd-crl", "genoa.crl")
	asPEM := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})
	c, err := ParseCRL(asPEM, ark)
	if err != nil {
		t.Fatalf("PEM: %v", err)
	}
	if err := c.Check(ask, crlNow); err != nil {
		t.Fatal(err)
	}
	_, err = ParseCRL(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), ark)
	mustFailWith(t, err, "a CERTIFICATE block", "is not a CRL")
	_, err = ParseCRL(append(bytes.Clone(asPEM), "trailing"...), ark)
	mustFailWith(t, err, "data after the PEM block", "data after the PEM CRL")
	_, err = ParseCRL(make([]byte, MaxCRLSize+1), ark)
	mustFailWith(t, err, "an oversized file", "limit")
	_, err = ParseCRL(nil, ark)
	mustFailWith(t, err, "an empty file", "parse CRL")

	dir := t.TempDir()
	p := filepath.Join(dir, "genoa.crl")
	if err := os.WriteFile(p, der, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCRL(p, ark.Raw); err != nil {
		t.Fatalf("LoadCRL: %v", err)
	}
	if _, err := LoadCRL(filepath.Join(dir, "missing.crl"), ark.Raw); err == nil {
		t.Error("a missing file loaded")
	}
	if _, err := LoadCRL(p, []byte("not a certificate")); err == nil {
		t.Error("loaded with an unparsable ARK")
	}
}

// The verifier with a list: the real report passes while the list is current, and is refused once it is not, or
// when a list names the ASK. Without a list nothing changes (every other test in this package).
func TestVerifierWithCRL(t *testing.T) {
	rep, rd := fixture(t)
	list, ark, ask := genoaCRL(t)
	at := func(ts time.Time) *CertVerifier {
		v := verifier(t, spb.SevProduct_SEV_PRODUCT_GENOA)
		v.CRL, v.Clock = list, func() time.Time { return ts }
		return v
	}
	if _, err := at(crlNow).Verify(rep, rd); err != nil {
		t.Fatalf("with the current list: %v", err)
	}
	_, err := at(crlExpires.Add(time.Hour)).Verify(rep, rd)
	mustFailWith(t, err, "with an expired list", "SNP revocation check: AMD's CRL is not current")
	_, err = at(crlIssued.Add(-time.Hour)).Verify(rep, rd)
	mustFailWith(t, err, "before the list's thisUpdate", "SNP revocation check: AMD's CRL is not valid before")

	// A list that names the current ASK. It cannot be made with AMD's key, so it is put in place past ParseCRL, which
	// refuses it (TestCRL_OnlyTheARKsSignatureCounts).
	forged, err := x509.ParseRevocationList(forgedList(t, ark, crlIssued, crlExpires, ask.SerialNumber.Int64()))
	if err != nil {
		t.Fatal(err)
	}
	v := at(crlNow)
	v.CRL = &CRL{list: forged, ark: ark}
	_, err = v.Verify(rep, rd)
	mustFailWith(t, err, "with the ASK on the list", `SNP revocation check: AMD revoked "SEV-Genoa" (serial 0x20002)`)

	// The revocation check does not replace the others: a wrong binding is still refused with a current list.
	bad := bytes.Clone(rd)
	bad[0] ^= 1
	_, err = at(crlNow).Verify(rep, bad)
	mustFailWith(t, err, "wrong report_data with a current list", "report_data does not match")
}

func TestCRLURLRefusesOddDistributionPoints(t *testing.T) {
	for name, dps := range map[string][]string{
		"none":  nil,
		"two":   {"https://kdsintf.amd.com/vcek/v1/Genoa/crl", "https://example.org/crl"},
		"plain": {"http://kdsintf.amd.com/vcek/v1/Genoa/crl"},
		"ldap":  {"ldap://kdsintf.amd.com/crl"},
	} {
		if u, err := CRLURL(&x509.Certificate{Subject: pkix.Name{CommonName: "SEV-Test"}, CRLDistributionPoints: dps}); err == nil {
			t.Errorf("%s: %q", name, u)
		}
	}
}

// FuzzParseCRL: no input makes the loader panic, and nothing but a list the ARK signed loads.
func FuzzParseCRL(f *testing.F) {
	ark, _ := builtin(f, spb.SevProduct_SEV_PRODUCT_GENOA)
	real := fixtures.Read(f, "amd-crl", "genoa.crl")
	f.Add(real)
	f.Add(fixtures.Read(f, "amd-crl", "milan.crl"))
	f.Add(pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: real}))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, raw []byte) {
		c, err := ParseCRL(raw, ark)
		if err != nil {
			return
		}
		der := raw
		if blk, _ := pem.Decode(raw); blk != nil {
			der = blk.Bytes
		}
		list, err := x509.ParseRevocationList(der)
		if err != nil || list.CheckSignatureFrom(ark) != nil {
			t.Fatalf("a list that does not verify under the ARK loaded (%d entries)", c.Entries())
		}
	})
}
