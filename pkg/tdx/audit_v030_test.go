package tdx_test

// v0.3.0 audit (docs/REVIEWS.md), finding A5: a collateral file was checked for its shape and its issuer chains when
// it was loaded, but Intel's signatures over the TCB info, the QE identity and the two CRLs were left to the first
// attestation. A file edited or damaged after the fetch loaded, `tdx-collateral check` reported it current until the
// (edited) date, and the server started with it; every attestation then failed. Nothing unsigned was ever used for a
// decision (go-tdx-guest verifies the same bytes at each attestation), so this is a check that came too late, not a
// bypass. The signatures are verified at load now.

import (
	"bytes"
	"strings"
	"testing"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/tdxtest"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/tdx"
)

func realBundle(t *testing.T) *tdx.Bundle {
	t.Helper()
	b, err := tdx.DecodeBundle(fixtures.Read(t, "intel", realFMSPC+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func replaceOnce(t *testing.T, body []byte, old, new string) []byte {
	t.Helper()
	if bytes.Count(body, []byte(old)) != 1 {
		t.Fatalf("%q is in the body %d times, want once", old, bytes.Count(body, []byte(old)))
	}
	return bytes.Replace(body, []byte(old), []byte(new), 1)
}

// Real Intel collateral with the TCB info's nextUpdate moved a year ahead: the file read as current until 2028.
func TestAudit_A5_RealCollateralEditedTCBInfoRefusedAtLoad(t *testing.T) {
	roots, err := tdx.IntelRoots()
	if err != nil {
		t.Fatal(err)
	}
	b := realBundle(t)
	b.TCBInfo.Body = replaceOnce(t, b.TCBInfo.Body, `"nextUpdate":"2027-01-01T18:50:00Z"`, `"nextUpdate":"2028-01-01T18:50:00Z"`)
	s, err := tdx.LoadStore(roots, tdxtest.WriteBundle(t, b))
	if err == nil {
		when, what := s.NextUpdate()
		t.Fatalf("a TCB info edited after Intel signed it loaded; the store reads as current until %s (%s)", when, what)
	}
	mustFail(t, err, "edited TCB info", "tcb_info: Intel's signature")
}

// The same for the QE identity, and for a signature that is not one.
func TestAudit_A5_RealCollateralEditedQEIdentityRefusedAtLoad(t *testing.T) {
	roots, err := tdx.IntelRoots()
	if err != nil {
		t.Fatal(err)
	}
	b := realBundle(t)
	b.QEIdentity.Body = replaceOnce(t, b.QEIdentity.Body, `"nextUpdate":"2027-01-01T18:41:07Z"`, `"nextUpdate":"2028-01-01T18:41:07Z"`)
	_, err = tdx.LoadStore(roots, tdxtest.WriteBundle(t, b))
	mustFail(t, err, "edited QE identity", "qe_identity: Intel's signature")

	b = realBundle(t)
	i := bytes.LastIndex(b.TCBInfo.Body, []byte(`"signature":"`))
	if i < 0 {
		t.Fatal("no signature in the TCB info body")
	}
	b.TCBInfo.Body = append(append([]byte(nil), b.TCBInfo.Body[:i]...), []byte(`"signature":"00ff"}`)...)
	_, err = tdx.LoadStore(roots, tdxtest.WriteBundle(t, b))
	mustFail(t, err, "short signature", "tcb_info: Intel's signature")
}

// A CRL whose signature does not verify (here: one flipped bit in the signature) is refused at load.
func TestAudit_A5_RealCollateralDamagedCRLRefusedAtLoad(t *testing.T) {
	roots, err := tdx.IntelRoots()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"pck_crl", "root_ca_crl"} {
		b := realBundle(t)
		r := &b.PCKCRL
		if name == "root_ca_crl" {
			r = &b.RootCACRL
		}
		r.Body = bytes.Clone(r.Body)
		r.Body[len(r.Body)-1] ^= 0x01
		_, err = tdx.LoadStore(roots, tdxtest.WriteBundle(t, b))
		mustFail(t, err, name+" with a damaged signature", name+": ")
	}
}

// A CRL signed by another issuer than the one the bundle names (the PCK CRL of the other PCK CA, or one bundle's CRLs
// swapped) is refused at load.
func TestAudit_A5_SwappedCRLsRefusedAtLoad(t *testing.T) {
	p := tdxtest.NewPKI(t)
	b := p.Bundle(t, tdxtest.Collateral{Now: now})
	if _, err := tdx.LoadStore(p.Pool(), tdxtest.WriteBundle(t, b)); err != nil {
		t.Fatalf("harness: the synthetic bundle does not load: %v", err)
	}
	b.PCKCRL.Body, b.RootCACRL.Body = b.RootCACRL.Body, b.PCKCRL.Body
	_, err := tdx.LoadStore(p.Pool(), tdxtest.WriteBundle(t, b))
	if err == nil || !strings.Contains(err.Error(), "crl") {
		t.Fatalf("a bundle with its two CRLs swapped loaded: %v", err)
	}
}

// Every genuine bundle the tests use still loads: Intel's real collateral, go-tdx-guest's Intel-signed sample and the
// synthetic PKI's.
func TestAudit_A5_GenuineCollateralLoads(t *testing.T) {
	roots, err := tdx.IntelRoots()
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string]*tdx.Bundle{"real": realBundle(t), "go-tdx-guest sample": tdxtest.IntelSample(t)} {
		if _, err := tdx.LoadStore(roots, tdxtest.WriteBundle(t, b)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	p := tdxtest.NewPKI(t)
	if _, err := tdx.LoadStore(p.Pool(), tdxtest.WriteBundle(t, p.Bundle(t, tdxtest.Collateral{Now: now}))); err != nil {
		t.Errorf("synthetic: %v", err)
	}
}
