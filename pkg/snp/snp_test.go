package snp

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/google/go-sev-guest/abi"
	spb "github.com/google/go-sev-guest/proto/sevsnp"
	"github.com/google/go-sev-guest/verify"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
)

// Fixture: an SEV-SNP guest report of 2026-11-08 (EPYC 8124P Siena host), its request data and the VCEK/ASK/ARK
// verified by snpguest that day (testdata/fixtures/snp).

func fixture(t testing.TB) ([]byte, []byte) {
	t.Helper()
	return fixtures.Read(t, "snp", "report.bin"), fixtures.Read(t, "snp", "request-data.bin")
}

func verifier(t testing.TB, product spb.SevProduct_SevProductName) *CertVerifier {
	t.Helper()
	v, err := NewCertVerifierFromFiles(fixtures.Path(t, "snp", "vcek.pem"), fixtures.Path(t, "snp", "ask.pem"), fixtures.Path(t, "snp", "ark.pem"), product)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestSienaReportVerifiesAsGenoa(t *testing.T) {
	rep, rd := fixture(t)
	r, err := verifier(t, spb.SevProduct_SEV_PRODUCT_GENOA).Verify(rep, rd)
	if err != nil {
		t.Fatal(err)
	}
	if r.Measurement != "856813ce45ac9c6bfd4d496070a7099b4148c270d9d7c7721da8cc3deca4a094d4bc78d9fcc6a6782b88fde972fee55e" {
		t.Errorf("measurement = %s", r.Measurement)
	}
	if r.Policy.Debug || r.Policy.MigrateMA {
		t.Errorf("policy = %+v", r.Policy)
	}
}

func TestReportDataMismatch(t *testing.T) {
	rep, rd := fixture(t)
	bad := bytes.Clone(rd)
	bad[0] ^= 1
	_, err := verifier(t, spb.SevProduct_SEV_PRODUCT_GENOA).Verify(rep, bad)
	if err == nil {
		t.Fatal("verified with the wrong report_data")
	}
	// the refusal names both values (first 8 bytes)
	want := fmt.Sprintf("(got %s…, want %s…)", hex.EncodeToString(rd[:8]), hex.EncodeToString(bad[:8]))
	if !strings.Contains(err.Error(), "SNP report_data does not match the expected binding value "+want) {
		t.Fatalf("refusal %q lacks %q", err, want)
	}
}

func TestFlippedReportBit(t *testing.T) {
	rep, rd := fixture(t)
	bad := bytes.Clone(rep)
	bad[0x90] ^= 1 // inside the measurement field (signed)
	if _, err := verifier(t, spb.SevProduct_SEV_PRODUCT_GENOA).Verify(bad, rd); err == nil {
		t.Fatal("verified a modified report")
	}
}

func TestProductNames(t *testing.T) {
	for in, want := range map[string]spb.SevProduct_SevProductName{
		"siena": spb.SevProduct_SEV_PRODUCT_GENOA, "milan": spb.SevProduct_SEV_PRODUCT_MILAN, "turin": spb.SevProduct_SEV_PRODUCT_TURIN,
	} {
		if got, err := ProductByName(in); err != nil || got != want {
			t.Errorf("%s -> %v, %v", in, got, err)
		}
	}
}

// Documents the go-sev-guest v0.15.0 gap this package works around: a Siena report (CPUID model 0xA0) fails the
// library's own verify.SnpAttestation even with Options.Product = Genoa. If this test starts failing, upstream has
// fixed it and the manual path can go.
func TestUpstreamGoSevGuestRejectsSiena(t *testing.T) {
	rep, _ := fixture(t)
	v := verifier(t, spb.SevProduct_SEV_PRODUCT_GENOA)
	p, err := abi.ReportToProto(rep)
	if err != nil {
		t.Fatal(err)
	}
	att := &spb.Attestation{Report: p, CertificateChain: &spb.CertificateChain{VcekCert: v.Vcek, AskCert: v.Ask, ArkCert: v.Ark}}
	err = verify.SnpAttestation(att, &verify.Options{DisableCertFetching: true, Product: &spb.SevProduct{Name: spb.SevProduct_SEV_PRODUCT_GENOA}})
	if err == nil || !strings.Contains(err.Error(), "Unknown") {
		t.Fatalf("go-sev-guest behaviour changed: %v", err)
	}
}

func TestUnknownCPUIDNeedsProduct(t *testing.T) {
	rep, rd := fixture(t)
	if _, err := verifier(t, spb.SevProduct_SEV_PRODUCT_UNKNOWN).Verify(rep, rd); err == nil {
		t.Fatal("verified a Siena report without a configured product")
	}
}
