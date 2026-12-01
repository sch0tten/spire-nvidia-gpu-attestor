package snp

import (
	"strings"
	"testing"
	"time"

	spb "github.com/google/go-sev-guest/proto/sevsnp"
)

// The manual path for chips go-sev-guest cannot identify (Siena/Bergamo) must keep every check.
func TestManualPathRefuses(t *testing.T) {
	rep, rd := fixture(t)
	for name, tc := range map[string]struct {
		mut  func(v *CertVerifier)
		want string
	}{
		"no product":  {func(v *CertVerifier) { v.Product = spb.SevProduct_SEV_PRODUCT_UNKNOWN }, "set the AMD product"},
		"milan roots": {func(v *CertVerifier) { v.Product = spb.SevProduct_SEV_PRODUCT_MILAN }, "not the built-in"},
		"ASK as VCEK": {func(v *CertVerifier) { v.Vcek = v.Ask }, "VCEK not signed by ASK"},
		"VCEK as ASK": {func(v *CertVerifier) { v.Ask = v.Vcek }, "not the built-in"},
		"before VCEK": {func(v *CertVerifier) {
			v.Clock = func() time.Time { return time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC) }
		}, "validity"},
		"after VCEK": {func(v *CertVerifier) {
			v.Clock = func() time.Time { return time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC) }
		}, "validity"},
		"garbage certificate": {func(v *CertVerifier) { v.Vcek = []byte{0x30, 0x00} }, "x509"},
	} {
		v := verifier(t, spb.SevProduct_SEV_PRODUCT_GENOA)
		tc.mut(v)
		if _, err := v.Verify(rep, rd); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want %q", name, err, tc.want)
		}
	}
	if _, err := verifier(t, spb.SevProduct_SEV_PRODUCT_GENOA).Verify(rep[:1000], rd); err == nil {
		t.Error("short report accepted")
	}
}

func TestCertFiles(t *testing.T) {
	if _, err := NewCertVerifierFromFiles("/nonexistent", "/nonexistent", "/nonexistent", spb.SevProduct_SEV_PRODUCT_GENOA); err == nil {
		t.Error("missing files accepted")
	}
	if _, err := ProductByName("zen9"); err == nil {
		t.Error("unknown product accepted")
	}
}
