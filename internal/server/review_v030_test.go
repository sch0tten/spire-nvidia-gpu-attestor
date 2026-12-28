package server

// v0.3.0 pre-release review (docs/REVIEWS.md), finding V1 at the level of the plugin configuration: amd_crl is
// accepted only together with the certificate files of the chain the reports are verified against. go-sev-guest's
// real Milan attestation and VCEK stand in for a platform of another product line than the lab's.

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-sev-guest/abi"
	sgtestdata "github.com/google/go-sev-guest/verify/testdata"
	"github.com/google/go-sev-guest/verify/trust"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
)

var reviewNow = func() time.Time { return time.Date(2026, 12, 28, 1, 46, 16, 0, time.UTC) }

// milanFiles writes go-sev-guest's Milan VCEK, and AMD's Milan ARK and ASK as the server carries them.
func milanFiles(t *testing.T) (vcek, ask, ark string) {
	t.Helper()
	dir := t.TempDir()
	vcek = filepath.Join(dir, "vcek.der")
	ask, ark = filepath.Join(dir, "ask.der"), filepath.Join(dir, "ark.der")
	certs := trust.DefaultRootCerts["Milan"].ProductCerts
	for p, b := range map[string][]byte{vcek: sgtestdata.VcekBytes, ask: certs.Ask.Raw, ark: certs.Ark.Raw} {
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return vcek, ask, ark
}

func TestREVIEW030_V1_AmdCRLNeedsTheChainOfTheProductLine(t *testing.T) {
	vcek, ask, ark := milanFiles(t)
	genoaASK, genoaARK := fixtures.Path(t, "snp", "ask.pem"), fixtures.Path(t, "snp", "ark.pem")
	genoaCRL, milanCRL := fixtures.Path(t, "amd-crl", "genoa.crl"), fixtures.Path(t, "amd-crl", "milan.crl")
	rep, err := abi.ReportToProto(sgtestdata.AttestationBytes)
	if err != nil {
		t.Fatal(err)
	}

	// The right files and the right list: the configuration loads and the Milan report verifies, list checked.
	v, warnings, err := productionVerifier(&Config{VcekPath: vcek, AskPath: ask, ArkPath: ark, AmdProduct: "milan", AmdCRL: milanCRL}, reviewNow)
	if err != nil || len(warnings) != 0 {
		t.Fatalf("Milan's chain and list: %v %q", err, warnings)
	}
	if _, err := v.Verify(sgtestdata.AttestationBytes, rep.ReportData); err != nil {
		t.Fatalf("the Milan report with Milan's chain and list: %v", err)
	}

	const needs = `amd_crl needs ark_path, ask_path and vcek_path to be AMD's chain of amd_product`
	for name, tc := range map[string]struct {
		c    Config
		want string
	}{
		"Genoa's ASK, ARK and list under amd_product milan": {Config{VcekPath: vcek, AskPath: genoaASK, ArkPath: genoaARK, AmdProduct: "milan", AmdCRL: genoaCRL},
			needs + ` "milan": the configured ARK is not AMD's ARK of product line Milan`},
		"Genoa's ASK under Milan's ARK": {Config{VcekPath: vcek, AskPath: genoaASK, ArkPath: ark, AmdProduct: "milan", AmdCRL: milanCRL},
			needs + ` "milan": the configured ASK is not AMD's ASK of product line Milan`},
		"a Milan VCEK under amd_product genoa": {Config{VcekPath: vcek, AskPath: genoaASK, ArkPath: genoaARK, AmdProduct: "genoa", AmdCRL: genoaCRL},
			needs + ` "genoa": the configured VCEK is not signed by AMD's ASK of product line Genoa`},
		"Genoa's list for Milan's chain": {Config{VcekPath: vcek, AskPath: ask, ArkPath: ark, AmdProduct: "milan", AmdCRL: genoaCRL},
			`genoa.crl: CRL issuer "CN=ARK-Genoa,OU=Engineering,O=Advanced Micro Devices,L=Santa Clara,ST=CA,C=US" is not the ARK "CN=ARK-Milan`},
	} {
		v, _, err := productionVerifier(&tc.c, reviewNow)
		if err == nil {
			_, verr := v.Verify(sgtestdata.AttestationBytes, rep.ReportData)
			t.Errorf("%s: the configuration loaded (the Milan report then: %v)", name, verr)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v (want %q)", name, err, tc.want)
		}
	}

	// Without amd_crl a v0.2.0 configuration with other certificates in the files keeps loading, and says what the
	// files are not used for.
	v, warnings, err = productionVerifier(&Config{VcekPath: vcek, AskPath: genoaASK, ArkPath: genoaARK, AmdProduct: "milan"}, reviewNow)
	if err != nil {
		t.Fatalf("no amd_crl, Genoa's files under milan: %v", err)
	}
	if n := strings.Join(warnings, "\n"); !strings.Contains(n, `are not AMD's chain of amd_product "milan"`) || !strings.Contains(n, "which the server carries") {
		t.Errorf("no warning about the unused files: %q", n)
	}
	if _, err := v.Verify(sgtestdata.AttestationBytes, rep.ReportData); err != nil {
		t.Errorf("no amd_crl: the Milan report is refused, which v0.2.0 did not do: %v", err)
	}
	// and the fixture's own chain gives no such warning
	if _, warnings, err = productionVerifier(&Config{VcekPath: fixtures.Path(t, "snp", "vcek.pem"), AskPath: genoaASK, ArkPath: genoaARK,
		AmdProduct: "siena"}, reviewNow); err != nil || len(warnings) != 0 {
		t.Errorf("the fixture's chain: %v %q", err, warnings)
	}
}

// The same through Configure, as SPIRE calls it.
func TestREVIEW030_V1_ConfigureRefusesAmdCRLWithAnotherChain(t *testing.T) {
	c := e2eV2(t)[0]
	vcek, _, _ := milanFiles(t)
	hcl := strings.Replace(crlHCL(t, c, "genoa.crl"), fixtures.Path(t, "snp", "vcek.pem"), vcek, 1)
	if !strings.Contains(hcl, vcek) {
		t.Fatal("the VCEK path was not replaced")
	}
	h := serve(t, productionPlugin(t, c))
	_, err := h.config.Configure(context.Background(), &configv1.ConfigureRequest{
		CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: e2eTrustDomain}, HclConfiguration: hcl})
	if err == nil || !strings.Contains(err.Error(), "the configured VCEK is not signed by AMD's ASK of product line Genoa") {
		t.Fatalf("configure: %v", err)
	}
}
