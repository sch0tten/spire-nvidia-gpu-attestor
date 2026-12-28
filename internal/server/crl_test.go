package server

// amd_crl (docs/DESIGN.md §14): the recorded live attestations of the measured-boot guest replayed through the
// production plugin with AMD's real revocation list configured (testdata/fixtures/amd-crl/genoa.crl, served by AMD on
// 2026-12-28; its window, 2026-11-24 to 2027-01-09, contains every recording).

import (
	"context"
	"strings"
	"testing"
	"time"

	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
)

var crlExpires = time.Date(2027, 1, 9, 1, 0, 0, 0, time.UTC)

func crlHCL(t *testing.T, c e2eCapture, file string) string {
	t.Helper()
	return realHCL(t, true, c.allow) + "amd_crl = \"" + fixtures.Path(t, "amd-crl", file) + "\"\n"
}

// With the current list every recording attests as it did live, with the same identity and selectors.
func TestCRLRecordedAttestationsPass(t *testing.T) {
	for _, c := range e2eV2(t) {
		t.Run(c.name, func(t *testing.T) {
			h := serve(t, productionPlugin(t, c))
			h.configure(t, e2eTrustDomain, crlHCL(t, c, "genoa.crl"))
			a, err := h.send(t, c.raw)
			if err != nil {
				t.Fatal(err)
			}
			if a.SpiffeId != c.agentID {
				t.Errorf("agent ID %s, recorded %s", a.SpiffeId, c.agentID)
			}
			mustHave(t, a, c.selectors...)
		})
	}
}

// A list past its nextUpdate: the server still starts, with a warning, and refuses every attestation.
func TestCRLExpiredListRefusesEveryAttestation(t *testing.T) {
	c := e2eV2(t)[0]
	p := productionPlugin(t, c)
	p.now = func() time.Time { return crlExpires.Add(time.Minute) }
	h := serve(t, p)
	v, err := h.config.Validate(context.Background(), &configv1.ValidateRequest{
		CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: e2eTrustDomain}, HclConfiguration: crlHCL(t, c, "genoa.crl")})
	if err != nil || !v.Valid {
		t.Fatalf("validate: %v %v", err, v)
	}
	if n := strings.Join(v.Notes, "\n"); !strings.Contains(n, "amd_crl is not current") || !strings.Contains(n, "snp-crl fetch") {
		t.Errorf("no warning about the expired list in %q", n)
	}
	h.configure(t, e2eTrustDomain, crlHCL(t, c, "genoa.crl"))
	_, err = h.send(t, c.raw)
	denied(t, err, "attestation with an expired list", "AMD's CRL is not current")
}

// Within a week of the list's nextUpdate the configuration is valid and says so.
func TestCRLWarnsBeforeTheListExpires(t *testing.T) {
	c := e2eV2(t)[0]
	for _, tc := range []struct {
		left time.Duration
		warn bool
	}{{CRLWarnBefore - time.Hour, true}, {CRLWarnBefore + time.Hour, false}} {
		p := productionPlugin(t, c)
		p.now = func() time.Time { return crlExpires.Add(-tc.left) }
		h := serve(t, p)
		v, err := h.config.Validate(context.Background(), &configv1.ValidateRequest{
			CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: e2eTrustDomain}, HclConfiguration: crlHCL(t, c, "genoa.crl")})
		if err != nil || !v.Valid {
			t.Fatalf("validate: %v %v", err, v)
		}
		if got := strings.Contains(strings.Join(v.Notes, "\n"), "amd_crl stops being current in"); got != tc.warn {
			t.Errorf("%s before nextUpdate: warning %v, want %v", tc.left, got, tc.warn)
		}
	}
}

// A list of another product line, a file that is not a list and a missing file are configuration errors.
func TestCRLConfigurationErrors(t *testing.T) {
	c := e2eV2(t)[0]
	for name, tc := range map[string]struct{ hcl, want string }{
		"Milan's list for a Genoa chain": {crlHCL(t, c, "milan.crl"), `milan.crl: CRL issuer "CN=ARK-Milan,OU=Engineering,O=Advanced Micro Devices,L=Santa Clara,ST=CA,C=US" is not the ARK "CN=ARK-Genoa`},
		"a certificate":                  {realHCL(t, true, c.allow) + "amd_crl = \"" + fixtures.Path(t, "snp", "ark.pem") + "\"\n", "is not a CRL"},
		"a missing file":                 {realHCL(t, true, c.allow) + "amd_crl = \"/nonexistent/genoa.crl\"\n", "amd_crl: open /nonexistent/genoa.crl"},
		// the same list twice: only the duplicate can be what is refused (review V8)
		"the setting twice": {crlHCL(t, c, "genoa.crl") + "amd_crl = \"" + fixtures.Path(t, "amd-crl", "genoa.crl") + "\"\n", `"amd_crl" is set more than once`},
	} {
		t.Run(name, func(t *testing.T) {
			h := serve(t, productionPlugin(t, c))
			_, err := h.config.Configure(context.Background(), &configv1.ConfigureRequest{
				CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: e2eTrustDomain}, HclConfiguration: tc.hcl})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("configure: %v (want %q)", err, tc.want)
			}
		})
	}
}

// Without amd_crl nothing is checked and nothing changes: the recording passes at a time no list would cover.
func TestCRLNotConfiguredIsUnchanged(t *testing.T) {
	c := e2eV2(t)[0]
	h := serve(t, productionPlugin(t, c))
	h.configure(t, e2eTrustDomain, realHCL(t, true, c.allow))
	if _, err := h.send(t, c.raw); err != nil {
		t.Fatal(err)
	}
}
