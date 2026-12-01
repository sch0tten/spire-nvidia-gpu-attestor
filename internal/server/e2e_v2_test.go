package server

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/testrefs"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
)

// Format-2 captures from the measured-boot guest (e2e-v2): what the live server's policy and the binding refuse,
// replayed through the production plugin on the real evidence.

// TestE2EProductionRefusesFormat1: the M2 recordings (format 1) are refused by the production plugin (live in the
// measured-boot re-run too: replaying them at the server gave the same refusal).
func TestE2EProductionRefusesFormat1(t *testing.T) {
	for _, c := range e2eV1(t) {
		t.Run(c.name, func(t *testing.T) {
			h := serve(t, productionPlugin(t, c))
			h.configure(t, e2eTrustDomain, realHCL(t, true, c.allow))
			_, err := h.send(t, c.raw)
			if err == nil {
				t.Fatal("format-1 recording attested under the production plugin")
			}
			refused(t, err, codes.InvalidArgument, "format-1 evidence", "version")
		})
	}
}

// TestE2EV2OtherTrustDomain: a format-2 answer for example.org at a server of another trust domain (acme.example)
// that issued the very same challenge (battle-test F3) is refused, and so is the format-1 derivation of it. Live, the
// same was refused at a real acme.example server, and evidence bound to acme.example at the example.org server.
func TestE2EV2OtherTrustDomain(t *testing.T) {
	for _, c := range e2eV2(t) {
		t.Run(c.name, func(t *testing.T) {
			h := serve(t, productionPlugin(t, c))
			h.configure(t, "acme.example", realHCL(t, true, c.allow))
			_, err := h.send(t, c.raw)
			denied(t, err, "evidence for another trust domain", "nonce does not match")
		})
		t.Run(c.name+"/format-1 derivation", func(t *testing.T) {
			p := productionPlugin(t, c)
			p.gpuNonceFor = func(_ string, ch []byte, _ int) []byte { return evidence.GPUNonceV1(ch) }
			h := serve(t, p)
			h.configure(t, e2eTrustDomain, realHCL(t, true, c.allow))
			_, err := h.send(t, c.raw)
			denied(t, err, "format-2 evidence under the format-1 nonce", "nonce does not match")
		})
	}
}

// TestE2EV2ImageIdentity: each pin the live server used refuses the genuine evidence when it names something else;
// the M2 firmware-only measurement in particular no longer admits the measured-boot guest.
func TestE2EV2ImageIdentity(t *testing.T) {
	for _, c := range e2eV2(t) {
		m, hd, idk := selector(c.selectors, "snp:measurement:"), selector(c.selectors, "snp:host_data:"), selector(c.selectors, "snp:id_key_digest:")
		for _, tc := range []struct{ name, from, to, reason string }{
			{"M2 firmware-only measurement", m, measurement, "not in allowed_snp_measurements"},
			{"other host_data", hd, strings.Repeat("0f", 32), "host_data"},
			{"other ID key", idk, strings.Repeat("0e", 48), "id_key_digest"},
		} {
			t.Run(c.name+"/"+tc.name, func(t *testing.T) {
				h := startReal(t, c, true, strings.Replace(c.allow, tc.from, tc.to, 1))
				_, err := h.send(t, c.raw)
				denied(t, err, tc.name, tc.reason)
			})
		}
		t.Run(c.name+"/identity selectors", func(t *testing.T) {
			for _, p := range []string{"snp:host_data:", "snp:id_key_digest:", "snp:author_key_digest:", "snp:family_id:", "snp:image_id:"} {
				if selector(c.selectors, p) == "" {
					t.Errorf("no %s selector: the measured-boot guest sets host_data and an ID block", p)
				}
			}
			if hd == strings.Repeat("0", 64) || m == measurement {
				t.Errorf("measurement %s / host_data %s are the M2 values", m, hd)
			}
		})
	}
}

// TestE2EV2UncoveredBlocks: the live Max-Q with the M2 enrolment (19 VBIOS blocks, its blocks 16 and 44 uncovered) is
// refused by default and passes with uncovered_blocks = "report" as gpu:coverage:partial; enrolled with them it passes
// as gpu:coverage:full (TestE2ERecordedAttestations).
func TestE2EV2UncoveredBlocks(t *testing.T) {
	for _, c := range e2eV2(t) {
		if !slices.Contains(c.selectors, "gpu:endorser:owner") {
			continue
		}
		hcl19 := func(extra string) string { // realHCL with the M2 enrolment instead of the full one
			return fmt.Sprintf("vcek_path = %q\nask_path = %q\nark_path = %q\namd_product = \"siena\"\ndetailed_refusals = true\n"+
				"reference_values = [%q, %q]\n%s%s",
				fixtures.Path(t, "snp", "vcek.pem"), fixtures.Path(t, "snp", "ask.pem"), fixtures.Path(t, "snp", "ark.pem"),
				testrefs.VendorFile(t), fixtures.Refvals(t, testrefs.Owner)[0], c.allow, extra)
		}
		t.Run(c.name+"/refuse", func(t *testing.T) {
			h := serve(t, realPlugin(t, c))
			h.configure(t, e2eTrustDomain, hcl19(""))
			_, err := h.send(t, c.raw)
			denied(t, err, "19-block enrolment", "16")
		})
		t.Run(c.name+"/report", func(t *testing.T) {
			h := serve(t, realPlugin(t, c))
			h.configure(t, e2eTrustDomain, hcl19("uncovered_blocks = \"report\"\n"))
			a, err := h.send(t, c.raw)
			if err != nil {
				t.Fatal(err)
			}
			mustHave(t, a, "gpu:coverage:partial")
			if slices.Contains(a.SelectorValues, "gpu:coverage:full") {
				t.Errorf("coverage:full with blocks 16 and 44 uncovered: %v", a.SelectorValues)
			}
		})
	}
}
