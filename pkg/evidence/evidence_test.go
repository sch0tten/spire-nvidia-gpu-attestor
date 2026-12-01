package evidence

import (
	"bytes"
	"testing"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
)

const td = "example.org"

func TestBindingCommitsToEveryByteAndOrder(t *testing.T) {
	n := bytes.Repeat([]byte{1}, ChallengeSize)
	a := nvgpu.Evidence{Report: []byte("report-a"), CertChain: []byte("chain-a")}
	b := nvgpu.Evidence{Report: []byte("report-b"), CertChain: []byte("chain-b")}
	base := SNPReportData(td, n, []nvgpu.Evidence{a, b})
	if len(base) != 64 {
		t.Fatalf("report_data is %d bytes", len(base))
	}
	changed := []nvgpu.Evidence{{Report: []byte("report-A"), CertChain: a.CertChain}, b}
	for name, other := range map[string][]byte{
		"one byte":      SNPReportData(td, n, changed),
		"order":         SNPReportData(td, n, []nvgpu.Evidence{b, a}),
		"subset":        SNPReportData(td, n, []nvgpu.Evidence{a}),
		"challenge":     SNPReportData(td, bytes.Repeat([]byte{2}, ChallengeSize), []nvgpu.Evidence{a, b}),
		"trust domain":  SNPReportData("example.org.", n, []nvgpu.Evidence{a, b}),
		"field shuffle": SNPReportData(td, n, []nvgpu.Evidence{{Report: []byte("report-achain-a")}, b}),
	} {
		if bytes.Equal(base, other) {
			t.Errorf("%s change does not change report_data", name)
		}
	}
	if len(GPUNonce(td, n)) != 32 || bytes.Equal(GPUNonce(td, n), GPUNonce(td, bytes.Repeat([]byte{2}, ChallengeSize))) {
		t.Error("GPU nonce derivation")
	}
}

// Wire format 2 binds the trust domain into both derivations (battle-test F3), length-prefixed so no split of
// (trust domain, challenge) imitates another; format 1 (the M2 recordings) did not.
func TestTrustDomainBinding(t *testing.T) {
	n := bytes.Repeat([]byte{1}, ChallengeSize)
	g := []nvgpu.Evidence{{Report: []byte("r"), CertChain: []byte("c")}}
	for _, other := range []string{"example.com", "example.or", "Example.org", ""} {
		if bytes.Equal(GPUNonce(td, n), GPUNonce(other, n)) || bytes.Equal(SNPReportData(td, n, g), SNPReportData(other, n, g)) {
			t.Errorf("trust domain %q gives the same binding as %q", other, td)
		}
	}
	// the trust-domain / challenge boundary is length-prefixed
	if bytes.Equal(SNPReportData("ab", []byte("c"), g), SNPReportData("a", []byte("bc"), g)) ||
		bytes.Equal(GPUNonce("ab", []byte("c")), GPUNonce("a", []byte("bc"))) {
		t.Error("trust domain and challenge are not separated")
	}
	// v1 and v2 differ, and v1 is exactly the M2 derivation (challenge only)
	if bytes.Equal(GPUNonceV1(n), GPUNonce(td, n)) || bytes.Equal(SNPReportDataV1(n, g), SNPReportData(td, n, g)) {
		t.Error("format 1 and 2 coincide")
	}
}
