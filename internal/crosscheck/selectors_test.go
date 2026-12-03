package crosscheck

import (
	"slices"
	"strings"
	"testing"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/testrefs"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
)

// TestGPUSelectorsSNPvsGPUOnly: the e2e-v2 recordings (Max-Q, Server Edition, both; real SNP reports) through the
// nvidia_gpu_snp server, and their GPU halves (same reports, same challenge) through the nvidia_gpu server, give the
// same gpu:* selectors, gpu:device included.
func TestGPUSelectorsSNPvsGPUOnly(t *testing.T) {
	groups := fixtures.Groups(t, "e2e-v2")
	if len(groups) != 3 {
		t.Fatalf("%d e2e-v2 recordings, want 3", len(groups))
	}
	for _, g := range groups {
		t.Run(g.Dir, func(t *testing.T) {
			r := record(t, g.Dir)
			refs := []string{testrefs.VendorFile(t), testrefs.OwnerFullFile(t)}
			a, err := start(t, newSNP(), r.challenge, r.at, snpHCL(t, refs...)).attest(t, mustJSON(t, evidence.Hello{Version: evidence.Version}),
				func([]byte) []byte { return r.raw })
			if err != nil {
				t.Fatalf("nvidia_gpu_snp: %v", err)
			}
			ev, err := evidence.Decode(r.raw)
			if err != nil {
				t.Fatal(err)
			}
			b, err := start(t, newGPU(), r.challenge, r.at, gpuHCL(refs...)).attest(t,
				mustJSON(t, evidence.GPUOnlyHello{Version: evidence.GPUOnlyVersion, TEE: evidence.TEENone}),
				func([]byte) []byte {
					return mustJSON(t, evidence.GPUOnlyEvidence{Version: evidence.GPUOnlyVersion, GPUs: ev.GPUs})
				})
			if err != nil {
				t.Fatalf("nvidia_gpu: %v", err)
			}
			same(t, "nvidia_gpu_snp", a.SelectorValues, "nvidia_gpu", b.SelectorValues, len(ev.GPUs))
		})
	}
}

// TestGPUSelectorsTDXvsGPUOnly: the same H100 (GCP VM A, driver 580.178.04) attested live by the nvidia_gpu_tdx and
// the nvidia_gpu servers, replayed now: the same gpu:* selectors (other challenges, same card and firmware).
func TestGPUSelectorsTDXvsGPUOnly(t *testing.T) {
	for _, pair := range [][2]string{{"e2e-gcp/a580-tdx-01", "e2e-gcp/a580-gpu-01"}, {"e2e-gcp/b595-tdx-01", "e2e-gcp/b595-gpu-01"}} {
		t.Run(pair[0], func(t *testing.T) {
			refs := testrefs.HopperFile(t)
			rt, rg := record(t, pair[0]), record(t, pair[1])
			a, err := start(t, newTDX(), rt.challenge, rt.at, tdxHCL(t, refs)).attest(t, mustJSON(t, evidence.Hello{Version: evidence.Version}),
				func([]byte) []byte { return rt.raw })
			if err != nil {
				t.Fatalf("nvidia_gpu_tdx: %v", err)
			}
			b, err := start(t, newGPU(), rg.challenge, rg.at, gpuHCL(refs)).attest(t,
				mustJSON(t, evidence.GPUOnlyHello{Version: evidence.GPUOnlyVersion, TEE: evidence.TEENone}),
				func([]byte) []byte { return rg.raw })
			if err != nil {
				t.Fatalf("nvidia_gpu: %v", err)
			}
			same(t, "nvidia_gpu_tdx", a.SelectorValues, "nvidia_gpu", b.SelectorValues, 1)
		})
	}
}

// same compares the gpu:* selectors of two attestors and checks that each has one gpu:device per card.
func same(t *testing.T, na string, a []string, nb string, b []string, cards int) {
	t.Helper()
	ga, gb := gpuSelectors(a), gpuSelectors(b)
	if !slices.Equal(ga, gb) {
		t.Errorf("gpu selectors differ:\n %s %v\n %s %v", na, ga, nb, gb)
	}
	for name, sels := range map[string][]string{na: ga, nb: gb} {
		n := 0
		for _, s := range sels {
			if strings.HasPrefix(s, "gpu:device:") {
				n++
			}
		}
		if n != cards {
			t.Errorf("%s: %d gpu:device selectors for %d cards: %v", name, n, cards, sels)
		}
	}
}
