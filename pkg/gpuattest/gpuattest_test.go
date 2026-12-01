package gpuattest

import (
	"slices"
	"testing"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/testrefs"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
)

func capture(t *testing.T, name string) (nvgpu.Evidence, []byte) {
	t.Helper()
	rep, chain, n := fixtures.GPU(t, name)
	return nvgpu.Evidence{Report: rep, CertChain: chain}, n
}

// appraiser uses SYNTHETIC vendor values (internal/testrefs) and, with owner, our own Max-Q enrolment extended to
// every non-zero block (testrefs.OwnerFull).
func appraiser(t *testing.T, owner bool) *Appraiser {
	t.Helper()
	s := testrefs.Vendor(t)
	if owner {
		for k, v := range testrefs.OwnerFull(t) {
			s[k] = v
		}
	}
	a, err := New(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestTwoBoardsSelectors(t *testing.T) {
	se, n0 := capture(t, "se-c01")
	mq, n1 := capture(t, "maxq-c01")
	nonces := [][]byte{n0, n1}
	r, err := appraiser(t, true).Appraise([]nvgpu.Evidence{se, mq}, func(i int) []byte { return nonces[i] })
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"gpu:count:2", "gpu:endorser:vendor", "gpu:endorser:owner", "gpu:arch:blackwell",
		"gpu:vbios_rim:NV_GPU_VBIOS_G153_0210_895_98028D0001", "gpu:vbios_rim:NV_GPU_VBIOS_G153_0520_865_98026A0003"} {
		if !slices.Contains(r.Selectors, w) {
			t.Errorf("missing %s in %v", w, r.Selectors)
		}
	}
	if len(r.GPUs) != 2 || r.GPUs[0].Appraisal.Endorser != "vendor" || r.GPUs[1].Appraisal.Endorser != "owner" {
		t.Errorf("facts: %+v", r.GPUs)
	}
}

func TestOneFailingGPUFailsAll(t *testing.T) {
	se, n0 := capture(t, "se-c01")
	mq, n1 := capture(t, "maxq-c01")
	nonces := [][]byte{n0, n1}
	if _, err := appraiser(t, false).Appraise([]nvgpu.Evidence{se, mq}, func(i int) []byte { return nonces[i] }); err == nil {
		t.Fatal("passed with a GPU that has no reference value")
	}
}

func TestChallengeNonceMismatch(t *testing.T) {
	se, _ := capture(t, "se-c01")
	if _, err := appraiser(t, false).AppraiseChallenge([]nvgpu.Evidence{se}, "example.org", []byte("another challenge")); err == nil {
		t.Fatal("a capture made for another nonce passed")
	}
}

func TestMinGPUs(t *testing.T) {
	a := appraiser(t, false)
	if _, err := a.Appraise(nil, func(int) []byte { return nil }); err == nil {
		t.Fatal("zero GPUs passed")
	}
}
