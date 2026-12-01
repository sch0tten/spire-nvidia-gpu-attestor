// Package gpuattest is the GPU half on its own: GPU evidence + challenge in, verified facts + selectors out.
// It has no dependency on SEV-SNP (or any CPU TEE) code, so it can be combined with any node attestor (SNP, TPM,
// cloud) or become an "enhancer" plugin if SPIRE ever supports stacking node attestors (see docs/DESIGN.md).
//
// Every GPU must verify (pkg/nvgpu) and pass its appraisal (pkg/refvals); selectors are not positional.
package gpuattest

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/refvals"
)

const (
	nonceDomain   = "spire-nvidia-gpu-attestor/v2/gpu-nonce"
	nonceDomainV1 = "spire-nvidia-gpu-attestor/v1/gpu-nonce"
)

// Nonce is the 32-byte nonce every GPU report must carry for a challenge issued by a server of trustDomain:
// SHA-256(domain ‖ len‖trustDomain ‖ len‖challenge). Binding the trust domain means evidence answering one
// deployment's challenge is not accepted by a server of another trust domain that relays the same challenge.
func Nonce(trustDomain string, challenge []byte) []byte {
	h := sha256.New()
	h.Write([]byte(nonceDomain))
	writeLV(h, []byte(trustDomain))
	writeLV(h, challenge)
	return h.Sum(nil)
}

// NonceV1 is the wire-format-1 derivation (challenge only), kept to verify evidence recorded with it (the M2 live
// fixtures). Production code never accepts it.
func NonceV1(challenge []byte) []byte {
	h := sha256.New()
	h.Write([]byte(nonceDomainV1))
	h.Write(challenge)
	return h.Sum(nil)
}

func writeLV(w io.Writer, b []byte) {
	var l [8]byte
	binary.BigEndian.PutUint64(l[:], uint64(len(b)))
	_, _ = w.Write(l[:])
	_, _ = w.Write(b)
}

// GPU is one verified and appraised device.
type GPU struct {
	Facts     *nvgpu.Result
	Appraisal refvals.Appraisal
}

// Result is the outcome for all GPUs of a node.
type Result struct {
	GPUs      []GPU
	Selectors []string // sorted, deduplicated, "gpu:<name>:<value>"
}

// Appraiser verifies and appraises GPU evidence.
type Appraiser struct {
	Verifier *nvgpu.Verifier
	Store    refvals.Store
	MinGPUs  int // default 1
	// AllowUncovered accepts a GPU whose measurements include non-zero blocks that no chosen reference value covers
	// (they are then reported in GPU.Appraisal.Uncovered and by gpu:coverage:partial). The zero value refuses such a
	// GPU: a measured component nobody appraised is not accepted by default.
	AllowUncovered bool
}

// New returns an appraiser trusting the embedded NVIDIA root and the given reference values.
func New(store refvals.Store) (*Appraiser, error) {
	v, err := nvgpu.NewVerifier()
	if err != nil {
		return nil, err
	}
	return &Appraiser{Verifier: v, Store: store, MinGPUs: 1}, nil
}

// AppraiseChallenge checks every GPU against Nonce(trustDomain, challenge).
func (a *Appraiser) AppraiseChallenge(evs []nvgpu.Evidence, trustDomain string, challenge []byte) (*Result, error) {
	n := Nonce(trustDomain, challenge)
	return a.Appraise(evs, func(int) []byte { return n })
}

// Appraise checks GPU i against nonceFor(i). Any GPU failing fails the whole node.
func (a *Appraiser) Appraise(evs []nvgpu.Evidence, nonceFor func(i int) []byte) (*Result, error) {
	min := a.MinGPUs
	if min == 0 {
		min = 1
	}
	if len(evs) < min {
		return nil, fmt.Errorf("%d GPUs, at least %d required", len(evs), min)
	}
	if a.Verifier == nil {
		return nil, fmt.Errorf("no GPU verifier")
	}
	res := &Result{}
	partial := false
	sel := map[string]bool{fmt.Sprintf("gpu:count:%d", len(evs)): true}
	seen := map[string]int{}
	for i, ev := range evs {
		f, err := a.Verifier.Verify(ev, nonceFor(i))
		if err != nil {
			return nil, fmt.Errorf("GPU %d: %w", i, err)
		}
		// Each GPU must be a different physical card: one card's evidence twice would claim a GPU that is not there.
		if j, dup := seen[f.DeviceID]; dup {
			return nil, fmt.Errorf("GPU %d is the same device as GPU %d (device identity %s)", i, j, f.DeviceID)
		}
		seen[f.DeviceID] = i
		ap := a.Store.Appraise(f.Measurements, f.VbiosRimID, f.DriverRimID)
		if !ap.Pass {
			return nil, fmt.Errorf("GPU %d (%s): %s", i, f.VbiosRimID, ap.Reason)
		}
		if len(ap.Uncovered) > 0 && !a.AllowUncovered {
			return nil, fmt.Errorf("GPU %d (%s): measured non-zero blocks %v are covered by no reference value "+
				"(enrol them, or accept partial coverage with uncovered_blocks = \"report\")", i, f.VbiosRimID, ap.Uncovered)
		}
		if len(ap.Uncovered) > 0 {
			partial = true
		}
		res.GPUs = append(res.GPUs, GPU{f, ap})
		for _, s := range []string{
			"gpu:arch:" + f.Arch, "gpu:endorser:" + ap.Endorser, "gpu:vbios_rim:" + f.VbiosRimID,
			"gpu:driver_rim:" + f.DriverRimID, "gpu:vbios:" + f.VbiosVersion,
		} {
			sel[s] = true
		}
	}
	// SPIRE matches an entry when its selectors are a subset of the node's, so "gpu:endorser:vendor" also matches a
	// node with one vendor-endorsed and one owner-endorsed GPU. gpu:endorsers is the exact set, for entries that
	// must exclude the other kind.
	var es []string
	for _, e := range []string{"owner", "vendor"} {
		if sel["gpu:endorser:"+e] {
			es = append(es, e)
		}
	}
	sel["gpu:endorsers:"+strings.Join(es, "+")] = true
	// full: every non-zero measured block of every GPU is covered by a reference value; partial: some are not (only
	// possible with AllowUncovered). An entry can require gpu:coverage:full.
	if partial {
		sel["gpu:coverage:partial"] = true
	} else {
		sel["gpu:coverage:full"] = true
	}
	for s := range sel {
		res.Selectors = append(res.Selectors, s)
	}
	sort.Strings(res.Selectors)
	return res, nil
}
