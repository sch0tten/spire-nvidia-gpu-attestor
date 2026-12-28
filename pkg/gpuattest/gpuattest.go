// Package gpuattest is the GPU half on its own: GPU evidence + challenge in, verified facts + selectors out.
// It has no dependency on SEV-SNP (or any CPU TEE) code, so it can be combined with any node attestor (SNP, TPM,
// cloud) or become an "enhancer" plugin if SPIRE ever supports stacking node attestors (see docs/DESIGN.md).
//
// Every GPU must verify (pkg/nvgpu) and pass its appraisal (pkg/refvals: measurements and min-SVN records); selectors
// are not positional.
package gpuattest

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvocsp"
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
	// OCSP holds the verified revocation statuses of the chain's certificates, in chain order from the device
	// identity certificate up; nil when the GPU was not checked (Appraiser.OCSP).
	OCSP []nvocsp.Status
}

// Result is the outcome for all GPUs of a node.
type Result struct {
	GPUs      []GPU
	Selectors []string // sorted, deduplicated, "gpu:<name>:<value>" (see Appraise)
}

// Appraiser verifies and appraises GPU evidence.
type Appraiser struct {
	Verifier *nvgpu.Verifier
	Store    refvals.Store
	// MinSVN holds the min-SVN records of Store's values (refvals.Refs.MinSVN): every record of the values a GPU is
	// appraised with must hold (NVIDIA's SDK semantics; docs/DESIGN.md §13).
	MinSVN  refvals.MinSVNs
	MinGPUs int // default 1
	// AllowUncovered accepts a GPU whose measurements include non-zero blocks that no chosen reference value covers
	// (they are then reported in GPU.Appraisal.Uncovered and by gpu:coverage:partial). The zero value refuses such a
	// GPU: a measured component nobody appraised is not accepted by default.
	AllowUncovered bool
	// OwnerSupplement checks an owner VBIOS value on top of a usable vendor VBIOS value for the same RIM id
	// (refvals.Options.OwnerSupplement; the servers' owner_values = "supplement"): it only adds constraints, and blocks
	// only it covers make the GPU gpu:coverage:supplemented. The zero value keeps owner values for VBIOSes NVIDIA
	// publishes no value for.
	OwnerSupplement bool
	// OCSP is the revocation check on the OCSP responses the agent stapled into the evidence (ocsp.go; the servers'
	// gpu_ocsp). The zero value makes none.
	OCSP OCSPMode
}

// New returns an appraiser trusting the embedded NVIDIA root and the given reference values.
func New(store refvals.Store) (*Appraiser, error) {
	v, err := nvgpu.NewVerifier()
	if err != nil {
		return nil, err
	}
	return &Appraiser{Verifier: v, Store: store, MinGPUs: 1}, nil
}

// NewRefs is New for a reference-value set with min-SVN records (refvals.LoadRefs).
func NewRefs(refs refvals.Refs) (*Appraiser, error) {
	a, err := New(refs.Values)
	if err != nil {
		return nil, err
	}
	a.MinSVN = refs.MinSVN
	return a, nil
}

// AppraiseChallenge checks every GPU against Nonce(trustDomain, challenge).
func (a *Appraiser) AppraiseChallenge(evs []nvgpu.Evidence, trustDomain string, challenge []byte) (*Result, error) {
	n := Nonce(trustDomain, challenge)
	return a.Appraise(evs, func(int) []byte { return n })
}

// DeviceSelectorValue is a device identity as the gpu:device selector (and allowed_gpu_devices) spell it: the
// certificate serial in upper-case hex.
func DeviceSelectorValue(deviceID string) string { return strings.ToUpper(deviceID) }

// Appraise checks GPU i against nonceFor(i). Any GPU failing fails the whole node. The selectors are the same for
// every attestor that uses this package (nvidia_gpu_snp, nvidia_gpu_tdx, nvidia_gpu): gpu:count, and per distinct
// value gpu:arch, gpu:endorser, gpu:vbios_rim, gpu:driver_rim, gpu:vbios, gpu:device (one per card), gpu:svn and
// gpu:owner_supplement (the VBIOS RIM ids whose owner value was checked on top of the vendor values), then
// gpu:endorsers and gpu:coverage for the node, and gpu:ocsp:good when every GPU passed the revocation check.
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
	partial, supplemented := false, false
	sel := map[string]bool{fmt.Sprintf("gpu:count:%d", len(evs)): true}
	seen := map[string]int{}
	now := time.Now()
	if a.Verifier.Clock != nil {
		now = a.Verifier.Clock()
	}
	revocationChecked := 0
	for i, ev := range evs {
		nonce := nonceFor(i)
		f, err := a.Verifier.Verify(ev, nonce)
		if err != nil {
			return nil, fmt.Errorf("GPU %d: %w", i, err)
		}
		// Each GPU must be a different physical card: one card's evidence twice would claim a GPU that is not there.
		if j, dup := seen[f.DeviceID]; dup {
			return nil, fmt.Errorf("GPU %d is the same device as GPU %d (device identity %s)", i, j, f.DeviceID)
		}
		seen[f.DeviceID] = i
		// Revocation, before the appraisal: a revoked card is refused as such, whatever its firmware.
		ocsp, err := a.checkOCSP(i, ev, f, nonce, now)
		if err != nil {
			return nil, err
		}
		if ocsp != nil {
			revocationChecked++
		}
		ap := refvals.Refs{Values: a.Store, MinSVN: a.MinSVN}.AppraiseGPUWith(f, refvals.Options{OwnerSupplement: a.OwnerSupplement})
		if !ap.Pass {
			return nil, fmt.Errorf("GPU %d (%s): %s", i, f.VbiosRimID, ap.Reason)
		}
		if len(ap.Uncovered) > 0 && !a.AllowUncovered {
			return nil, fmt.Errorf("GPU %d (%s): measured non-zero blocks %v are covered by no reference value "+
				"(enrol them, or accept partial coverage with uncovered_blocks = \"report\")", i, f.VbiosRimID, ap.Uncovered)
		}
		switch ap.Coverage() {
		case refvals.CoveragePartial:
			partial = true
		case refvals.CoverageSupplemented:
			supplemented = true
		}
		if ap.Supplement != "" {
			sel["gpu:owner_supplement:"+f.VbiosRimID] = true
		}
		res.GPUs = append(res.GPUs, GPU{f, ap, ocsp})
		for _, s := range []string{
			"gpu:arch:" + f.Arch, "gpu:endorser:" + ap.Endorser, "gpu:vbios_rim:" + f.VbiosRimID,
			"gpu:driver_rim:" + f.DriverRimID, "gpu:vbios:" + f.VbiosVersion, "gpu:device:" + DeviceSelectorValue(f.DeviceID),
		} {
			sel[s] = true
		}
		// A record with includeInResult makes the GPU's runtime value a selector (the SDK makes it a claim).
		for _, c := range ap.MinSVN {
			if c.IncludeInResult && c.Pass {
				sel[fmt.Sprintf("gpu:svn:%s:%d", c.Name, c.SVN)] = true
			}
		}
	}
	// The revocation check covers the node or it does not: responses for some GPUs only would let one unchecked card
	// ride on the others. The selector is for entries that must not match a node admitted without the check
	// (gpu_ocsp = "accept" and an agent that staples nothing).
	switch {
	case revocationChecked == len(evs):
		sel[OCSPSelector] = true
	case revocationChecked != 0:
		return nil, fmt.Errorf("the evidence carries OCSP responses for %d of %d GPUs: all or none", revocationChecked, len(evs))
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
	// full: every non-zero measured block of every GPU is covered by a chosen reference value; supplemented: all are
	// covered, some only by an owner supplement (only with OwnerSupplement); partial: some are not (only with
	// AllowUncovered). An entry can require gpu:coverage:full; one written for full never matches the others.
	switch {
	case partial:
		sel["gpu:coverage:"+refvals.CoveragePartial] = true
	case supplemented:
		sel["gpu:coverage:"+refvals.CoverageSupplemented] = true
	default:
		sel["gpu:coverage:"+refvals.CoverageFull] = true
	}
	for s := range sel {
		res.Selectors = append(res.Selectors, s)
	}
	sort.Strings(res.Selectors)
	return res, nil
}
