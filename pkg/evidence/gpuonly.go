package evidence

// GPU-only wire format, for the node attestor nvidia_gpu (internal/gpuserver, internal/gpuagent): NVIDIA GPU evidence
// with no CPU TEE report. What it proves and what it does not is in docs/DESIGN.md §11; in short, the GPUs are
// genuine and run the reference firmware, and they answered this challenge for this trust domain; nothing ties them
// to the machine that presents them or to the software running there.
//
//  1. agent -> server  payload: GPUOnlyHello {version: 1, tee: "none"}
//  2. server -> agent  challenge: 32 random bytes N
//  3. agent -> server  challenge response: GPUOnlyEvidence {version: 1, gpus: [...]}, every GPU report requested
//     with nonce GPUNonce(TD, N), the same derivation as wire format 2 of nvidia_gpu_snp.
//
// The format is deliberately not interchangeable with nvidia_gpu_snp's: its own version, a hello naming tee = "none",
// and strict keys, so an agent of one attestor talking to a server of the other fails at the first message instead of
// attesting under the wrong model.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/jsonstrict"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
)

// GPUOnlyVersion is the version of the GPU-only wire format.
const GPUOnlyVersion = 1

// TEENone is the hello's tee value: no CPU TEE evidence follows.
const TEENone = "none"

// GPUOnlyHello is the GPU-only agent's first message.
type GPUOnlyHello struct {
	Version int    `json:"version"`
	TEE     string `json:"tee"`
}

// GPUOnlyEvidence is the GPU-only agent's challenge response.
type GPUOnlyEvidence struct {
	Version int              `json:"version"`
	GPUs    []nvgpu.Evidence `json:"gpus"`
}

// GPUCollector gathers GPU evidence on the node (pkg/collector's NVML collector satisfies it).
type GPUCollector interface {
	// GPUEvidence returns every GPU's report requested with nonce, and its attestation chain, in a stable order.
	GPUEvidence(nonce []byte) ([]nvgpu.Evidence, error)
}

// gpuOnlyKeys are the only key spellings the GPU-only format accepts. snp_report is not among them: an
// nvidia_gpu_snp agent's evidence is refused here by its keys before anything else.
var gpuOnlyKeys = map[string]bool{"version": true, "tee": true, "gpus": true, "report": true, "cert_chain": true}

// DecodeGPUOnlyHello parses the GPU-only agent's first message.
func DecodeGPUOnlyHello(raw []byte) (*GPUOnlyHello, error) {
	if len(raw) > MaxHelloSize {
		return nil, fmt.Errorf("hello is %d bytes, limit %d", len(raw), MaxHelloSize)
	}
	h := new(GPUOnlyHello)
	if err := strictUnmarshalKeys(raw, h, gpuOnlyKeys); err != nil {
		return nil, mismatch(raw, fmt.Errorf("hello: %w", err), SpeaksGPUOnly)
	}
	if h.Version != GPUOnlyVersion || h.TEE != TEENone {
		return nil, mismatch(raw, fmt.Errorf("hello: version %d, tee %q; this server speaks the GPU-only format %d (tee %q)",
			h.Version, h.TEE, GPUOnlyVersion, TEENone), SpeaksGPUOnly)
	}
	return h, nil
}

// DecodeGPUOnly parses a GPU-only challenge response with the same bounds and strictness as Decode. It verifies
// nothing cryptographic.
func DecodeGPUOnly(raw []byte) (*GPUOnlyEvidence, error) {
	if len(raw) > MaxEvidenceSize {
		return nil, fmt.Errorf("evidence is %d bytes, limit %d", len(raw), MaxEvidenceSize)
	}
	ev, err := decodeGPUOnly(raw)
	if err != nil {
		return nil, mismatch(raw, err, SpeaksGPUOnly)
	}
	return ev, nil
}

func decodeGPUOnly(raw []byte) (*GPUOnlyEvidence, error) {
	ev := new(GPUOnlyEvidence)
	if err := strictUnmarshalKeys(raw, ev, gpuOnlyKeys); err != nil {
		return nil, fmt.Errorf("evidence: %w", err)
	}
	if ev.Version != GPUOnlyVersion {
		return nil, fmt.Errorf("evidence: version %d, this server speaks the GPU-only format %d", ev.Version, GPUOnlyVersion)
	}
	if len(ev.GPUs) == 0 {
		return nil, errors.New("evidence: no GPU")
	}
	if len(ev.GPUs) > MaxGPUs {
		return nil, fmt.Errorf("evidence: %d GPUs, limit %d", len(ev.GPUs), MaxGPUs)
	}
	for i, g := range ev.GPUs {
		if len(g.Report) == 0 || len(g.Report) > nvgpu.MaxReportSize {
			return nil, fmt.Errorf("evidence: GPU %d report is %d bytes (1-%d)", i, len(g.Report), nvgpu.MaxReportSize)
		}
		if len(g.CertChain) == 0 || len(g.CertChain) > nvgpu.MaxCertChainSize {
			return nil, fmt.Errorf("evidence: GPU %d chain is %d bytes (1-%d)", i, len(g.CertChain), nvgpu.MaxCertChainSize)
		}
	}
	return ev, nil
}

// CollectGPUOnly builds the GPU-only evidence for a challenge from a server of trustDomain.
func CollectGPUOnly(c GPUCollector, trustDomain string, challenge []byte) (*GPUOnlyEvidence, error) {
	if len(challenge) != ChallengeSize {
		return nil, fmt.Errorf("challenge is %d bytes, want %d", len(challenge), ChallengeSize)
	}
	if trustDomain == "" || len(trustDomain) > MaxTrustDomainLen {
		return nil, fmt.Errorf("trust domain of %d bytes (1-%d)", len(trustDomain), MaxTrustDomainLen)
	}
	gpus, err := c.GPUEvidence(GPUNonce(trustDomain, challenge))
	if err != nil {
		return nil, fmt.Errorf("GPU evidence: %w", err)
	}
	if len(gpus) == 0 {
		return nil, errors.New("no GPU evidence collected")
	}
	return &GPUOnlyEvidence{Version: GPUOnlyVersion, GPUs: gpus}, nil
}

// strictUnmarshalKeys is strictUnmarshal with this format's own key set.
func strictUnmarshalKeys(raw []byte, v any, keys map[string]bool) error {
	if err := jsonstrict.CheckKeys(raw, keys); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after the JSON value")
	}
	return nil
}
