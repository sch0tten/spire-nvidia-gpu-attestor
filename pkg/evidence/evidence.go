// Package evidence defines the wire format between the agent and server halves and the CPU<->GPU binding.
//
// Flow (SPIRE challenge/response node attestation), wire format 2:
//
//  1. agent -> server  payload: Hello (format version)
//  2. server -> agent  challenge: 32 random bytes N
//  3. agent -> server  challenge response: Evidence, built inside the confidential VM, for the trust domain TD both
//     halves receive from SPIRE (CoreConfiguration):
//     - every GPU's NVML attestation report is requested with nonce GPUNonce(TD, N);
//     - the SNP report is requested with report_data = SNPReportData(TD, N, gpus), which commits to the exact bytes
//     of every GPU's evidence.
//
// What the binding gives: both reports are fresh for this challenge and this trust domain (no replay, no reuse at a
// server of another trust domain), and the SNP report, signed by the AMD chip, vouches for the exact GPU evidence.
// What it does not give: the GPU report says nothing about the platform it sits in, so tying a GPU to this
// confidential VM rests on the guest software that put its evidence into report_data; the server can only trust that
// software as far as the SNP report identifies it (launch measurement, host_data, ID block: see docs/DESIGN.md §1).
// The key of the agent's SVID is not bound (SPIRE's plugin API does not expose the CSR).
//
// Wire format 1 (M2, challenge only) is kept as GPUNonceV1/SNPReportDataV1 to verify the evidence recorded with it.
package evidence

import (
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/google/go-sev-guest/abi"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/jsonstrict"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/gpuattest"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvocsp"
)

// Version of the wire format. Version 2 binds the trust domain (battle-test finding F3).
const Version = 2

// VersionM2 is the format of the evidence recorded in the M2 live test (testdata/fixtures/e2e).
const VersionM2 = 1

const (
	// ChallengeSize is the length of the server's challenge in bytes.
	ChallengeSize = 32
	// MaxTrustDomainLen is SPIFFE's limit on a trust domain name.
	MaxTrustDomainLen = 255
	snpDomain         = "spire-nvidia-gpu-attestor/v2/snp-report-data"
	snpDomainV1       = "spire-nvidia-gpu-attestor/v1/snp-report-data"
)

// Bounds on what the server accepts from an agent, checked before and after JSON decoding.
const (
	// MaxGPUs is the largest GPU count in one node's evidence (8-GPU servers are the common maximum).
	MaxGPUs = 16
	// MaxHelloSize bounds the hello payload.
	MaxHelloSize = 1 << 10
	// MaxEvidenceSize bounds the encoded challenge response: MaxGPUs x (report + chain) in base64, plus the SNP
	// report, with room for JSON and for the OCSP responses of real chains (three of about 1.1 KiB per GPU).
	MaxEvidenceSize = 1 << 20
)

// Hello is the agent's first message.
type Hello struct {
	Version int `json:"version"`
}

// Evidence is the agent's challenge response.
type Evidence struct {
	Version   int              `json:"version"`
	SNPReport []byte           `json:"snp_report"` // raw 1184-byte SEV-SNP attestation report
	GPUs      []nvgpu.Evidence `json:"gpus"`
}

// DecodeHello parses the agent's first message and checks its version.
func DecodeHello(raw []byte) (*Hello, error) {
	if len(raw) > MaxHelloSize {
		return nil, fmt.Errorf("hello is %d bytes, limit %d", len(raw), MaxHelloSize)
	}
	h := new(Hello)
	if err := strictUnmarshal(raw, h); err != nil {
		return nil, mismatch(raw, fmt.Errorf("hello: %w", err), SpeaksFormat2)
	}
	if h.Version != Version {
		return nil, fmt.Errorf("hello: version %d, this server speaks %d", h.Version, Version)
	}
	return h, nil
}

// Decode parses a challenge response with size limits and strict JSON (unknown fields and trailing data refused),
// and checks the shape: version, SNP report size, GPU count and per-GPU sizes. It verifies nothing cryptographic.
func Decode(raw []byte) (*Evidence, error) { return DecodeVersion(raw, Version) }

// DecodeVersion is Decode for a given wire-format version (VersionM2 for the recorded M2 evidence).
func DecodeVersion(raw []byte, version int) (*Evidence, error) {
	if len(raw) > MaxEvidenceSize {
		return nil, fmt.Errorf("evidence is %d bytes, limit %d", len(raw), MaxEvidenceSize)
	}
	ev, err := decodeVersion(raw, version)
	if err != nil {
		return nil, mismatch(raw, err, SpeaksSNP)
	}
	return ev, nil
}

func decodeVersion(raw []byte, version int) (*Evidence, error) {
	ev := new(Evidence)
	if err := strictUnmarshal(raw, ev); err != nil {
		return nil, fmt.Errorf("evidence: %w", err)
	}
	if ev.Version != version {
		return nil, fmt.Errorf("evidence: version %d, this server speaks %d", ev.Version, version)
	}
	if len(ev.SNPReport) != abi.ReportSize {
		return nil, fmt.Errorf("evidence: SNP report is %d bytes, want %d", len(ev.SNPReport), abi.ReportSize)
	}
	if err := checkGPUs(ev.GPUs); err != nil {
		return nil, err
	}
	return ev, nil
}

// checkGPUs bounds the GPU part of any of the three evidence formats: the GPU count, every report and chain, and the
// optional OCSP responses (their number and size; whether a server looks at them is its gpu_ocsp setting).
func checkGPUs(gpus []nvgpu.Evidence) error {
	if len(gpus) > MaxGPUs {
		return fmt.Errorf("evidence: %d GPUs, limit %d", len(gpus), MaxGPUs)
	}
	for i, g := range gpus {
		if len(g.Report) == 0 || len(g.Report) > nvgpu.MaxReportSize {
			return fmt.Errorf("evidence: GPU %d report is %d bytes (1-%d)", i, len(g.Report), nvgpu.MaxReportSize)
		}
		if len(g.CertChain) == 0 || len(g.CertChain) > nvgpu.MaxCertChainSize {
			return fmt.Errorf("evidence: GPU %d chain is %d bytes (1-%d)", i, len(g.CertChain), nvgpu.MaxCertChainSize)
		}
		if len(g.OCSP) > nvocsp.MaxResponses {
			return fmt.Errorf("evidence: GPU %d carries %d OCSP responses, limit %d", i, len(g.OCSP), nvocsp.MaxResponses)
		}
		for j, r := range g.OCSP {
			if len(r) == 0 || len(r) > nvocsp.MaxResponseSize {
				return fmt.Errorf("evidence: GPU %d OCSP response %d is %d bytes (1-%d)", i, j, len(r), nvocsp.MaxResponseSize)
			}
		}
	}
	return nil
}

// wireKeys are the only key spellings accepted (encoding/json alone would also take "GPUS" or "Snp_Report"). ocsp
// is the optional per-GPU list of stapled OCSP responses (since v0.3.0; wire format 2 is otherwise unchanged, and the
// CPU report does not commit to it: a response is signed by NVIDIA and carries this attestation's nonce).
var wireKeys = map[string]bool{"version": true, "snp_report": true, "gpus": true, "report": true, "cert_chain": true, "ocsp": true}

func strictUnmarshal(raw []byte, v any) error {
	if err := jsonstrict.CheckKeys(raw, wireKeys); err != nil {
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

// Collector gathers evidence on the node. pkg/collector has the Linux implementation (NVML + /dev/sev-guest).
type Collector interface {
	// GPUEvidence returns every GPU's report requested with nonce, and its attestation chain, in a stable order.
	GPUEvidence(nonce []byte) ([]nvgpu.Evidence, error)
	// SNPReport returns a raw SEV-SNP report requested at VMPL 0 with reportData.
	SNPReport(reportData []byte) ([]byte, error)
}

// Option changes how the Collect functions gather evidence.
type Option func(*collectOptions)

type collectOptions struct {
	staple func(gpuNonce []byte, gpus []nvgpu.Evidence) error
}

// WithOCSP makes the collection call staple once the GPU evidence is there, with the nonce the GPU reports were
// requested with: it fills in every GPU's OCSP responses (gpuattest.Stapler.Staple), and its error fails the
// collection. The CPU report is requested afterwards and commits to the reports and chains only.
func WithOCSP(staple func(gpuNonce []byte, gpus []nvgpu.Evidence) error) Option {
	return func(o *collectOptions) { o.staple = staple }
}

// collectGPUs is the GPU half of the three Collect functions: the checks on the challenge and the trust domain, every
// GPU's evidence for GPUNonce(trustDomain, challenge), and the optional stapling.
func collectGPUs(c GPUCollector, trustDomain string, challenge []byte, opts []Option) ([]nvgpu.Evidence, error) {
	if len(challenge) != ChallengeSize {
		return nil, fmt.Errorf("challenge is %d bytes, want %d", len(challenge), ChallengeSize)
	}
	if trustDomain == "" || len(trustDomain) > MaxTrustDomainLen {
		return nil, fmt.Errorf("trust domain of %d bytes (1-%d)", len(trustDomain), MaxTrustDomainLen)
	}
	var o collectOptions
	for _, opt := range opts {
		opt(&o)
	}
	nonce := GPUNonce(trustDomain, challenge)
	gpus, err := c.GPUEvidence(nonce)
	if err != nil {
		return nil, fmt.Errorf("GPU evidence: %w", err)
	}
	if len(gpus) == 0 {
		return nil, errors.New("no GPU evidence collected")
	}
	if o.staple != nil {
		if err := o.staple(nonce, gpus); err != nil {
			return nil, fmt.Errorf("OCSP responses for the GPU certificates: %w", err)
		}
	}
	return gpus, nil
}

// Collect builds the evidence for a challenge from a server of trustDomain: GPUs first, then the SNP report
// committing to them. The agent plugin and any other client (e.g. a lab probe) use this one function, so the binding
// has one implementation.
func Collect(c Collector, trustDomain string, challenge []byte, opts ...Option) (*Evidence, error) {
	gpus, err := collectGPUs(c, trustDomain, challenge, opts)
	if err != nil {
		return nil, err
	}
	rep, err := c.SNPReport(SNPReportData(trustDomain, challenge, gpus))
	if err != nil {
		return nil, fmt.Errorf("SNP report: %w", err)
	}
	return &Evidence{Version: Version, SNPReport: rep, GPUs: gpus}, nil
}

// GPUNonce is the 32-byte nonce every GPU report must carry (defined by pkg/gpuattest).
func GPUNonce(trustDomain string, n []byte) []byte { return gpuattest.Nonce(trustDomain, n) }

// SNPReportData is the 64-byte report_data the SNP report must carry: it commits to the trust domain, the challenge
// and the exact bytes (order included) of every GPU's report and certificate chain, each length-prefixed.
func SNPReportData(trustDomain string, n []byte, gpus []nvgpu.Evidence) []byte {
	h := sha512.New()
	h.Write([]byte(snpDomain))
	writeLV(h, []byte(trustDomain))
	writeLV(h, n)
	h.Write(gpuDigest(gpus))
	return h.Sum(nil)
}

// GPUNonceV1 and SNPReportDataV1 are wire format 1 (challenge only), kept to verify the M2 recordings.
func GPUNonceV1(n []byte) []byte { return gpuattest.NonceV1(n) }

// SNPReportDataV1: see GPUNonceV1.
func SNPReportDataV1(n []byte, gpus []nvgpu.Evidence) []byte {
	h := sha512.New()
	h.Write([]byte(snpDomainV1))
	h.Write(n)
	h.Write(gpuDigest(gpus))
	return h.Sum(nil)
}

func gpuDigest(gpus []nvgpu.Evidence) []byte {
	g := sha512.New()
	for _, e := range gpus {
		writeLV(g, e.Report)
		writeLV(g, e.CertChain)
	}
	return g.Sum(nil)
}

func writeLV(w interface{ Write([]byte) (int, error) }, b []byte) {
	var l [8]byte
	binary.BigEndian.PutUint64(l[:], uint64(len(b)))
	_, _ = w.Write(l[:])
	_, _ = w.Write(b)
}
