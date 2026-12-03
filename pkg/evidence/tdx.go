package evidence

// The TDX variant of wire format 2 (node attestor nvidia_gpu_tdx). Same flow, hello and challenge as the SNP one;
// the CPU evidence is an Intel TDX quote instead of an SEV-SNP report:
//
//	GPU nonce   = GPUNonce(TD, N)                                    (unchanged, pkg/gpuattest)
//	report_data = SHA-512("…/v2/tdx-report-data" ‖ LV(TD) ‖ LV(N) ‖ SHA-512(∀ GPU: LV(report) ‖ LV(chain)))
//
// The domain string differs from the SNP one, so a value computed for one TEE is never valid for the other.

import (
	"bytes"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/jsonstrict"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
)

const tdxDomain = "spire-nvidia-gpu-attestor/v2/tdx-report-data"

// Bounds on a TDX quote, equal to pkg/tdx's MinQuoteSize/MaxQuoteSize (tested); repeated here so that this package,
// which the SNP plugin links, does not pull in the TDX verifier.
const (
	TDXQuoteMinSize = 0x3FC // go-tdx-guest abi.QuoteMinSize
	TDXQuoteMaxSize = 32 << 10
)

// TDXEvidence is the nvidia_gpu_tdx agent's challenge response.
type TDXEvidence struct {
	Version  int              `json:"version"`
	TDXQuote []byte           `json:"tdx_quote"` // raw Intel TDX quote (format 4 or 5) with its PCK chain
	GPUs     []nvgpu.Evidence `json:"gpus"`
}

var tdxWireKeys = map[string]bool{"version": true, "tdx_quote": true, "gpus": true, "report": true, "cert_chain": true}

// DecodeTDX parses a TDX challenge response with the same rules as Decode (size limit, exact keys each once, no
// trailing data) and checks its shape: version, quote size, GPU count and per-GPU sizes. It verifies nothing
// cryptographic.
func DecodeTDX(raw []byte) (*TDXEvidence, error) {
	if len(raw) > MaxEvidenceSize {
		return nil, fmt.Errorf("evidence is %d bytes, limit %d", len(raw), MaxEvidenceSize)
	}
	ev, err := decodeTDX(raw)
	if err != nil {
		return nil, mismatch(raw, err, SpeaksTDX)
	}
	return ev, nil
}

func decodeTDX(raw []byte) (*TDXEvidence, error) {
	if err := jsonstrict.CheckKeys(raw, tdxWireKeys); err != nil {
		return nil, fmt.Errorf("evidence: %w", err)
	}
	ev := new(TDXEvidence)
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(ev); err != nil {
		return nil, fmt.Errorf("evidence: %w", err)
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("evidence: trailing data after the JSON value")
	}
	if ev.Version != Version {
		return nil, fmt.Errorf("evidence: version %d, this server speaks %d", ev.Version, Version)
	}
	if len(ev.TDXQuote) < TDXQuoteMinSize || len(ev.TDXQuote) > TDXQuoteMaxSize {
		return nil, fmt.Errorf("evidence: TDX quote is %d bytes (%d-%d)", len(ev.TDXQuote), TDXQuoteMinSize, TDXQuoteMaxSize)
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

// TDXCollector gathers evidence inside a TD. pkg/collector has the Linux implementation (NVML + configfs-tsm).
type TDXCollector interface {
	// GPUEvidence: as Collector.GPUEvidence.
	GPUEvidence(nonce []byte) ([]nvgpu.Evidence, error)
	// TDXQuote returns a raw TDX quote whose TD report carries reportData (64 bytes).
	TDXQuote(reportData []byte) ([]byte, error)
}

// CollectTDX builds the TDX evidence for a challenge from a server of trustDomain: GPUs first, then the quote
// committing to them. The TDX agent plugin uses this one function.
func CollectTDX(c TDXCollector, trustDomain string, challenge []byte) (*TDXEvidence, error) {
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
	q, err := c.TDXQuote(TDXReportData(trustDomain, challenge, gpus))
	if err != nil {
		return nil, fmt.Errorf("TDX quote: %w", err)
	}
	return &TDXEvidence{Version: Version, TDXQuote: q, GPUs: gpus}, nil
}

// TDXReportData is the 64-byte report_data the TDX quote must carry: it commits to the trust domain, the challenge
// and the exact bytes (order included) of every GPU's report and certificate chain, each length-prefixed. The GPU
// digest is the same construction as SNPReportData's.
func TDXReportData(trustDomain string, n []byte, gpus []nvgpu.Evidence) []byte {
	h := sha512.New()
	h.Write([]byte(tdxDomain))
	writeLV(h, []byte(trustDomain))
	writeLV(h, n)
	h.Write(gpuDigest(gpus))
	return h.Sum(nil)
}
