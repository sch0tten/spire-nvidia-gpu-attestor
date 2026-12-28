package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
)

// raw collects evidence for a challenge of its own, without a server, and writes it in the layouts the offline
// tools read. It is how a new platform is looked at before a server has a policy for it:
//
//	challenge.hex, evidence.json   the challenge and the evidence for it (nvgpu-ocsp, the fixtures)
//	quote.bin                      the TDX quote (tdx-collateral fetch -quote, verify -quote)
//	snp-report.bin                 the SEV-SNP report
//	gpu<N>/                        one capture directory per GPU: report.bin, attestation-cert-chain.bin, nonce.hex
//	                               (nvgpu-inspect, nvgpu-refvals enroll, nvgpu-ocsp)
//	meta.json                      when, which attestor, how long the collection took
//
// Nothing here is verified: the challenge is the probe's own, so the evidence proves nothing to anybody else.
func raw(a attestor, td, out string, o ocspOptions) error {
	ch := make([]byte, evidence.ChallengeSize)
	if _, err := rand.Read(ch); err != nil {
		return err
	}
	var ocspMs int64
	opts, err := o.option(&ocspMs)
	if err != nil {
		return err
	}
	t0 := time.Now()
	ev, err := a.collect(td, ch, opts...)
	if err != nil {
		return fmt.Errorf("collect: %w", err)
	}
	ms := time.Since(t0).Milliseconds()
	doc, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	// the three evidence formats, read back by their field names
	var parts struct {
		SNPReport []byte           `json:"snp_report"`
		TDXQuote  []byte           `json:"tdx_quote"`
		GPUs      []nvgpu.Evidence `json:"gpus"`
	}
	if err := json.Unmarshal(doc, &parts); err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0o750); err != nil {
		return err
	}
	write := func(dir, name string, b []byte) error { return os.WriteFile(filepath.Join(dir, name), b, 0o600) }
	if err := write(out, "challenge.hex", []byte(hex.EncodeToString(ch)+"\n")); err != nil {
		return err
	}
	if err := write(out, "evidence.json", doc); err != nil {
		return err
	}
	if len(parts.TDXQuote) > 0 {
		if err := write(out, "quote.bin", parts.TDXQuote); err != nil {
			return err
		}
	}
	if len(parts.SNPReport) > 0 {
		if err := write(out, "snp-report.bin", parts.SNPReport); err != nil {
			return err
		}
	}
	nonce := []byte(hex.EncodeToString(evidence.GPUNonce(td, ch)) + "\n")
	for i, g := range parts.GPUs {
		d := filepath.Join(out, fmt.Sprintf("gpu%d", i))
		if err := os.MkdirAll(d, 0o750); err != nil {
			return err
		}
		for name, b := range map[string][]byte{"report.bin": g.Report, "attestation-cert-chain.bin": g.CertChain, "nonce.hex": nonce} {
			if err := write(d, name, b); err != nil {
				return err
			}
		}
	}
	meta, err := json.MarshalIndent(map[string]any{"time": t0.UTC().Format(time.RFC3339Nano), "attestor": a.name, "mode": "raw",
		"trust_domain": td, "gpus": len(parts.GPUs), "quote_bytes": len(parts.TDXQuote), "collect_ms": ms, "ocsp": o.mode(),
		"ocsp_ms": ocspMs}, "", " ")
	if err != nil {
		return err
	}
	if err := write(out, "meta.json", append(meta, '\n')); err != nil {
		return err
	}
	fmt.Printf("recorded: %s, %d GPUs, quote %d bytes, %d ms, in %s\n", a.name, len(parts.GPUs), len(parts.TDXQuote), ms, out)
	return nil
}
