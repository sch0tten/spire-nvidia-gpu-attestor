package evidence

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
)

type nonceCollector struct {
	got  []byte
	gpus []nvgpu.Evidence
	err  error
}

func (c *nonceCollector) GPUEvidence(n []byte) ([]nvgpu.Evidence, error) {
	c.got = bytes.Clone(n)
	return c.gpus, c.err
}

func TestCollectGPUOnly(t *testing.T) {
	ch := bytes.Repeat([]byte{7}, ChallengeSize)
	c := &nonceCollector{gpus: []nvgpu.Evidence{{Report: []byte("r"), CertChain: []byte("c")}}}
	ev, err := CollectGPUOnly(c, "example.org", ch)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(c.got, GPUNonce("example.org", ch)) {
		t.Error("GPU nonce is not GPUNonce(trust domain, challenge)")
	}
	if ev.Version != GPUOnlyVersion || len(ev.GPUs) != 1 {
		t.Errorf("evidence %+v", ev)
	}
	raw, _ := json.Marshal(ev)
	if _, err := DecodeGPUOnly(raw); err != nil {
		t.Errorf("own evidence does not decode: %v", err)
	}
	for name, f := range map[string]func() error{
		"short challenge": func() error { _, err := CollectGPUOnly(c, "example.org", ch[:5]); return err },
		"no trust domain": func() error { _, err := CollectGPUOnly(c, "", ch); return err },
		"no GPU":          func() error { _, err := CollectGPUOnly(&nonceCollector{}, "example.org", ch); return err },
		"collector error": func() error {
			_, err := CollectGPUOnly(&nonceCollector{err: errors.New("not in CC mode")}, "example.org", ch)
			return err
		},
	} {
		if f() == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestDecodeGPUOnly(t *testing.T) {
	ok := `{"version":1,"gpus":[{"report":"cg==","cert_chain":"Yw=="}]}`
	if _, err := DecodeGPUOnly([]byte(ok)); err != nil {
		t.Fatalf("valid evidence refused: %v", err)
	}
	big := strings.Repeat("A", nvgpu.MaxReportSize*2)
	for _, tc := range []struct{ name, raw, reason string }{
		{"SNP evidence", `{"version":1,"snp_report":"","gpus":[{"report":"cg==","cert_chain":"Yw=="}]}`, "snp_report"},
		{"SNP version", `{"version":2,"gpus":[{"report":"cg==","cert_chain":"Yw=="}]}`, "version 2"},
		{"case variant", `{"version":1,"GPUS":[{"report":"cg==","cert_chain":"Yw=="}]}`, "GPUS"},
		{"duplicate key", `{"version":1,"version":1,"gpus":[{"report":"cg==","cert_chain":"Yw=="}]}`, "version"},
		{"tee in evidence", `{"version":1,"tee":"none","gpus":[{"report":"cg==","cert_chain":"Yw=="}]}`, "tee"},
		{"no GPU", `{"version":1,"gpus":[]}`, "no GPU"},
		{"empty report", `{"version":1,"gpus":[{"report":"","cert_chain":"Yw=="}]}`, "report is 0 bytes"},
		{"empty chain", `{"version":1,"gpus":[{"report":"cg==","cert_chain":""}]}`, "chain is 0 bytes"},
		{"huge report", `{"version":1,"gpus":[{"report":"` + big + `","cert_chain":"Yw=="}]}`, "report is"},
		{"trailing data", ok + `{}`, "trailing"},
	} {
		if _, err := DecodeGPUOnly([]byte(tc.raw)); err == nil || !strings.Contains(err.Error(), tc.reason) {
			t.Errorf("%s: got %v, want an error with %q", tc.name, err, tc.reason)
		}
	}
	if _, err := DecodeGPUOnly(make([]byte, MaxEvidenceSize+1)); err == nil {
		t.Error("oversized evidence accepted")
	}
}

func TestDecodeGPUOnlyHello(t *testing.T) {
	if _, err := DecodeGPUOnlyHello([]byte(`{"version":1,"tee":"none"}`)); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{`{"version":2}`, `{"version":1}`, `{"version":1,"tee":"snp"}`, `{"version":1,"tee":"none","x":1}`, `{"version":1,"TEE":"none"}`} {
		if _, err := DecodeGPUOnlyHello([]byte(raw)); err == nil {
			t.Errorf("hello %s accepted", raw)
		}
	}
	// and the other way round: the SNP server refuses the GPU-only hello
	if _, err := DecodeHello([]byte(`{"version":1,"tee":"none"}`)); err == nil {
		t.Error("nvidia_gpu_snp hello decoder accepted the GPU-only hello")
	}
}

func FuzzDecodeGPUOnly(f *testing.F) {
	f.Add([]byte(`{"version":1,"gpus":[{"report":"cg==","cert_chain":"Yw=="}]}`))
	f.Add([]byte(`{"version":1,"gpus":[{"report":"cg==","cert_chain":"Yw==","ocsp":["bzA=","bzE="]}]}`))
	f.Add([]byte(`{"version":1,"tee":"none"}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if h, err := DecodeGPUOnlyHello(raw); err == nil && (h.Version != GPUOnlyVersion || h.TEE != TEENone) {
			t.Fatal("wrong hello accepted")
		}
		ev, err := DecodeGPUOnly(raw)
		if err != nil {
			return
		}
		if ev.Version != GPUOnlyVersion || len(ev.GPUs) == 0 || len(ev.GPUs) > MaxGPUs {
			t.Fatalf("DecodeGPUOnly accepted v%d with %d GPUs", ev.Version, len(ev.GPUs))
		}
		for _, g := range ev.GPUs {
			if len(g.Report) == 0 || len(g.Report) > nvgpu.MaxReportSize || len(g.CertChain) == 0 || len(g.CertChain) > nvgpu.MaxCertChainSize {
				t.Fatal("DecodeGPUOnly accepted an out-of-bounds GPU entry")
			}
			ocspInBounds(t, g)
		}
	})
}

// TestSpeaker: which protocol a refused message is attributed to; anything ambiguous or malformed is attributed to none.
func TestSpeaker(t *testing.T) {
	for raw, want := range map[string]string{
		`{"version":1,"tee":"none"}`:                  SpeaksGPUOnly,
		`{"version":1,"gpus":[]}`:                     SpeaksGPUOnly,
		`{"version":2}`:                               SpeaksFormat2,
		`{"version":2,"snp_report":"","gpus":[]}`:     SpeaksSNP,
		`{"version":2,"tdx_quote":"","gpus":[]}`:      SpeaksTDX,
		`{"snp_report":"","tdx_quote":""}`:            "",
		`{"version":1,"tee":"sev"}`:                   "",
		`{"version":1,"gpus":[],"x":1}`:               "",
		`{"version":3}`:                               "",
		`[1,2]`:                                       "",
		`not json`:                                    "",
		`{"version":1,"tee":"none","gpus":[]}`:        "",
		`{"version":2,"tee":"none"}`:                  "",
		`{"VERSION":2}`:                               "",
		`{"version":2,"snp_report":"","x":{"y":"z"}}`: SpeaksSNP,
	} {
		if got := speaker([]byte(raw)); got != want {
			t.Errorf("%s: %q, want %q", raw, got, want)
		}
	}
	var m *MismatchError
	if _, err := DecodeTDX([]byte(`{"version":2,"snp_report":"","gpus":[]}`)); !errors.As(err, &m) || m.Agent != SpeaksSNP {
		t.Errorf("SNP evidence at DecodeTDX: %v", err)
	}
	if _, err := DecodeTDX([]byte(`{"version":3,"tdx_quote":"","gpus":[]}`)); errors.As(err, &m) {
		t.Errorf("TDX evidence of another version is not another protocol: %v", err)
	}
}
