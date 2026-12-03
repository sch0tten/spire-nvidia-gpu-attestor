package evidence

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/tdx"
)

type fakeTDXCollector struct {
	gotNonce, gotReportData []byte
	gpus                    []nvgpu.Evidence
	failQuote               bool
}

func (f *fakeTDXCollector) GPUEvidence(n []byte) ([]nvgpu.Evidence, error) {
	f.gotNonce = n
	return f.gpus, nil
}

func (f *fakeTDXCollector) TDXQuote(rd []byte) ([]byte, error) {
	if f.failQuote {
		return nil, errors.New("no configfs-tsm")
	}
	f.gotReportData = rd
	return []byte("tdx-quote"), nil
}

func TestTDXQuoteBoundsMatchVerifier(t *testing.T) {
	if TDXQuoteMinSize != tdx.MinQuoteSize || TDXQuoteMaxSize != tdx.MaxQuoteSize {
		t.Fatalf("evidence bounds %d-%d, verifier %d-%d", TDXQuoteMinSize, TDXQuoteMaxSize, tdx.MinQuoteSize, tdx.MaxQuoteSize)
	}
}

func TestCollectTDXBindsGPUsThenQuote(t *testing.T) {
	ch := bytes.Repeat([]byte{7}, ChallengeSize)
	f := &fakeTDXCollector{gpus: []nvgpu.Evidence{{Report: []byte("r"), CertChain: []byte("c")}}}
	ev, err := CollectTDX(f, "example.org", ch)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(f.gotNonce, GPUNonce("example.org", ch)) {
		t.Error("GPUs not asked with GPUNonce(trust domain, challenge)")
	}
	if !bytes.Equal(f.gotReportData, TDXReportData("example.org", ch, f.gpus)) {
		t.Error("TDX report_data does not commit to the collected GPU evidence")
	}
	if ev.Version != Version || len(ev.GPUs) != 1 || string(ev.TDXQuote) != "tdx-quote" {
		t.Errorf("evidence %+v", ev)
	}
}

func TestCollectTDXRefuses(t *testing.T) {
	ch := bytes.Repeat([]byte{7}, ChallengeSize)
	for name, tc := range map[string]struct {
		f    *fakeTDXCollector
		ch   []byte
		want string
	}{
		"no quote":        {&fakeTDXCollector{gpus: []nvgpu.Evidence{{Report: []byte("r")}}, failQuote: true}, ch, "TDX quote"},
		"no GPU":          {&fakeTDXCollector{}, ch, "no GPU evidence"},
		"short challenge": {&fakeTDXCollector{}, ch[:31], "challenge is 31 bytes"},
	} {
		if _, err := CollectTDX(tc.f, "example.org", tc.ch); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want %q", name, err, tc.want)
		}
	}
	for _, td := range []string{"", strings.Repeat("a", 256)} {
		if _, err := CollectTDX(&fakeTDXCollector{}, td, ch); err == nil || !strings.Contains(err.Error(), "trust domain") {
			t.Errorf("trust domain of %d bytes: %v", len(td), err)
		}
	}
}

// TestTDXReportDataBinding: the value commits to every input, and differs from the SNP derivation for the same
// inputs (domain separation: a report_data made for one TEE is never valid for the other).
func TestTDXReportDataBinding(t *testing.T) {
	n := bytes.Repeat([]byte{1}, ChallengeSize)
	a := nvgpu.Evidence{Report: []byte("ra"), CertChain: []byte("ca")}
	b := nvgpu.Evidence{Report: []byte("rb"), CertChain: []byte("cb")}
	base := TDXReportData("example.org", n, []nvgpu.Evidence{a, b})
	if len(base) != 64 {
		t.Fatalf("%d bytes", len(base))
	}
	n2 := append([]byte(nil), n...)
	n2[0] ^= 1
	for name, other := range map[string][]byte{
		"SNP derivation":     SNPReportData("example.org", n, []nvgpu.Evidence{a, b}),
		"trust domain":       TDXReportData("example.com", n, []nvgpu.Evidence{a, b}),
		"challenge":          TDXReportData("example.org", n2, []nvgpu.Evidence{a, b}),
		"GPU order":          TDXReportData("example.org", n, []nvgpu.Evidence{b, a}),
		"fewer GPUs":         TDXReportData("example.org", n, []nvgpu.Evidence{a}),
		"report/chain split": TDXReportData("example.org", n, []nvgpu.Evidence{{Report: []byte("rac"), CertChain: []byte("a")}, b}),
	} {
		if bytes.Equal(base, other) {
			t.Errorf("%s does not change the TDX report_data", name)
		}
	}
	if !bytes.Equal(base, TDXReportData("example.org", n, []nvgpu.Evidence{a, b})) {
		t.Error("not deterministic")
	}
}

func tdxEvidenceJSON(t *testing.T, quoteLen, gpus int) []byte {
	t.Helper()
	ev := TDXEvidence{Version: Version, TDXQuote: make([]byte, quoteLen)}
	for i := 0; i < gpus; i++ {
		ev.GPUs = append(ev.GPUs, nvgpu.Evidence{Report: []byte("r"), CertChain: []byte("c")})
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestDecodeTDX(t *testing.T) {
	ok := tdxEvidenceJSON(t, 5000, 2)
	ev, err := DecodeTDX(ok)
	if err != nil || len(ev.GPUs) != 2 || len(ev.TDXQuote) != 5000 {
		t.Fatalf("%v %+v", err, ev)
	}
	for name, tc := range map[string]struct {
		raw  []byte
		want string
	}{
		"SNP evidence":    {[]byte(`{"version":2,"snp_report":"","gpus":[]}`), "unexpected key \"snp_report\""},
		"case variant":    {bytes.Replace(ok, []byte(`"tdx_quote"`), []byte(`"TDX_Quote"`), 1), "unexpected key"},
		"repeated key":    {bytes.Replace(ok, []byte(`{"version":2,`), []byte(`{"version":2,"version":2,`), 1), "more than once"},
		"trailing data":   {append(append([]byte(nil), ok...), '{', '}'), "trailing data"},
		"version 1":       {bytes.Replace(ok, []byte(`"version":2`), []byte(`"version":1`), 1), "version 1"},
		"short quote":     {tdxEvidenceJSON(t, TDXQuoteMinSize-1, 1), "TDX quote is"},
		"long quote":      {tdxEvidenceJSON(t, TDXQuoteMaxSize+1, 1), "TDX quote is"},
		"too many GPUs":   {tdxEvidenceJSON(t, 5000, MaxGPUs+1), "GPUs, limit"},
		"empty GPU entry": {bytes.Replace(ok, []byte(`"report":"cg=="`), []byte(`"report":""`), 1), "GPU 0 report is 0 bytes"},
		"too big":         {make([]byte, MaxEvidenceSize+1), "limit"},
	} {
		if _, err := DecodeTDX(tc.raw); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v (want %q)", name, err, tc.want)
		}
	}
	// and the SNP decoder refuses TDX evidence
	if _, err := Decode(ok); err == nil || !strings.Contains(err.Error(), "tdx_quote") {
		t.Errorf("SNP Decode of TDX evidence: %v", err)
	}
}
