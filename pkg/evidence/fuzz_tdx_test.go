package evidence

import (
	"encoding/json"
	"testing"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
)

func FuzzDecodeTDX(f *testing.F) {
	ok, _ := json.Marshal(TDXEvidence{Version: Version, TDXQuote: make([]byte, TDXQuoteMinSize),
		GPUs: []nvgpu.Evidence{{Report: []byte("r"), CertChain: []byte("c")}}})
	f.Add(ok)
	stapled, _ := json.Marshal(TDXEvidence{Version: Version, TDXQuote: make([]byte, TDXQuoteMinSize),
		GPUs: []nvgpu.Evidence{{Report: []byte("r"), CertChain: []byte("c"), OCSP: [][]byte{[]byte("o0"), []byte("o1")}}}})
	f.Add(stapled)
	f.Add([]byte(`{"version":2}`))
	f.Add([]byte(`{"version":2,"gpus":null,"tdx_quote":""}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		ev, err := DecodeTDX(raw)
		if err != nil {
			return
		}
		if ev.Version != Version || len(ev.TDXQuote) < TDXQuoteMinSize || len(ev.TDXQuote) > TDXQuoteMaxSize || len(ev.GPUs) > MaxGPUs {
			t.Fatalf("DecodeTDX accepted an out-of-bounds evidence: v%d quote %d gpus %d", ev.Version, len(ev.TDXQuote), len(ev.GPUs))
		}
		for _, g := range ev.GPUs {
			if len(g.Report) == 0 || len(g.Report) > nvgpu.MaxReportSize || len(g.CertChain) == 0 || len(g.CertChain) > nvgpu.MaxCertChainSize {
				t.Fatal("DecodeTDX accepted an out-of-bounds GPU entry")
			}
			ocspInBounds(t, g)
		}
		_ = TDXReportData("td", make([]byte, ChallengeSize), ev.GPUs)
	})
}
