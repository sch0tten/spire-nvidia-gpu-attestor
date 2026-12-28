package evidence

import (
	"encoding/json"
	"testing"

	"github.com/google/go-sev-guest/abi"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvocsp"
)

func FuzzDecode(f *testing.F) {
	ok, _ := json.Marshal(Evidence{Version: Version, SNPReport: make([]byte, abi.ReportSize),
		GPUs: []nvgpu.Evidence{{Report: []byte("r"), CertChain: []byte("c")}}})
	f.Add(ok)
	stapled, _ := json.Marshal(Evidence{Version: Version, SNPReport: make([]byte, abi.ReportSize),
		GPUs: []nvgpu.Evidence{{Report: []byte("r"), CertChain: []byte("c"), OCSP: [][]byte{[]byte("o0"), []byte("o1")}}}})
	f.Add(stapled)
	f.Add([]byte(`{"version":1}`))
	f.Add([]byte(`{"version":1,"gpus":null,"snp_report":""}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		ev, err := Decode(raw)
		if err != nil {
			return
		}
		if ev.Version != Version || len(ev.SNPReport) != abi.ReportSize || len(ev.GPUs) > MaxGPUs {
			t.Fatalf("Decode accepted an out-of-bounds evidence: v%d snp %d gpus %d", ev.Version, len(ev.SNPReport), len(ev.GPUs))
		}
		for _, g := range ev.GPUs {
			if len(g.Report) == 0 || len(g.Report) > nvgpu.MaxReportSize || len(g.CertChain) == 0 || len(g.CertChain) > nvgpu.MaxCertChainSize {
				t.Fatal("Decode accepted an out-of-bounds GPU entry")
			}
			ocspInBounds(t, g)
		}
		_ = SNPReportData("td", make([]byte, ChallengeSize), ev.GPUs)
	})
}

// ocspInBounds is the invariant of the three decoders for the stapled OCSP responses of an accepted GPU entry.
func ocspInBounds(t *testing.T, g nvgpu.Evidence) {
	t.Helper()
	if len(g.OCSP) > nvocsp.MaxResponses {
		t.Fatalf("a decoder accepted %d OCSP responses for one GPU", len(g.OCSP))
	}
	for _, r := range g.OCSP {
		if len(r) == 0 || len(r) > nvocsp.MaxResponseSize {
			t.Fatalf("a decoder accepted an OCSP response of %d bytes", len(r))
		}
	}
}

func FuzzDecodeHello(f *testing.F) {
	f.Add([]byte(`{"version":1}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if h, err := DecodeHello(raw); err == nil && h.Version != Version {
			t.Fatal("wrong version accepted")
		}
	})
}
