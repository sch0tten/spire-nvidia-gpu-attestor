package tdxserver

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/tdxtest"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
)

// FuzzAppraise feeds arbitrary challenge responses to the plugin with real GPU verification and real TDX quote
// verification (go-tdx-guest, against the SYNTHETIC Intel-shaped PKI and collateral of internal/tdxtest). The only
// input that may attest is the seed's own evidence: same signed quote header and body, same signed GPU bytes.
func FuzzAppraise(f *testing.F) {
	gs := []gpuFixture{gpu(f, "se-c01")}
	w := newWorld(f)
	p := w.plugin(f, gs)
	hcl := baseHCL(f) + allowMRTD(f)
	if _, err := p.Configure(context.Background(), &configv1.ConfigureRequest{
		CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: "example.org"}, HclConfiguration: hcl}); err != nil {
		f.Fatal(err)
	}
	cfg, err := p.getConfig()
	if err != nil {
		f.Fatal(err)
	}
	quote := w.pki.Quote(f, tdxtest.Body{ReportData: evidence.TDXReportData("example.org", challenge, evs(gs))})
	seed, _ := json.Marshal(evidence.TDXEvidence{Version: evidence.Version, TDXQuote: quote, GPUs: evs(gs)})
	if _, err := p.appraise(cfg, challenge, mustDecode(f, seed)); err != nil {
		f.Fatalf("seed does not attest: %v", err)
	}
	f.Add(seed)
	f.Add([]byte(`{"version":2,"tdx_quote":"","gpus":[]}`))
	const signed = 48 + 584 // header + TD report body (format 4)
	f.Fuzz(func(t *testing.T, raw []byte) {
		ev, err := evidence.DecodeTDX(raw)
		if err != nil {
			return
		}
		if _, err := p.appraise(cfg, challenge, ev); err != nil {
			return
		}
		same := len(ev.TDXQuote) >= signed && bytes.Equal(ev.TDXQuote[:signed], quote[:signed]) && len(ev.GPUs) == len(gs)
		for i := 0; same && i < len(ev.GPUs); i++ {
			r, cr := ev.GPUs[i].Report, gs[i].ev.Report
			same = len(r) == len(cr) && bytes.Equal(r[:len(r)-96], cr[:len(cr)-96])
		}
		if !same {
			t.Fatal("evidence other than the seed attestation was accepted")
		}
	})
}

func mustDecode(t testing.TB, raw []byte) *evidence.TDXEvidence {
	t.Helper()
	ev, err := evidence.DecodeTDX(raw)
	if err != nil {
		t.Fatal(err)
	}
	return ev
}
