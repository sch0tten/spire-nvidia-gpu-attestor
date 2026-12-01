package server

import (
	"bytes"
	"context"
	"testing"

	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/testrefs"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
)

// FuzzAppraise feeds arbitrary challenge responses to the production plugin (real SNP and GPU verification, synthetic
// vendor + owner reference values), with the challenge and clock of a recorded live attestation. The only input that
// may attest is that recording's own evidence (same signed GPU and SNP bytes).
func FuzzAppraise(f *testing.F) {
	caps := e2eCaptures(f)
	c := caps[0]
	for _, o := range caps {
		f.Add(o.raw)
	}
	f.Add([]byte(`{"version":1,"snp_report":"","gpus":[]}`))
	p := realPlugin(f, c)
	hcl := "vcek_path = \"" + fixtures.Path(f, "snp", "vcek.pem") + "\"\nask_path = \"" + fixtures.Path(f, "snp", "ask.pem") +
		"\"\nark_path = \"" + fixtures.Path(f, "snp", "ark.pem") + "\"\namd_product = \"siena\"\n" +
		`reference_values = ["` + testrefs.VendorFile(f) + `", "` + fixtures.Refvals(f, testrefs.Owner)[0] + `"]` + "\n" + allowM
	if _, err := p.Configure(context.Background(), &configv1.ConfigureRequest{
		CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: e2eTrustDomain}, HclConfiguration: hcl}); err != nil {
		f.Fatal(err)
	}
	cfg, err := p.getConfig()
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		ev, err := evidence.DecodeVersion(raw, evidence.VersionM2) // the recordings are wire format 1
		if err != nil {
			return
		}
		if _, err := p.appraise(cfg, c.challenge, ev); err != nil {
			return
		}
		// signed bytes must be the recording's (signatures may differ: ECDSA malleability); chains may differ only
		// in ways that do not change the verified facts, which the GPU checks enforce
		same := bytes.Equal(ev.SNPReport[:0x2A0], c.ev.SNPReport[:0x2A0]) && len(ev.GPUs) == len(c.ev.GPUs)
		for i := 0; same && i < len(ev.GPUs); i++ {
			r, cr := ev.GPUs[i].Report, c.ev.GPUs[i].Report
			same = len(r) == len(cr) && bytes.Equal(r[:len(r)-96], cr[:len(cr)-96])
		}
		if !same {
			t.Fatal("evidence other than the recorded attestation was accepted")
		}
	})
}
