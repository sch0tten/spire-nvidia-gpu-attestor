package evidence

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
)

type fakeCollector struct {
	gotNonce, gotReportData []byte
	gpus                    []nvgpu.Evidence
	failSNP                 bool
}

func (f *fakeCollector) GPUEvidence(n []byte) ([]nvgpu.Evidence, error) {
	f.gotNonce = n
	return f.gpus, nil
}

func (f *fakeCollector) SNPReport(rd []byte) ([]byte, error) {
	if f.failSNP {
		return nil, errors.New("no /dev/sev-guest")
	}
	f.gotReportData = rd
	return []byte("snp-report"), nil
}

func TestCollectBindsGPUsThenSNP(t *testing.T) {
	ch := bytes.Repeat([]byte{7}, ChallengeSize)
	f := &fakeCollector{gpus: []nvgpu.Evidence{{Report: []byte("r"), CertChain: []byte("c")}}}
	ev, err := Collect(f, "example.org", ch)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(f.gotNonce, GPUNonce("example.org", ch)) {
		t.Error("GPUs not asked with GPUNonce(challenge)")
	}
	if !bytes.Equal(f.gotReportData, SNPReportData("example.org", ch, f.gpus)) {
		t.Error("SNP report_data does not commit to the collected GPU evidence")
	}
	if ev.Version != Version || len(ev.GPUs) != 1 || string(ev.SNPReport) != "snp-report" {
		t.Errorf("evidence %+v", ev)
	}
}

func TestCollectRefuses(t *testing.T) {
	ch := bytes.Repeat([]byte{7}, ChallengeSize)
	for name, tc := range map[string]struct {
		f    *fakeCollector
		ch   []byte
		want string
	}{
		"no SNP":          {&fakeCollector{gpus: []nvgpu.Evidence{{Report: []byte("r")}}, failSNP: true}, ch, "SNP report"},
		"no GPU":          {&fakeCollector{}, ch, "no GPU evidence"},
		"short challenge": {&fakeCollector{}, ch[:31], "challenge is 31 bytes"},
	} {
		if _, err := Collect(tc.f, "example.org", tc.ch); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want %q", name, err, tc.want)
		}
	}
	for _, td := range []string{"", strings.Repeat("a", 256)} {
		if _, err := Collect(&fakeCollector{}, td, ch); err == nil || !strings.Contains(err.Error(), "trust domain") {
			t.Errorf("trust domain of %d bytes: %v", len(td), err)
		}
	}
}
