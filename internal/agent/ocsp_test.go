package agent

import (
	"testing"

	"github.com/google/go-sev-guest/abi"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/agenttest"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
)

type stapleCollector struct{ gpus []nvgpu.Evidence }

func (c stapleCollector) GPUEvidence([]byte) ([]nvgpu.Evidence, error) { return c.gpus, nil }
func (c stapleCollector) SNPReport([]byte) ([]byte, error)             { return make([]byte, abi.ReportSize), nil }

// The OCSP stapling of the nvidia_gpu_snp agent: the cases the three agents share (internal/agenttest).
func TestOCSPStapling(t *testing.T) {
	agenttest.Run(t, agenttest.Suite{
		New: func(gpus []nvgpu.Evidence) agenttest.Plugin { return NewWithCollector(stapleCollector{gpus}) },
		GPUs: func(raw []byte) ([]nvgpu.Evidence, error) {
			ev, err := evidence.Decode(raw)
			if err != nil {
				return nil, err
			}
			return ev.GPUs, nil
		},
	})
}
