package gpuagent

import (
	"testing"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/agenttest"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
)

type stapleCollector struct{ gpus []nvgpu.Evidence }

func (c stapleCollector) GPUEvidence([]byte) ([]nvgpu.Evidence, error) { return c.gpus, nil }

// The OCSP stapling of the nvidia_gpu agent: the cases the three agents share (internal/agenttest).
func TestOCSPStapling(t *testing.T) {
	agenttest.Run(t, agenttest.Suite{
		New: func(gpus []nvgpu.Evidence) agenttest.Plugin { return NewWithCollector(stapleCollector{gpus}) },
		GPUs: func(raw []byte) ([]nvgpu.Evidence, error) {
			ev, err := evidence.DecodeGPUOnly(raw)
			if err != nil {
				return nil, err
			}
			return ev.GPUs, nil
		},
	})
}
