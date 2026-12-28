package tdxagent

import (
	"testing"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/agenttest"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
)

type stapleCollector struct{ gpus []nvgpu.Evidence }

func (c stapleCollector) GPUEvidence([]byte) ([]nvgpu.Evidence, error) { return c.gpus, nil }
func (c stapleCollector) TDXQuote([]byte) ([]byte, error) {
	return make([]byte, evidence.TDXQuoteMinSize), nil
}

// The OCSP stapling of the nvidia_gpu_tdx agent: the cases the three agents share (internal/agenttest).
func TestOCSPStapling(t *testing.T) {
	agenttest.Run(t, agenttest.Suite{
		New: func(gpus []nvgpu.Evidence) agenttest.Plugin { return NewWithCollector(stapleCollector{gpus}) },
		GPUs: func(raw []byte) ([]nvgpu.Evidence, error) {
			ev, err := evidence.DecodeTDX(raw)
			if err != nil {
				return nil, err
			}
			return ev.GPUs, nil
		},
	})
}
