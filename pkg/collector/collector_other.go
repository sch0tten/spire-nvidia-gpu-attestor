//go:build !linux || !cgo

package collector

import (
	"errors"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
)

type unsupportedCollector struct{}

// New returns a collector that always fails: evidence collection needs Linux with cgo.
func New() evidence.Collector { return unsupportedCollector{} }

// ErrUnsupported is returned off Linux/cgo.
var ErrUnsupported = errors.New("evidence collection needs Linux with cgo (NVML for the GPUs; /dev/sev-guest too for nvidia_gpu_snp)")

func (unsupportedCollector) GPUEvidence([]byte) ([]nvgpu.Evidence, error) { return nil, ErrUnsupported }
func (unsupportedCollector) SNPReport([]byte) ([]byte, error)             { return nil, ErrUnsupported }
