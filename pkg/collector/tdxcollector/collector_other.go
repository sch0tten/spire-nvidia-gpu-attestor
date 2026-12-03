//go:build !linux || !cgo

package tdxcollector

import (
	"errors"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
)

type unsupported struct{}

// New returns a collector that always fails: TDX evidence collection needs Linux with cgo.
func New() evidence.TDXCollector { return unsupported{} }

// NewWithLog is New (the logger is unused).
func NewWithLog(func(msg string, args ...any)) evidence.TDXCollector { return unsupported{} }

// ErrUnsupported is returned off Linux/cgo.
var ErrUnsupported = errors.New("evidence collection needs Linux with cgo (NVML) inside an Intel TDX guest")

func (unsupported) GPUEvidence([]byte) ([]nvgpu.Evidence, error) { return nil, ErrUnsupported }
func (unsupported) TDXQuote([]byte) ([]byte, error)              { return nil, ErrUnsupported }
