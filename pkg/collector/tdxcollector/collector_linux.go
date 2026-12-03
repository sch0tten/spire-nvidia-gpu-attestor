//go:build linux && cgo

package tdxcollector

import (
	"errors"
	"fmt"

	"github.com/google/go-tdx-guest/client"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/collector"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
)

type linuxCollector struct {
	gpus  evidence.Collector
	debug func(msg string, args ...any)
}

// New returns the NVML + TDX quote collector.
func New() evidence.TDXCollector { return NewWithLog(nil) }

// NewWithLog is New with a debug logger (nil: none), which gets the quote's source (configfs-tsm or /dev/tdx_guest)
// and size at every collection.
func NewWithLog(debug func(msg string, args ...any)) evidence.TDXCollector {
	if debug == nil {
		debug = func(string, ...any) {}
	}
	return linuxCollector{gpus: collector.New(), debug: debug}
}

// GPUEvidence: the SEV-SNP collector's NVML path, unchanged.
func (c linuxCollector) GPUEvidence(nonce []byte) ([]nvgpu.Evidence, error) {
	return c.gpus.GPUEvidence(nonce)
}

// TDXQuote asks for a quote whose TD report carries reportData: through configfs-tsm where the kernel offers it,
// else through the /dev/tdx_guest ioctl (go-tdx-guest's order), and cuts zero padding after the quote (TrimQuote).
func (c linuxCollector) TDXQuote(reportData []byte) ([]byte, error) {
	if len(reportData) != 64 {
		return nil, errors.New("report_data must be 64 bytes")
	}
	var rd [64]byte
	copy(rd[:], reportData)
	var (
		q    []byte
		path string
	)
	qp, err := client.GetQuoteProvider()
	if err == nil {
		err = qp.IsSupported()
	}
	if err == nil {
		path = "configfs-tsm"
		q, err = qp.GetRawQuote(rd)
	} else {
		path = "/dev/tdx_guest"
		d, derr := client.OpenDevice()
		if derr != nil {
			return nil, fmt.Errorf("TDX quote: neither configfs-tsm (%w) nor /dev/tdx_guest (%w) is available", err, derr)
		}
		q, err = client.GetRawQuote(d, rd)
		_ = d.Close() // the quote is already read
	}
	if err != nil {
		return nil, fmt.Errorf("TDX quote (%s): %w", path, err)
	}
	q, cut := TrimQuote(q)
	c.debug("TDX quote collected", "path", path, "bytes", len(q), "zero_padding_removed", cut)
	if len(q) < evidence.TDXQuoteMinSize || len(q) > evidence.TDXQuoteMaxSize {
		return nil, fmt.Errorf("TDX quote (%s) is %d bytes (%d-%d)", path, len(q), evidence.TDXQuoteMinSize, evidence.TDXQuoteMaxSize)
	}
	return append([]byte(nil), q...), nil
}
