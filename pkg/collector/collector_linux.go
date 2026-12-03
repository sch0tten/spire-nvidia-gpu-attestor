//go:build linux && cgo

package collector

import (
	"errors"
	"fmt"

	"github.com/NVIDIA/go-nvml/pkg/nvml"
	"github.com/google/go-sev-guest/client"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
)

type linuxCollector struct{}

// New returns the NVML + /dev/sev-guest collector.
func New() evidence.Collector { return linuxCollector{} }

// GPUEvidence asks every NVML device for a CC attestation report with the given nonce and its attestation
// certificate chain (PEM, leaf first). The GPUs must be in CC mode (the ready state: see the package comment).
func (linuxCollector) GPUEvidence(nonce []byte) ([]nvgpu.Evidence, error) {
	if len(nonce) != 32 {
		return nil, errors.New("GPU nonce must be 32 bytes")
	}
	if ret := nvml.Init(); ret != nvml.SUCCESS {
		return nil, fmt.Errorf("nvml init: %v", nvml.ErrorString(ret))
	}
	defer func() { _ = nvml.Shutdown() }() // nothing to do if shutdown fails; the evidence is already collected
	n, ret := nvml.DeviceGetCount()
	if ret != nvml.SUCCESS {
		return nil, fmt.Errorf("nvml device count: %v", nvml.ErrorString(ret))
	}
	var out []nvgpu.Evidence
	for i := 0; i < n; i++ {
		d, ret := nvml.DeviceGetHandleByIndex(i)
		if ret != nvml.SUCCESS {
			return nil, fmt.Errorf("GPU %d handle: %v", i, nvml.ErrorString(ret))
		}
		var r nvml.ConfComputeGpuAttestationReport
		copy(r.Nonce[:], nonce)
		if ret := d.GetConfComputeGpuAttestationReport(&r); ret != nvml.SUCCESS {
			return nil, fmt.Errorf("GPU %d attestation report: %v", i, nvml.ErrorString(ret))
		}
		c, ret := d.GetConfComputeGpuCertificate()
		if ret != nvml.SUCCESS {
			return nil, fmt.Errorf("GPU %d certificate: %v", i, nvml.ErrorString(ret))
		}
		if int(r.AttestationReportSize) > len(r.AttestationReport) || int(c.AttestationCertChainSize) > len(c.AttestationCertChain) {
			return nil, fmt.Errorf("GPU %d: NVML sizes out of range", i)
		}
		out = append(out, nvgpu.Evidence{
			Report:    append([]byte(nil), r.AttestationReport[:r.AttestationReportSize]...),
			CertChain: append([]byte(nil), c.AttestationCertChain[:c.AttestationCertChainSize]...),
		})
	}
	return out, nil
}

// SNPReport requests an attestation report at VMPL 0 from /dev/sev-guest.
func (linuxCollector) SNPReport(reportData []byte) ([]byte, error) {
	if len(reportData) != 64 {
		return nil, errors.New("report_data must be 64 bytes")
	}
	d, err := client.OpenDevice()
	if err != nil {
		return nil, fmt.Errorf("open sev-guest: %w", err)
	}
	defer d.Close()
	var rd [64]byte
	copy(rd[:], reportData)
	// The leveled quote providers that replace this call return the report with an appended certificate table (and
	// use configfs-tsm where present): a different wire format. This direct ioctl is what the M2 live test validated;
	// moving to LeveledQuoteProvider needs that format change plus a live retest.
	return client.GetRawReportAtVmpl(d, rd, 0) //nolint:staticcheck // SA1019, see above
}
