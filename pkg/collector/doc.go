// Package collector gathers attestation evidence inside an SEV-SNP guest: every NVIDIA GPU's confidential-computing
// report and attestation certificate chain through NVML, and an SEV-SNP report at VMPL 0 through /dev/sev-guest.
//
// It needs Linux with cgo (go-nvml loads libnvidia-ml.so at run time) and root (or access to /dev/sev-guest and the
// NVIDIA device nodes). The GPUs must be in CC mode with the ready state set. On other platforms New returns a
// collector whose methods fail with ErrUnsupported.
package collector
