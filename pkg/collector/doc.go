// Package collector gathers attestation evidence: every NVIDIA GPU's confidential-computing report and attestation
// certificate chain through NVML (the path all three agents use; the TDX agent through pkg/collector/tdxcollector)
// and, inside an SEV-SNP guest, an SEV-SNP report at VMPL 0 through /dev/sev-guest.
//
// It needs Linux with cgo (go-nvml loads libnvidia-ml.so at run time) and root (or access to /dev/sev-guest and the
// NVIDIA device nodes). The GPUs must be in CC mode. The CC ready state was not needed for evidence on an H100 or on a
// Blackwell Server Edition (GCP G4): report, chain and measurements as with it set (docs/DESIGN.md §11). On other
// platforms New returns a collector whose methods fail with ErrUnsupported.
package collector
