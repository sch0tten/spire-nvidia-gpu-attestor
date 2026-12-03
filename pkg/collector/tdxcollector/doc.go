// Package tdxcollector gathers attestation evidence inside an Intel TDX guest (TD) for nvidia_gpu_tdx: every NVIDIA
// GPU's report and certificate chain through NVML (pkg/collector's path, unchanged) and a TDX quote through
// go-tdx-guest's client. The client uses the kernel's configfs-tsm report interface (/sys/kernel/config/tsm/report:
// Linux 6.7 or later with CONFIG_TSM_REPORTS and the TDX guest driver, configfs mounted, and a quote generation service
// on the host that the TD's GetQuote request reaches) and falls back to the /dev/tdx_guest quote ioctl that some
// vendor kernels carry. It ran in GCP TDX VMs (2026-12-02) whose kernel offers both; which one answered was not
// logged then: the agent now logs the path and the quote size at debug level (NewWithLog). Zero padding after the
// quote's signed data (those VMs returned 4,935-byte quotes in 8,000 bytes) is removed (TrimQuote); the server
// accepts zero padding and refuses anything else after the signed data (pkg/tdx).
//
// It is a package of its own so that the SEV-SNP agent does not link go-tdx-guest (whose client package points the
// process-wide google/logger at standard output in its init). Off Linux/cgo, New returns a collector whose methods
// fail with ErrUnsupported.
package tdxcollector
