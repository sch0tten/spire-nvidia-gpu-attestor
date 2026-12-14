# spire-nvidia-gpu-attestor

SPIRE node attestors that issue a node identity only after the node's NVIDIA GPUs, and the confidential VM they run in,
prove what they run. Experimental.

## What it does

- Verifies every NVIDIA GPU's signed attestation report (Hopper, Blackwell) and checks its VBIOS and driver firmware
  against reference values the operator approved.
- Verifies the confidential VM around the GPUs: AMD SEV-SNP or Intel TDX.
- Issues the SPIRE node identity only when everything holds, with selectors that say what was verified, so workloads
  can be registered by GPU model, firmware or VM measurement.
- Works air-gapped: the server calls no vendor service at attestation time.

SPIRE has no node attestor for GPUs in a trusted execution environment; SPIRE maintainers suggested building one as an
out-of-tree plugin, which this project is.

## Three attestors

| attestor | for |
|---|---|
| `nvidia_gpu_snp` | GPUs in an AMD SEV-SNP confidential VM |
| `nvidia_gpu_tdx` | GPUs in an Intel TDX confidential VM |
| `nvidia_gpu` | GPUs with no CPU TEE: proves which GPUs and firmware answered, not where they are |

## How it works

1. The agent runs inside the confidential VM, never on the host.
2. The server sends a fresh challenge.
3. The agent returns the CPU TEE evidence and every GPU's report, bound to that challenge and to the trust domain.
4. The server verifies them against AMD's, Intel's and NVIDIA's roots and the operator's reference values.
5. It issues the identity with selectors, or refuses.

Known limits (revocation, SNP TCB floor, binding the SVID key to the evidence, trust on first use for owner values):
[DESIGN.md §1](docs/DESIGN.md).

## Validated on

- Bare-metal AMD EPYC with SEV-SNP and RTX PRO 6000 Blackwell (Server Edition and Max-Q)
- Google Cloud Confidential VMs: Intel TDX with H100, and RTX PRO 6000 Blackwell (GPU-only)

Details, and what is not validated yet: [VALIDATION.md](docs/VALIDATION.md).

## Install

Linux archives (amd64, arm64) with checksums and signed build provenance:

```
gh release download v0.2.0 -R sch0tten/spire-nvidia-gpu-attestor -p '*linux_amd64.tar.gz'
gh attestation verify spire-nvidia-gpu-attestor_v0.2.0_linux_amd64.tar.gz -R sch0tten/spire-nvidia-gpu-attestor
```

Or with Go 1.27 (the agents need Linux and cgo; servers and CLIs build anywhere):

```
go install github.com/sch0tten/spire-nvidia-gpu-attestor/cmd/...@v0.2.0
```

Then configure the server and agent: [OPERATIONS.md](docs/OPERATIONS.md).

## Documentation

| | |
|---|---|
| [OPERATIONS.md](docs/OPERATIONS.md) | reference values, configuration, selectors, building and testing |
| [DESIGN.md](docs/DESIGN.md) | design, security model and every known limit |
| [VALIDATION.md](docs/VALIDATION.md) | where each attestor ran, what was exercised, what comes next |
| [REVIEWS.md](docs/REVIEWS.md) | the reviews before each release and what they changed |
| [CHANGELOG.md](CHANGELOG.md) · [SECURITY.md](SECURITY.md) | changes per release; reporting a vulnerability |

## Why the CPU TEE check is inside the plugin

SPIRE runs one node attestor per agent ([spiffe/spire#632](https://github.com/spiffe/spire/issues/632)), so a GPU
attestor cannot stack on an SEV-SNP or TDX attestor, while GPU workloads in confidential VMs need both proven together.
Until SPIRE settles stacking, each attestor carries its CPU TEE half; the GPU half is a separate package
(`pkg/gpuattest`) ready to become an add-on.

## Contributing

Issues and pull requests are welcome. Most wanted: Arm CCA (Realms) as a third CPU TEE, and evidence from platforms not
yet validated, such as Blackwell under TDX. Recorded evidence becomes a test fixture, so CI covers the platform without
the hardware.

## License

Apache 2.0.
