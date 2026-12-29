# spire-nvidia-gpu-attestor

[![ci](https://github.com/sch0tten/spire-nvidia-gpu-attestor/actions/workflows/ci.yml/badge.svg)](https://github.com/sch0tten/spire-nvidia-gpu-attestor/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/sch0tten/spire-nvidia-gpu-attestor.svg)](https://pkg.go.dev/github.com/sch0tten/spire-nvidia-gpu-attestor)

SPIRE node attestors that issue a node identity only after the node's NVIDIA GPUs, and the confidential VM they run in,
prove what they run. Experimental.

## What it does

- Verifies every NVIDIA GPU's signed attestation report (Hopper, Blackwell) and checks its VBIOS and driver firmware
  against reference values the operator approved.
- Verifies the confidential VM around the GPUs: AMD SEV-SNP or Intel TDX.
- Issues the SPIRE node identity only when everything holds, with selectors that say what was verified, so workloads
  can be registered by GPU model, firmware or VM measurement.
- Checks revocation when the operator turns it on: AMD's certificate revocation list, and NVIDIA's OCSP status of
  every GPU certificate, fetched by the agent and verified offline by the server.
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

```mermaid
sequenceDiagram
    participant G as NVIDIA GPUs
    participant A as SPIRE agent and plugin<br/>(inside the confidential VM)
    participant O as NVIDIA OCSP responder<br/>(optional, since v0.3.0)
    participant S as SPIRE server and plugin
    S->>A: fresh challenge
    A->>G: report request, nonce bound to the challenge and the trust domain
    G-->>A: signed report and certificate chain of every GPU
    A->>O: status of every GPU certificate, nonce derived from the challenge
    O-->>A: signed answers
    Note over A: CPU TEE report (SEV-SNP or TDX)<br/>that commits to the GPU reports
    A->>S: evidence
    Note over S: verified offline against the AMD, Intel and NVIDIA roots,<br/>the operator's reference values and the revocation status
    S-->>A: node identity with selectors, or a refusal
```

Known limits (what the revocation checks do not cover, SNP TCB floor, binding the SVID key to the evidence, trust on
first use for owner values): [DESIGN.md §1](docs/DESIGN.md).

## Updates in this release (v0.3.0)

**Certificate revocation.** Until this release a certificate chain that verified to the vendor's root was accepted,
whatever the vendor had said about it since. v0.3.0 checks NVIDIA's OCSP status of every GPU certificate (`gpu_ocsp`)
and AMD's revocation list (`amd_crl`). Both are optional and off by default.

**How the design was chosen.** The open question was who asks the vendor for the status, and when. Three designs
were weighed for the GPU certificates:

- *The server asks NVIDIA at attestation time*, as NVIDIA's own verifiers do. Set aside: every SPIRE server would
  need a route to NVIDIA.
- *The statuses are fetched ahead of time.* Set aside: a stored status can be a day old.
- *The agent asks and staples the signed answers to its evidence; the server verifies them offline.* Implemented.

The agent does not have to be trusted for this. Each answer carries NVIDIA's signature and a nonce derived from the
server's challenge, so the agent can neither make one up nor reuse an old one. AMD's list is the same for every node
and valid for weeks, so the operator fetches it into a file, as with Intel's collateral. The options and what the
choice costs: [DESIGN.md §14.3](docs/DESIGN.md#143-the-designs-considered).

**Measured on real hardware.** On a Google Cloud Intel TDX VM with an H100, with SPIRE 1.16.0 and 1.17.0: 100
attestations admitted and 27 refused, each for the expected reason, and real SPIRE agents through two renewals. The
check adds about 270 ms to an attestation (median 46 to 323 ms GPU-only, 84 to 349 ms with TDX).

**Audited.** An audit of v0.2.0 and a review of the new code, both AI-assisted, produced 16 findings, all fixed; two
of medium severity affect v0.2.0 servers ([REVIEWS.md](docs/REVIEWS.md)).

**In transit.** Evidence travels inside SPIRE's node attestation call (TLS, server authenticated); from the node
identity on, SPIRE uses mutual TLS. The call negotiated the hybrid post-quantum key exchange X25519MLKEM768, and the
attestors run unchanged when SPIRE requires it. The vendors' signatures on the evidence are classical
([DESIGN.md §15](docs/DESIGN.md#15-the-attestation-in-transit-and-post-quantum-cryptography)).

Full notes: [v0.3.0 release notes](.github/release-notes/v0.3.0.md) · [CHANGELOG.md](CHANGELOG.md).

## Validated on

- **AMD SEV-SNP**: bare-metal AMD EPYC
- **Intel TDX**: Google Cloud Confidential VMs
- **NVIDIA Blackwell**: RTX PRO 6000 Blackwell, Server Edition and Max-Q
- **NVIDIA Hopper**: H100

The combinations that ran, and what is not validated yet: [VALIDATION.md](docs/VALIDATION.md).

## Install

Linux archives (amd64, arm64) with checksums and signed build provenance:

```
gh release download v0.3.0 -R sch0tten/spire-nvidia-gpu-attestor -p '*linux_amd64.tar.gz'
gh attestation verify spire-nvidia-gpu-attestor_v0.3.0_linux_amd64.tar.gz -R sch0tten/spire-nvidia-gpu-attestor
```

Or with Go 1.27 (the agents need Linux and cgo; servers and CLIs build anywhere):

```
go install github.com/sch0tten/spire-nvidia-gpu-attestor/cmd/...@v0.3.0
```

Then configure the server and agent: [OPERATIONS.md](docs/OPERATIONS.md).

## Documentation

| | |
|---|---|
| [OPERATIONS.md](docs/OPERATIONS.md) | reference values, configuration, revocation, selectors, building |
| [DESIGN.md](docs/DESIGN.md) | design, security model and every known limit |
| [VALIDATION.md](docs/VALIDATION.md) | where each attestor ran, what was exercised, what comes next |
| [TESTING.md](docs/TESTING.md) | what the test suite covers and how to extend it |
| [REVIEWS.md](docs/REVIEWS.md) | the reviews before each release and what they changed |
| [CHANGELOG.md](CHANGELOG.md) · [SECURITY.md](SECURITY.md) | changes per release; reporting a vulnerability |

## Where the project is going

I follow the two projects closest to this one: [SPIRE](https://github.com/spiffe/spire), its host (the plugins are
built on SPIRE's plugin SDK and run with 1.16.0 and 1.17.0), and
[Trustee](https://github.com/confidential-containers/trustee), the attestation and secret-delivery services of CNCF
Confidential Containers.

I have been getting much more familiar with Rego and [Open Policy Agent](https://www.openpolicyagent.org/) through
the Trustee project, where I am discussing an RFC on how evidence claims are exposed to appraisal policies with the
current maintainers ([trustee#1781](https://github.com/confidential-containers/trustee/issues/1781)). A likely next
step is to add that capability here. I am still checking whether it would be useful, and in what form: maybe this
plugin can be seen as a credible verifier, in Trustee's sense of the word. There is still a lot to cover, but if it
might be useful, I am happy to prioritise it. An issue is the place to say so.

Also on my list, from the known limits in [DESIGN.md §1](docs/DESIGN.md): verifying the signature of NVIDIA's
reference files and a minimum TCB for SEV-SNP. The live runs I still owe are in [VALIDATION.md](docs/VALIDATION.md).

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
