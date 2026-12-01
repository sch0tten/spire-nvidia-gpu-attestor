# spire-nvidia-gpu-attestor

A SPIRE node attestor for AMD SEV-SNP confidential VMs with NVIDIA GPUs. Experimental.

A node gets its identity only when the SNP report verifies and every GPU in the VM proves, with NVIDIA's device keys, that its firmware matches the reference values you approved. The selectors carry what was verified, so registration entries can tell nodes apart by their GPUs too, not only by the CPU side.

I built it because SPIRE has no GPU node attestor, and a SPIRE maintainer suggested an out-of-tree plugin over a built-in one. It runs on hardware I own, and the tests replay real evidence from it, so the server half can be tested without a GPU.

## How it works

The agent half runs inside the VM. The server sends a challenge, the agent answers with the SNP report and every GPU's attestation report, all bound to that challenge and to the trust domain. The server half checks:

- the SNP report against AMD's roots (VCEK, ASK, ARK), VMPL 0, no debug, the launch measurement on your allow-list
- each GPU's report against NVIDIA's device root, fresh for this challenge
- each GPU's VBIOS and driver measurements against your reference values, block by block

Then it returns selectors like `snp:measurement:<hex>`, `gpu:count:2`, `gpu:endorsers:vendor` or `gpu:vbios_rim:<id>`.

The plugin only verifies evidence. It doesn't enable confidential computing on any device, change device settings or bypass a vendor check.

## What a pass proves, and what it doesn't

The GPU report says nothing about the machine the GPU is in. What ties the GPUs to this VM is the guest software that collects and binds the evidence, so the launch measurement has to identify that software. With plain OVMF it covers the firmware only, and any disk booted with it would pass. Use measured direct boot: kernel, initrd and command line in the measurement, and a dm-verity root hash on the command line. That is the only way the measurement names the image. `host_data` and an ID block don't: the host supplies both at launch. An ID block pinned to your key shows that you signed that measurement, nothing more.

I ran it that way: the live measurement matched the value computed before boot, a changed byte in the root disk stopped the guest before the agent ran, and the old firmware-only measurement was refused.

Not covered today: revocation (no OCSP, no AMD CRL), a TCB floor, binding the SVID key to the evidence. Owner reference values are trust on first use. The details are in [docs/DESIGN.md](docs/DESIGN.md) §1.

Before this release the code went through two independent reviews. What they found and what changed is in [docs/REVIEWS.md](docs/REVIEWS.md).

## Tested on

- RTX PRO 6000 Blackwell Server Edition (VBIOS and driver against NVIDIA's RIMs)
- a second RTX PRO 6000 Blackwell board with no published VBIOS RIM (owner reference values)
- both boards in one VM
- EPYC 8124P (Siena), SPIRE 1.16.0

Blackwell only so far. The Hopper path is in the code but I haven't run it.

## Reference values

- **Vendor values** come from NVIDIA's RIM service, fetched by you. The plugin doesn't ship them:
  `nvgpu-refvals fetch <RIM id>... > vendor.json` (`nvgpu-inspect` prints the RIM ids of a capture).
- **Owner values** are your own measurements of your own card, for a VBIOS NVIDIA publishes no RIM for:
  `nvgpu-refvals enroll -blocks <indexes> -rv vendor.json <capture dir> > owner.json`.
  Measured blocks that no value covers are refused by default.

Running a board NVIDIA doesn't support for confidential computing is your call. The plugin only reports what it verified.

## Server configuration

```hcl
NodeAttestor "nvidia_gpu_snp" {
  plugin_cmd      = "/opt/spire/plugins/nvidia-gpu-snp-server"
  plugin_checksum = "<sha256 of the binary>"
  plugin_data {
    reference_values = ["/etc/spire/nvgpu/vendor.json", "/etc/spire/nvgpu/owner.json"]
    vcek_path   = "/etc/spire/amd/vcek.pem"
    ask_path    = "/etc/spire/amd/ask.pem"
    ark_path    = "/etc/spire/amd/ark.pem"
    amd_product = "siena"                              # milan | genoa | siena | bergamo | turin
    allowed_snp_measurements = ["<launch measurement>"]  # required
    # allowed_host_data, allowed_id_key_digests, allowed_author_key_digests, allowed_family_ids, allowed_image_ids
    # uncovered_blocks  = "refuse"   # default
    # detailed_refusals = false      # default: the agent gets a reference, the reason goes to the server log
    # min_gpus = 1
  }
}
```

Agent: `NodeAttestor "nvidia_gpu_snp" { plugin_cmd = "…/nvidia-gpu-snp-agent" plugin_checksum = "…" plugin_data {} }`. It runs as root in the VM, with the GPUs in CC mode and ready.

Two guests with the same image but different boards:
```
spire-server entry create -node -spiffeID spiffe://example.org/node/se \
  -selector nvidia_gpu_snp:snp:measurement:<m> -selector nvidia_gpu_snp:snp:id_key_digest:<k> \
  -selector nvidia_gpu_snp:gpu:endorsers:vendor -selector nvidia_gpu_snp:gpu:coverage:full
spire-server entry create -node -spiffeID spiffe://example.org/node/owner-board \
  -selector nvidia_gpu_snp:snp:measurement:<m> -selector nvidia_gpu_snp:snp:id_key_digest:<k> \
  -selector nvidia_gpu_snp:gpu:endorsers:owner -selector nvidia_gpu_snp:gpu:coverage:full
```

Notes: in a container the server needs a writable `/tmp` for the plugin socket. SPIRE allows one node attestation per second per source address by default. In a measured image, keep the agent's trust bundle and server address inside the image.

## Build and test

```
go test -race ./...            # real evidence in testdata/fixtures, checked against its manifest
make ci                        # lint, vet, race tests, fuzz smoke, govulncheck, builds
make build-linux
NVGPU_FETCH_RIMS=1 go test -run NVIDIA ./pkg/refvals   # optional: the vendor path on NVIDIA's RIMs, fetched live
```

The fixtures are real evidence from my boards, including end-to-end attestations recorded against a live SPIRE server and replayed through the production plugin. No NVIDIA RIM content is included.

## Why one plugin for CPU and GPU

SPIRE allows one node attestor per agent ([spiffe/spire#632](https://github.com/spiffe/spire/issues/632)), so the GPU check can't stack on top of another attestor today. The GPU part is in its own package (`pkg/gpuattest`) with no CPU code, so it can become an add-on if SPIRE ever supports stacking.

## License

Apache 2.0.
