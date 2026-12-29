# Validation (v0.3.0)

**"Validated" means, in this document:** the attestors ran on real hardware (bare-metal lab servers, or Confidential
VMs rented from Google Cloud); the evidence was vendor-signed (GPU reports under NVIDIA's device identity root, SEV-SNP
reports under AMD's ARK, TDX quotes under Intel's SGX root CA with Intel's collateral) and was verified by this code
against those roots; where a row says "live", a SPIRE server running the plugin (1.16.0; in one phase of row 5 also
1.17.0) issued or refused a node identity to an agent answering its challenge on that platform; and the recordings
are committed under `testdata/fixtures/` and replayed through the production plugins by the tests on every commit
(`make ci`).

This document says where the attestors ran and what was exercised there. It makes no security claim of its own: what a
pass proves, and every known limit, is in [DESIGN.md](DESIGN.md) §1 (§11 for `nvidia_gpu`, §12 for `nvidia_gpu_tdx`).
Provenance and SHA-256 of every recording: [`testdata/fixtures/manifest.json`](../testdata/fixtures/manifest.json) and
[`testdata/fixtures/README.md`](../testdata/fixtures/README.md). All times are UTC.

## Validated on

- **AMD SEV-SNP**: EPYC 8124P (Siena), bare metal (rows 1 and 6)
- **Intel TDX**: Google Cloud Confidential VMs (rows 3 and 5)
- **NVIDIA Blackwell**: RTX PRO 6000 Blackwell, Server Edition and Max-Q Workstation Edition (rows 1, 4 and 6)
- **NVIDIA Hopper**: H100 SXM5 80GB (rows 3 and 5)

The matrix states which CPU TEE ran with which GPU; "Not validated, and why" lists the rest.

**Which code ran.** Every live run used binaries built from this repository's sources on the day:
- the SEV-SNP lab runs (2026-11-30 and 2026-12-01): pre-release code of v0.1.0;
- the Google Cloud runs of 2026-12-02 (rows 3 and 4): pre-release code of v0.2.0, before the v0.2.0 review fixes
  ([REVIEWS.md](REVIEWS.md));
- the Google Cloud run of 2026-12-28 (row 5): the code of v0.3.0. Its binaries were built with `make build-linux`
  from the sources of this release after the audit and review fixes; what changed afterwards is tests, test helpers,
  fixtures (that run's recordings), the CI script and documents;
- the SEV-SNP lab run of 2026-12-29 (row 6): the binaries the release workflow published for v0.3.0 (the
  `linux_amd64` archive; its checksums and its GitHub build provenance attestation were verified before use).

What v0.3.0 adds ran live on rows 5 and 6: the NVIDIA OCSP check on all three attestors, with Hopper and with
Blackwell cards, with one and with two GPUs, and the AMD CRL check in every `nvidia_gpu_snp` server of row 6. On
rows 1 to 4 the evidence for v0.3.0 is the replay of the earlier recordings by its own tests.

## Matrix

| # | Environment | CPU and CPU TEE, as the guest sees it | GPU, VBIOS, driver, CC mode | Attestors | Exercised | Date | Fixtures |
|---|---|---|---|---|---|---|---|
| 1 | Bare metal (lab): AMD EPYC 8124P (Siena) server, KVM/QEMU SEV-SNP guests, disk boot and measured direct boot | EPYC 8124P; SEV-SNP at VMPL 0, policy 0x30000, SNP firmware 1.58 | RTX PRO 6000 Blackwell Server Edition (VBIOS 98.02.8d.00.01) and Max-Q Workstation Edition (VBIOS 98.02.6a.00.03), each alone and both in one guest; driver 615.71.09; CC on (one test also devtools and off) | `nvidia_gpu_snp` | live: 3 GPU sets in disk-boot guests (wire format 1) and in a measured-direct-boot guest (format 2), real spire-agent and workload SVIDs, refusals, latency, SVID renewal, restarts, CC-mode test | 2026-11-30, 2026-12-01 | `e2e/`, `e2e-v2/`, `cc-mode/`, `gpu/maxq-c01`, `gpu/se-c01`, `snp/`, `refvals/` |
| 2 | Bare metal (lab): Intel Xeon w3-2423 workstation, plain KVM guest | Xeon; no CPU TEE | the Max-Q of row 1, VBIOS 98.02.6a.00.03, driver 615.71.09, CC forced on by the driver (`RmConfidentialCompute=0x1`) | none live | one GPU capture, used offline: genuine GPU evidence with no CPU-TEE evidence | 2026-11-29 | `gpu/maxq-xeon-c09` |
| 3 | Google Cloud Confidential VM, Intel TDX, `a3-highgpu-1g` (Spot, us-central1-a); 3 VMs on 2 hosts | Intel Xeon (Sapphire Rapids per Google's documentation); TDX, quote format 4, FMSPC 00806f050000, TCB UpToDate | 1x H100 SXM5 80GB (GH100), VBIOS 96.00.db.00.02; 2 cards; drivers 580.178.04 and 595.91.07; CC on, ready state not set and set | `nvidia_gpu_tdx`, `nvidia_gpu` | live: 230 probe attestations (115 per attestor), 10 real spire-agent attestations, 71 refusals, latency, 3 boots of one VM (RTMR1 change), NVIDIA verifier and dcap-qvl cross-checks | 2026-12-02 | `e2e-gcp/`, `gpu/h100-580-c01`, `gpu/h100-595-c01`, `intel/` |
| 4 | Google Cloud Confidential VM, `g4-standard-48` (Spot, us-east5-a and us-west1-a); 2 VMs | AMD EPYC 9B45 (Turin); plain AMD SEV only: no `/dev/sev-guest`, no TDX, a vTPM | 1x RTX PRO 6000 Blackwell Server Edition (GB202); 2 cards: VBIOS 98.02.c4.00.02 with driver 595.91.07, and VBIOS 98.02.af.00.0d with 595.91.07 then 620.70.10; CC on, ready state not set and set | `nvidia_gpu` | live: 72 probe attestations, 3 real spire-agent attestations, 15 refusals, latency, ready state, a driver change (first real NVDAOD report), NVIDIA verifier cross-check | 2026-12-02 | `gpu/g4-se-c01`, `gpu/g4-se-ready-c01`, `gpu/g4-se-drv595-c01`, `gpu/g4-se-drv620-c01` |
| 5 | Google Cloud Confidential VM, Intel TDX, `a3-highgpu-1g` (Spot, us-central1-a); 1 VM on a third host | as row 3: TDX, quote format 4, FMSPC 00806f050000, TCB UpToDate; another MRTD than row 3 | 1x H100 SXM5 80GB, VBIOS 96.00.db.00.02, a third card; driver 595.112.07; CC on, ready state not set | `nvidia_gpu_tdx`, `nvidia_gpu`, both with `gpu_ocsp` | live, v0.3.0 code: the three `gpu_ocsp` modes with responses stapled at attestation time, 100 probe attestations, 27 refusals, 10 real spire-agent attestations (4 of them renewals, 2 with SPIRE 1.17.0), a workload SVID through `gpu:ocsp:good`, latency with and without stapling, the key exchange of the attestation RPC | 2026-12-28 | `e2e-gcp/c595-*`, `gpu/h100-595112-c01`, `ocsp/h100-595112-c01`, `intel-2026-12-28/` |

| 6 | Bare metal (lab): the host of row 1, KVM/QEMU SEV-SNP guests, measured direct boot and disk boot | as row 1 | the two boards of row 1, each alone and both in one guest, driver 615.71.09 (measured-boot image); the Server Edition and both boards under driver 620.70.10 (disk-boot guest); CC on, ready state set | `nvidia_gpu_snp` with `amd_crl` and `gpu_ocsp` | live, v0.3.0 release binaries: `amd_crl` in every server, the three `gpu_ocsp` modes with responses stapled at attestation time, 246 probe attestations, 80 refusals, 18 real spire-agent attestations (10 of them renewals), workload SVIDs through `gpu:ocsp:good`, latency with and without stapling, a driver change on both boards | 2026-12-29 | `e2e-snp-v030/`, `gpu/se-drv620-c01`, `gpu/maxq-drv620-c01` |

"Probe attestation": `tools/attest-probe` (the agent half's collector, `pkg/collector` + `evidence.Collect`) answered
the live server's challenge and the server returned an agent ID. With `-ocsp` (rows 5 and 6) it then asks NVIDIA's responder
and staples the answers through the same package the agent plugins use. "Real spire-agent": the SPIRE agent binary
with this plugin's agent half, attesting through SPIRE's own node API.

## Row 1: bare metal, AMD EPYC 8124P (Siena), SEV-SNP guests

**Platform.** Single-socket AMD EPYC 8124P (Siena, family 0x19 model 0xA0, VCEK issued under AMD's Genoa ARK/ASK),
QEMU 10.2.1. Guests: 24 vCPU, 44 GiB, SEV-SNP at VMPL 0, policy 0x30000, `reported_tcb` 0x1c1c00000000000c; Ubuntu
kernel 7.0.0-43 (the measured-boot image: Ubuntu 26.04), NVIDIA driver 615.71.09 (open kernel modules); GPUs on
vfio-pci, CC mode on, ready state set in the guest. SPIRE server 1.16.0 (official container image) on a separate lab host, the Xeon of row 2; spire-agent 1.16.0
inside the guest.

**Boards and reference values.**
- RTX PRO 6000 Blackwell Server Edition (10de:2bb5), VBIOS 98.02.8d.00.01: NVIDIA publishes its VBIOS RIM. Against
  NVIDIA's RIMs fetched from NVIDIA's RIM service: VBIOS 19/19 blocks, driver 22/22 (`gpu:endorser:vendor`).
- RTX PRO 6000 Blackwell Max-Q Workstation Edition (10de:2bb4), VBIOS 98.02.6a.00.03: NVIDIA publishes no VBIOS RIM
  for it (the RIM service answered 404). Appraised against the owner's enrolment of the card (19 blocks in the
  format-1 run; 21, with blocks 16 and 44, in format 2) and NVIDIA's driver RIM (`gpu:endorser:owner`). NVIDIA does
  not support CC mode on this board; running it is the operator's choice (DESIGN §1).

**Runs.**
1. *Disk-boot guests, wire format 1* (2026-11-30, 19:07-20:50; fixtures `e2e/`). The launch measurement covers the
   firmware only (DESIGN §1): three guests on two disks had one measurement. Live:
   - three positives: Max-Q (owner), Server Edition (vendor), both (`gpu:count:2`, `gpu:endorsers:owner+vendor`);
     in each, a real spire-agent attested and a workload got its X.509 SVID;
   - refused: replay of a recorded answer to a new challenge (3/3), missing owner enrolment, an owner value with one
     changed hex digit, a launch measurement not on the allow-list;
   - SVID renewal re-attested about every 56 s (`agent_ttl = 2m`); an agent restart and a server restart under a
     running agent; `spire-server validate` reached the plugin's Validate RPC;
   - latency, n = 20, runs 2 s apart: median 71 ms for one GPU (Max-Q, 56 ms collecting), 72 ms (Server Edition),
     109 ms for two GPUs (88 ms collecting); a real agent from unit start to node SVID, median 300 ms (n = 10).

   The live server ran under the lab's own trust domain. v0.2.0 refuses format 1; the tests replay these recordings
   with the format-1 derivation swapped in (DESIGN §10).
2. *Measured direct boot, wire format 2* (2026-11-30, 22:20-23:06; lab trust domain). The launch measurement covers
   OVMF, kernel, initrd and the kernel command line, which carries the dm-verity root hash of the read-only root
   filesystem; `host_data` is that root hash, and an ID block is set. Live:
   - the measurement equalled the value `sev-snp-measure` 0.0.13 predicted, in each of the image's three access modes;
   - Max-Q, Server Edition and both boards attested as three launches of one image with one measurement, each with a
     workload SVID; a variant with no login at all ("sealed") attested by itself at boot;
   - refused: the image's debug variant (another measurement), the firmware-only measurement of run 1, another ID key,
     a changed owner value, the Max-Q enrolled without blocks 16 and 44 (`uncovered_blocks` default), replay of a
     format-2 answer, replay of a format-1 recording, evidence bound to another trust domain;
   - one changed byte in the root filesystem left the measurement as it was and stopped the guest at the first read
     of that block (dm-verity), before the agent ran;
   - latency, n = 20: median 71 ms for one GPU (Max-Q and Server Edition, 55 ms collecting), 140 ms for two (119 ms
     collecting); a real agent from unit start to node SVID about 211 ms (n = 10).
3. *The same image under trust domain `example.org`* (2026-12-01, 07:27-07:37; fixtures `e2e-v2/`). Max-Q, Server
   Edition and both attested, each also through a real spire-agent and a workload SVID. Refused: replay; evidence bound
   to another trust domain, at either of two servers (`example.org`, `acme.example`); the debug variant. Control: the
   same guest attested at the second server with evidence bound to that server's trust domain.
4. *GPU CC mode* (2026-12-01, 08:00-08:12; fixtures `cc-mode/`). The Max-Q in the measured-boot image, its mode switched
   with NVIDIA's gpu-admin-tools and a GPU reset. CC on: attested. Devtools: a genuine signed report, refused for its
   measurements (blocks 13, 16, 49, 50, 54; 4 attempts). CC off: no evidence (the guest driver refuses the GPU in a
   CVM), so the server got no answer. DESIGN §1 states what this does and does not show.

Standalone captures from the same host: `gpu/maxq-c01` and `gpu/se-c01` (2026-11-30, each card in an SEV-SNP guest)
and `snp/` (an SEV-SNP report with its VCEK, ASK and ARK, 2026-11-08).

## Row 2: bare metal, Intel Xeon, no CPU TEE

The Max-Q of row 1 in a plain KVM guest on an Intel Xeon w3-2423 workstation (no SEV, no TDX), GPU CC mode forced on
by the driver (`RmConfidentialCompute=0x1`), driver 615.71.09, captured 2026-11-29 after a CC off/on cycle. No SPIRE
server ran against it. It is used offline:
- it verifies as genuine NVIDIA evidence (`pkg/nvgpu` `TestMaxQVerifies`);
- its facts and selectors equal those of the same card's capture in the SEV-SNP guest, so GPU evidence carries
  nothing about its platform (`pkg/gpuattest` `TestBT_INFO_GPUEvidenceHasNoPlatformBinding`, DESIGN §1);
- `nvidia_gpu_snp` refuses it without an SNP report, and refuses it next to the SEV-SNP capture as one card presented
  twice (`internal/server` `TestGPUWithoutSNPRefused`, `TestSameGPUTwiceDenied`).

`nvidia_gpu` has not run live on a host without a CPU TEE: on rows 3 and 4 the VMs were confidential, and
`nvidia_gpu` simply does not use the CPU side.

## Row 3: Google Cloud, Intel TDX, `a3-highgpu-1g` with H100

**Platform.** `a3-highgpu-1g` Confidential VMs (Intel TDX, one H100 SXM5 80 GB each, Spot, us-central1-a), Ubuntu
24.04.5 accelerator images (`ubuntu-accelerator-2404-amd64-with-nvidia-580` and `-595`), kernel 7.0.0-1018-gcp, open
kernel modules, 200 GB boot disk. Each TD reported format-4 quotes (4,935 and 4,939 bytes, zero-padded to 8,000)
carrying the PCK chain; FMSPC 00806f050000; platform, TDX module and QE UpToDate, TCB evaluation data number 20; TD
attributes SEPT_VE_DISABLE only, XFAM 0x602e7; MROWNER non-zero and different per VM, MRCONFIGID and RTMR3 zero.
GPU CC mode on. SPIRE 1.16.0 server and agents on the same VM (this shows the mechanics; in production the server sits
outside the TD). Vendor values: NVIDIA's RIMs for each card's VBIOS and driver, VBIOS 11/11 blocks and driver 22/22 on
both cards; measurement block 10 is covered by neither RIM, so the runs used `uncovered_blocks = "report"`
(`gpu:coverage:partial`).

**VMs.**
- First run (18:25-18:45), driver 595.91.07: both attestors issued identities from live evidence, and a workload entry
  requiring the TDX measurements and a vendor-endorsed Hopper gated a dataset key. No fixtures from this VM.
- VM A (18:57-19:13), driver 580.178.04, the same host and card as the first run; phases: ready state not set, set,
  after a reboot, and a third boot (recorder only).
- VM B (19:13-19:26), driver 595.91.07, another host and card; phases: not set, set.

**Exercised, per live phase** (5 phases: VM A not set, set, reboot; VM B not set, set):
- 46 probe attestations: per attestor, 3 recorded with the server's selectors and 20 timed;
- both real spire-agents attested;
- 14 probe refusals, 7 per attestor, each with the expected reason: replay to a new challenge; evidence bound to
  another trust domain, with detailed and with terse refusals; measurement block 10 under the default
  `uncovered_blocks`; no driver RIM; the other attestor's evidence (`unexpected key "tdx_quote"`, `version 1, this
  server speaks 2`); for `nvidia_gpu` a card outside `allowed_gpu_devices`; for `nvidia_gpu_tdx` a wrong RTMR2 pin.

In total 230 probe attestations, 10 real-agent attestations and 70 refusals, plus one more refusal: after VM A's reboot,
a server pinned to the first boot's values refused it with `TDX rtmr1 … is not in allowed_rtmr1`.

**Findings on this platform.**
- *Latency.* SPIRE's default attestation rate limit (1 per second per source address) dominates back-to-back runs at
  about 925 ms each. With `ratelimit { attestation = false }`, n = 20 per cell: GPU-only median 46 ms (p95 47-51 ms,
  34 ms collecting); TDX + GPU median 86 ms (p95 88-90 ms, 72 ms collecting); the same on both cards, both drivers
  and in every phase; server-side verification about 12-14 ms.
- *Ready state.* With CC on and the ready state not set, NVML returned the report and chain and both attestors
  attested; all 64 measurement blocks were identical before and after it was set.
- *Reboots.* RTMR1 changed between VM A's first and second boot and was the same on boots 2 and 3; MRTD, RTMR0,
  RTMR2, MROWNER, the PPID and the agent ID stayed the same. The only differing measured event is the GPT
  (`EV_EFI_GPT_EVENT`): cloud-init grew the root partition to the disk during the first boot. The CCEL event logs
  replay exactly to the quoted RTMRs (checked with a lab parser, not part of this repository). Operator guidance:
  DESIGN §12.
- *Agent IDs.* `nvidia_gpu` gave the same agent ID for the same card across reboots and both drivers;
  `nvidia_gpu_tdx` one per host and card.

## Row 4: Google Cloud, `g4-standard-48` with RTX PRO 6000 Blackwell Server Edition

**Platform.** `g4-standard-48` Confidential VM, the only confidential type Google offers for G4: plain AMD SEV (guest
kernel `SEV: Status: SEV`), no `/dev/sev-guest`, no TDX, a vTPM only; `nvidia_gpu_snp` and `nvidia_gpu_tdx` cannot run
there, and the TDX collection attempt failed as expected. Ubuntu 24.04.5, kernel 7.0.0-1018-gcp, GPU CC mode on. SPIRE
1.16.0 server and agent on the VM. A third G4 VM booted the same day for the CPU record showed CPUID 0x8000001F
advertising SEV only (no SEV-ES, no SNP, no VMPLs).

**VM 1** (us-east5-a, 20:11-20:17). Card with VBIOS 98.02.c4.00.02, driver 595.91.07 from Google's image; the CPU
model was not recorded in this VM (Google documents G4 as AMD EPYC Turin only).
- NVIDIA's VBIOS RIM for this card carries a min-SVN record (field 37) that the converter of that day could not read,
  so an owner enrolment stood in for it (32/32 VBIOS blocks); NVIDIA's driver RIM: 22/22.
- Per phase (ready state not set, then set): 24 probe attestations, the real spire-agent attested, 5 refusals
  (replay, another trust domain with detailed and with terse refusals, no driver RIM, a card outside
  `allowed_gpu_devices`).
- Latency without the rate limit: median 37 ms, p95 40 ms, 30 ms collecting (n = 20 per phase).
- The evidence was identical before and 33 s after the ready state was set (`gpu/g4-se-c01`, `gpu/g4-se-ready-c01`).
- The report is in NVIDIA's legacy opaque-data layout with no field 37. Offline, with NVIDIA's real RIMs (fetched
  for the test, not kept), every block matches (VBIOS 19/19, driver 22/22) and v0.2.0 refuses the card for that
  min-SVN record alone, as NVIDIA's SDK semantics require (DESIGN §13).

**VM 2** (us-west1-a, 21:21-21:33). AMD EPYC 9B45 (Turin), Secure Boot off. Another card, VBIOS 98.02.af.00.0d.
- Driver 595.91.07 (Google's image): legacy layout, no field 37; recorded (`gpu/g4-se-drv595-c01`), not run live.
- Driver replaced in the same VM by NVIDIA's open driver 620.70.10 from NVIDIA's CUDA repository (DKMS; one lab patch
  in the nvidia-uvm self-test file for this kernel, `nvidia.ko` untouched): the report is NVDAOD 2.0 with field 37 =
  SVN 3, value type 0x87 (`gpu/g4-se-drv620-c01`). The VBIOS measurements are identical under both drivers.
- Live with 620.70.10 and NVIDIA's RIMs (VBIOS 19/19, driver 22/22): 24 probe attestations, the real spire-agent
  attested, the same 5 refusal cases refused; median 32 ms without the rate limit.

Totals for the row: 72 probe attestations, 3 real-agent attestations, 15 refusals.

## Row 5: Google Cloud, Intel TDX, H100: the revocation check of v0.3.0

**Platform.** One `a3-highgpu-1g` Confidential VM (Intel TDX, Spot, us-central1-a) for 17 minutes on 2026-12-28
(03:30-03:47): another host than row 3's (another PPID) and a third H100 SXM5 80 GB (device identity
411BD76F072D8A0922), VBIOS 96.00.db.00.02, driver 595.112.07 from Google's image
(`ubuntu-accelerator-2404-amd64-with-nvidia-595`, open kernel modules), Ubuntu 24.04.5, kernel 7.0.0-1022-gcp, GPU
CC mode on, ready state not set, first boot. Quotes of format 4 (4,935 bytes), FMSPC 00806f050000; platform, TDX
module and QE UpToDate, TCB evaluation data number 20. SPIRE server and agents on the VM, as in row 3: 1.16.0, and
1.17.0 in one phase. Vendor values: NVIDIA's RIMs for this VBIOS and driver 595.112.07 (VBIOS 11/11 blocks, driver
22/22), block 10 uncovered as in row 3 (`uncovered_blocks = "report"`); Intel's collateral fetched for the VM's
quote. The VM reached NVIDIA's responder directly.

**Exercised.**
- *The three `gpu_ocsp` modes* (12 probe attestations: both attestors, with and without stapled responses, under
  each mode). `"off"` admitted all four and emitted no `gpu:ocsp:good`. `"accept"` admitted all four, with the
  selector for stapled evidence only. `"require"` admitted stapled evidence with the selector and refused evidence
  without responses (`the evidence carries no OCSP responses and gpu_ocsp = "require" requires them`). Stapling
  changed nothing else: the agent ID and every other selector were the same (11 selectors against 10 for
  `nvidia_gpu`, 22 against 21 for `nvidia_gpu_tdx`).
- *Refusals: 27 by the server, each with the expected reason.* Under `"require"`, per attestor: one response dropped
  (`2 OCSP responses for a chain that needs 3`); two responses swapped; one byte changed in a response; genuine
  responses asked with another nonce; the genuine responses of an attestation admitted seconds earlier, on fresh
  evidence (`the response's nonce is not the one of this attestation`); that earlier evidence replayed whole, and
  evidence bound to another trust domain (both `report nonce does not match`: the responses are not reached); no
  responses. Under `"accept"`, per attestor: a changed response and old responses are refused as under `"require"`.
  Under `"off"`, evidence with a changed response was admitted: the responses are not read. As in row 3, with
  stapling on: the other attestor's evidence, block 10 under the default `uncovered_blocks`, a wrong RTMR2 pin.
- *The agent side fails closed.* With the responder unreachable (`gpu_ocsp_url` at a closed port) the probe (both
  attestors) and a real spire-agent sent no evidence; the error names the certificate.
- *Real spire-agents* (the agent plugins with `gpu_ocsp = true`, the server with `"require"`). Both attestors
  attested and `spire-server agent show` listed `gpu:ocsp:good`. An agent without `gpu_ocsp` was refused. A
  workload got its X.509 SVID through a node entry whose only selector is `nvidia_gpu_tdx:gpu:ocsp:good`. With
  `agent_ttl = "2m"` both agents re-attested twice, about every 60 s, each time with fresh evidence and fresh
  responses. With SPIRE 1.17.0 server and agents (plugins built against plugin SDK v1.16.0) both attested again.
  10 real-agent attestations in all.
- *The operator's tool in the VM.* `nvgpu-ocsp check` asked the responder for the card's chain five times (252 to
  268 ms for the three exchanges; fixture `ocsp/h100-595112-c01`); `nvgpu-ocsp verify` accepted the saved responses
  and the stapled evidence of both attestors, and refused that evidence for another challenge.

In total 100 probe attestations admitted (80 of them timed), 27 refused by the server, 10 real-agent attestations.

**Findings on this platform.**
- *Latency* (n = 20 per cell, rate limit off as in row 3). Without stapling: GPU-only median 46 ms, TDX + GPU 84 ms
  (row 3: 46 and 86). With stapling: 323 ms (p95 349, maximum 358) and 349 ms (p95 382, maximum 407). The three
  exchanges with NVIDIA's responder, one after another, took 244 to 318 ms (medians 268 and 259 ms) and account for
  the difference.
- *The responses.* Every response stated `good`, was valid for 24 hours from the time it was produced and was signed by
  the delegated responder of the certificate's issuing CA (`NVIDIA OCSP Responder L3 GH100 ICA1 Identity`,
  `NVIDIA OCSP Responder L2 GH100 Identity`, `NVIDIA OCSP Responder L1-A 02`).
- *The attestation RPC in transit.* The probe records the TLS version and key exchange group it negotiated with the
  SPIRE server. With SPIRE 1.16.0 defaults: TLS 1.3 with the hybrid post-quantum group X25519MLKEM768 in every
  attestation; a client offering classical groups only was admitted over P-384. With SPIRE's experimental
  `require_pq_kem = true`, on 1.16.0 and on 1.17.0: both attestors attested over X25519MLKEM768, real 1.17.0 agents
  included, and the classical-only client was refused in the TLS handshake. This is SPIRE's and Go's doing, not the
  plugins'; what it does and does not give is in DESIGN §15.
- *Driver 595.112.07 reports NVDAOD.* The card's report is in NVIDIA's NVDAOD 2.0 opaque-data layout with field 37
  as a min-SVN field (SVN 4): the first Hopper report of that layout seen here. The H100s of row 3 reported the
  legacy layout under 580.178.04 and 595.91.07 (`gpu/h100-595112-c01`; `pkg/nvgpu`
  `TestH100DriverDecidesTheOpaqueLayout`; DESIGN §13).
- *Measurements under the new driver.* Against the cards of row 3 one more measurement block differs: block 35,
  which is equal under 580.178.04 and 595.91.07. NVIDIA's RIMs for the new driver cover it. A server that holds
  only the earlier drivers' values refuses the node and names the driver RIM it lacks (`internal/gpuserver`
  `TestV030EarlierReferenceValuesDoNotAdmitTheNewDriver`).
- *MRTD.* Not the value the three VMs of row 3 had in common, 26 days earlier, on the same machine type, zone and
  image family; the cause was not determined (DESIGN §12). RTMR0-2 differ as well, as expected for another image
  build.

**Not exercised on this row.** A reboot, the ready state set, and the cross-checks against independent verifiers
(row 3 has those); two GPUs; a certificate NVIDIA revoked.

## Row 6: bare metal, SEV-SNP with the Blackwell boards: the v0.3.0 release binaries

**Platform.** The host and the two boards of row 1, for 45 minutes on 2026-12-29 (22:08-22:53); the same VCEK, ASK
and ARK as in row 1. Guests of 16 GiB, SEV-SNP at VMPL 0, policy 0x30000; GPUs on vfio-pci, CC mode on (switched with
NVIDIA's gpu-admin-tools, with no host reboot between the switch and the attestations), ready state set in the guest,
the Server Edition capped at 300 W. SPIRE server 1.16.0 (official container image) with the released
`nvidia-gpu-snp-server` on a separate lab host, as two servers of trust domains `example.org` and `acme.example`;
the released `nvidia-gpu-snp-agent`, `attest-probe` and CLIs in the guests, with spire-agent 1.16.0.
- *Measured-boot guest*: the image recipe of row 1 run 2 (kernel 7.0.0-43, driver 615.71.09, 24 vCPU), rebuilt with
  the release binaries in it. Each launch had the launch measurement predicted when the image was built; the servers
  pinned it together with `host_data` and the ID key digest.
- *Disk-boot guest*, for the driver change: Ubuntu 26.04.1, kernel 7.0.0-56, NVIDIA driver 620.70.10 (open kernel
  modules, Ubuntu's packages). Its launch measurement covers the firmware only (DESIGN §1); the servers pinned that
  measurement and nothing else.

Reference values: NVIDIA's RIMs for the Server Edition's VBIOS and for the drivers 615.71.09 and 620.70.10, fetched
with the release's `nvgpu-refvals fetch`; for the Max-Q, the owner's enrolment (21 blocks, as in row 1).

**Exercised, per GPU set.** Five sets: the Server Edition, the Max-Q and both boards in the measured-boot guest; the
Server Edition and both boards in the disk-boot guest under driver 620.70.10.
- *`amd_crl`.* Every server ran with AMD's Genoa list, fetched that day with `snp-crl fetch -product siena` (one
  revoked certificate on it, not the ASK). In the measured-boot guest, per set: a server without the list admitted
  the guest, a server given Milan's list did not start (`CRL issuer "CN=ARK-Milan,…" is not the ARK
  "CN=ARK-Genoa,…"`), and the server with the Genoa list admitted the guest again.
- *The three `gpu_ocsp` modes* (6 probe attestations per set, with and without stapled responses). `"off"` and
  `"accept"` admitted both; `"require"` admitted stapled evidence and refused evidence without responses. The
  selector `gpu:ocsp:good` appeared for stapled evidence under `"accept"` and `"require"` only, and stapling changed
  nothing else: the agent ID and every other selector were the same (17 selectors against 16 for one board and 21
  against 20 for two in the measured-boot guest; 12 against 11 and 16 against 15 in the disk-boot guest).
- *Refusals: 80 by the server, 79 of them with the expected reason and one in a control (below).* Under `"require"`: one response dropped (`2 OCSP
  responses for a chain that needs 3`); two responses swapped; one byte changed in a response; genuine responses
  asked with another nonce; the responses of an attestation admitted seconds earlier, on fresh evidence (`the
  response's nonce is not the one of this attestation`); that earlier evidence replayed whole and evidence bound to
  another trust domain, at either server (`report nonce does not match`); no responses; with two boards, responses
  for one board only. Under `"accept"`: a changed response and old responses, refused as under `"require"`. Under
  `"off"`, evidence with a changed response was admitted: the responses are not read. Policy: a launch measurement
  not on the allow-list; a terse refusal (`detailed_refusals` off: the reason is in the server log only); for the
  sets with the Max-Q, no owner enrolment and an owner value with one changed hex digit. Control: the same guest
  attested at the second server with evidence bound to that server's trust domain; in the Server Edition's
  620.70.10 set that server had not been given NVIDIA's value for the new driver and refused the guest for it, and
  the control passed in the two-board set.
- *The agent side fails closed.* With the responder unreachable (`gpu_ocsp_url` at a closed port) the probe and a
  real spire-agent sent no evidence; the error names the certificate.
- *Real spire-agents.* The agent in the measured-boot image attested at boot in each of its three launches and a
  workload got its X.509 SVID. In every set, an agent with `gpu_ocsp = true` attested at a server with `"require"`
  and `spire-server agent show` listed `gpu:ocsp:good`; an agent without `gpu_ocsp` was refused; a workload got its
  SVID through a node entry that requires `gpu:ocsp:good`; with `agent_ttl = "2m"` the agent re-attested twice,
  about every 60 s, each time with fresh evidence and fresh responses. 18 real-agent attestations in all.
- *The operator's tools in the guest.* `nvgpu-ocsp check` asked the responder for each card's chain, 95 times in
  all (354 to 475 ms for the three exchanges); `nvgpu-ocsp verify` accepted the saved responses and the stapled evidence, and refused
  that evidence for another challenge.

In total 246 probe attestations admitted (200 of them timed), 80 refused by the server, 18 real-agent attestations.

**Findings on this platform.**
- *Latency* (n = 20 per cell, rate limit off, the server on another host of the same network; host governor
  `performance`, guest vCPUs not pinned, another guest running on the host):

  | GPU set | Without stapling: median (p95) | With stapling: median (p95) | Of which NVIDIA's responder: median (range) |
  |---|---|---|---|
  | Server Edition, 615.71.09 | 94 ms (106) | 467 ms (478) | 345 ms (324-363) |
  | Max-Q, 615.71.09 | 94 ms (105) | 469 ms (499) | 344 ms (327-372) |
  | both, 615.71.09 | 142 ms (240) | 657 ms (753) | 459 ms (410-487) |
  | Server Edition, 620.70.10 | 86 ms (98) | 488 ms (534) | 372 ms (341-420) |
  | both, 620.70.10 | 126 ms (136) | 625 ms (679) | 436 ms (406-474) |

  One board costs three exchanges with the responder, two boards six; they account for the difference.
- *The responses.* Every response stated `good`, was valid for 24 hours from the time it was produced and was signed
  by the delegated responder of the certificate's issuing CA (`NVIDIA OCSP Responder L3 GB202 ICA 00000`, `NVIDIA
  OCSP Responder L2 GB20X Identity`, `NVIDIA OCSP Responder L1-A 02`).
- *Driver 620.70.10 on the lab boards.* Both boards report NVIDIA's NVDAOD 2.0 opaque-data layout with field 37 as
  a min-SVN field (SVN 3 on the Server Edition, 2 on the Max-Q); under 615.71.09 the same cards report the legacy
  layout. The VBIOS blocks keep their
  digests. A server that holds NVIDIA's values for 615.71.09 only refuses the node and names the driver value it
  lacks; with NVIDIA's RIM for 620.70.10 the Server Edition attests with full coverage.
- *An owner enrolment follows the driver.* On the Max-Q, the 19 VBIOS blocks and block 16 keep their digests under
  620.70.10 and block 44 changes. NVIDIA's driver RIM does not name block 44, so the owner's enrolment covers it:
  the server holding the enrolment made under 615.71.09 refused the two-board guest (`measurement mismatch in blocks
  [44]`; no probe of that run was admitted, and its 65 refusals are not in the totals above), and admitted it with
  an enrolment made from a capture under the new driver (`nvgpu-refvals enroll -rv`). Operator guidance: OPERATIONS.
- *The list file.* `snp-crl fetch` writes the list with mode 0600. A SPIRE server that runs as another user, as the
  container of this run did, cannot read it and does not start; the error names the file (OPERATIONS).
- *The attestation RPC in transit.* TLS 1.3 with X25519MLKEM768 in every attestation, as in row 5 (SPIRE 1.16.0
  defaults).

**Not exercised on this row.** The Max-Q alone under 620.70.10; the image's sealed and debug variants and the
CC-mode test (row 1 has those); the cross-checks against independent verifiers; a certificate that NVIDIA or AMD
revoked.

## Cross-checks against independent verifiers

| What | Verifier | Result | Where it differs from this plugin |
|---|---|---|---|
| H100 GPU evidence, VM A (580.178.04) and VM B (595.91.07), on the live GPU | NVIDIA's `nv-local-gpu-verifier` 2.7.3 (NVIDIA's Python verifier; deprecated, end of support 2026-09-15, succeeded by NVIDIA's C++ attestation SDK) | "GPU Attestation is Successful" on both: chain, nonce, report signature, VBIOS and driver RIMs, "runtime measurements are matching with the golden measurements" | Measurement block 10, covered by neither RIM: the verifier passes without it; this plugin refuses it by default (`uncovered_blocks = "refuse"`) unless reported or covered by an owner supplement (DESIGN §4). The verifier also checks certificate revocation (OCSP); so does this plugin since v0.3.0 where `gpu_ocsp` is set (DESIGN §14.2; live on rows 5 and 6, where NVIDIA's verifier was not run). |
| G4 VM 1 GPU evidence (VBIOS 98.02.c4.00.02, 595.91.07), on the live GPU | `nv-local-gpu-verifier` 2.7.3 | Driver RIM verified; "GPU Attestation failed": it could not use the VBIOS RIM, whose min-SVN record has no hash | Same RIM, same day: this plugin's converter failed on it too. v0.2.0 reads the record and refuses the card for it (row 4). Not run on G4 VM 2. |
| TDX quotes of VM A boot 1, VM A boot 2 and VM B boot 1 (recorder quotes of the same boots as the fixtures) | Phala's `dcap-qvl` 0.7.1, a Rust implementation of Intel's quote verification sharing no code with go-tdx-guest; collateral from Phala's PCCS mirror | `UpToDate`, "Quote verified" for all three | None: MRTD, RTMR0-3, MROWNER, MRSEAM and report_data equal this plugin's verifier output. |
| SEV-SNP report `snp/` (2026-11-08) | `snpguest` 0.11.0, with the VCEK/ASK/ARK fetched from AMD's KDS that day | chain, signature, TCB and CRL verified | `snpguest` checks AMD's CRL; so does this plugin since v0.3.0 where `amd_crl` is set (DESIGN §14.1; live on row 6, where `snpguest` was not run). go-sev-guest v0.15.0 itself cannot verify Siena reports; this plugin works around it (DESIGN §5, `TestUpstreamGoSevGuestRejectsSiena`). |
| Measured-boot launch measurement (row 1, run 2) | `sev-snp-measure` 0.0.13 over OVMF, kernel, initrd, command line, 24 vCPUs | prediction equals the live measurement in all three access modes | None. |
| Min-SVN semantics | NVIDIA's attestation SDK (github.com/NVIDIA/attestation-sdk, commit 14ac893 of 2026-12-01) | **From code reading only**: the SDK was not run on any capture. Its rules are reimplemented in Go (DESIGN §13). | Stricter than the SDK where the SDK is lenient (DESIGN §13). |
| Server Edition reference values (row 1) | NVIDIA's RIM service, opt-in test `NVGPU_FETCH_RIMS=1` (2026-11-30) | VBIOS 19/19 and driver 22/22 blocks match; the offline synthetic values agree with NVIDIA's on every VBIOS block | None. |

## Versions

| Component | Version |
|---|---|
| SPIRE server and agent (every live run) | 1.16.0; row 5 also 1.17.0 (server and agents, one phase) |
| The attestor binaries of row 6 | the published v0.3.0 release (`linux_amd64`), built by the release workflow |
| `github.com/spiffe/spire-plugin-sdk` | v1.16.0 |
| Go | `go 1.27.3`, `toolchain go1.27.5` in `go.mod`; CI and `make build-linux` in `golang:1.27.5` (the binaries of row 5). At the time of rows 1 to 4 both used `golang:1.27.4`; the first lab run (2026-11-30, row 1 run 1) used binaries built with go1.27.3 |
| `github.com/google/go-sev-guest` | v0.15.0, with the Siena/Bergamo workaround (DESIGN §5; upstream issues #184, #192) |
| `github.com/google/go-tdx-guest` | v0.3.2-0.20261126170015-6df265d7c30a: an untagged main commit of 2026-11-26, pinned because the latest tag (v0.3.1) lacks what the plugin uses (`go.mod`, DESIGN §12) |
| `github.com/google/go-configfs-tsm` | v0.3.2 (indirect) |
| `github.com/NVIDIA/go-nvml` | v0.13.4-1 |
| CI tools | golangci-lint v2.15.0, govulncheck v1.10.0 |

NVIDIA drivers and firmware seen per GPU, with the opaque-data layout each report used (`nvgpu-inspect`):

| GPU | VBIOS | Driver | Layout | Where | NVIDIA's RIMs |
|---|---|---|---|---|---|
| RTX PRO 6000 Blackwell Server Edition (lab) | 98.02.8d.00.01 | 615.71.09 | legacy, version 1 | rows 1, 6 | VBIOS 19/19, driver 22/22 |
| the same card | 98.02.8d.00.01 | 620.70.10 | NVDAOD 2.0 (field 37 = SVN 3) | row 6 | full coverage with NVIDIA's VBIOS RIM and its driver RIM for 620.70.10 |
| RTX PRO 6000 Blackwell Max-Q Workstation Edition (lab) | 98.02.6a.00.03 | 615.71.09 | legacy, version 1 | rows 1, 2, 6 | no VBIOS RIM (owner values); driver RIM published |
| the same card | 98.02.6a.00.03 | 620.70.10 | NVDAOD 2.0 (field 37 = SVN 2) | row 6 | no VBIOS RIM (owner values, block 44 enrolled again); driver RIM published |
| H100 SXM5 80GB, card 1 | 96.00.db.00.02 | 580.178.04; 595.91.07 (first run, no fixture) | legacy, version 1 | row 3 | VBIOS 11/11, driver 22/22; block 10 uncovered |
| H100 SXM5 80GB, card 2 | 96.00.db.00.02 | 595.91.07 | legacy, version 1 | row 3 | VBIOS 11/11, driver 22/22; block 10 uncovered |
| H100 SXM5 80GB, card 3 | 96.00.db.00.02 | 595.112.07 | NVDAOD 2.0 (field 37 = SVN 4) | row 5 | VBIOS 11/11, driver 22/22 (no min-SVN record); block 10 uncovered |
| RTX PRO 6000 Blackwell Server Edition, GCP card 1 | 98.02.c4.00.02 | 595.91.07 | legacy, version 1, no field 37 | row 4 | VBIOS RIM has a min-SVN record for field 37: refused under it; driver 22/22 |
| RTX PRO 6000 Blackwell Server Edition, GCP card 2 | 98.02.af.00.0d | 595.91.07, then 620.70.10 | legacy, then NVDAOD 2.0 (field 37 = SVN 3) | row 4 | VBIOS 19/19 (no min-SVN record), driver 22/22 under 620.70.10 |

## Not validated, and why

- **SEV-SNP with a Blackwell GPU in a public cloud.** None of Google Cloud, Azure or AWS offers it as of 2026-12-02.
  Google's confidential G4 is plain SEV, and its documentation lists SEV-SNP on N2D (AMD Milan) only. On 2026-12-02
  the Compute API refused `SEV_SNP` on every G4 size and zone tried, and on CPU-only Turin (C4D) and Genoa (C3D)
  machine types too, so the GPU is not what rules it out; Google states no reason. One smaller provider, Verda,
  documents self-serve SEV-SNP and TDX confidential VMs with RTX PRO 6000 and B200 GPUs (read from its documentation
  on 2026-12-02; the VMPL its SEV-SNP guests run at is not stated, and nothing was run there). The SNP + Blackwell path
  has run on the lab's bare metal only (rows 1 and 6).
- **`nvidia_gpu_snp` on CPUs other than the EPYC 8124P.** `amd_product` accepts Milan, Genoa, Bergamo and Turin, but no
  report from them has been through the plugin. A Google N2D (Milan) SEV-SNP guest booted on 2026-12-02 returned a
  report at VMPL 0 (the shape this plugin requests), but N2D has no GPU and the plugin was not run there.
- **Hopper with SEV-SNP.** No such platform was available: the lab has no Hopper, and Azure's H100 VMs do not fit
  (next item).
- **Azure confidential GPU VMs.** The guest runs behind Microsoft's paravisor, which holds VMPL 0; `nvidia_gpu_snp`
  requires a report requested at VMPL 0 (DESIGN §1), which such a guest cannot produce. From the providers'
  documentation; not tried.
- **AWS.** AWS offers SEV-SNP on Milan instance types only (m6a, c6a, r6a), none with a GPU: no confidential GPU to test.
- **TDX with a Blackwell GPU, and TDX outside Google Cloud.** No such machine was available. TDX has been seen on one
  cloud, one platform family (FMSPC 00806f050000), Google's TDVF and Ubuntu's boot chain (DESIGN §12).
- **Multi-GPU in the cloud.** Every cloud run had one GPU. Two GPUs in one guest ran only in the lab (rows 1 and 6), and NVIDIA's
  multi-GPU and protected-PCIe CC modes were not tested.
- **Confidential Containers / Kata pods.** Not run: every agent ran directly in a VM.
- **Which driver first emits NVDAOD.** Legacy reports were seen with 580.178.04, 595.91.07 and 615.71.09, NVDAOD 2.0
  with 595.112.07 (H100, row 5) and 620.70.10 (Blackwell, rows 4 and 6); no driver in between (for example
  615.71.10, which has a Blackwell driver RIM) was tried. Three cards were seen under both layouts: the second G4
  card and the two lab boards. The first G4 card was not seen with 620.70.10: Spot gives whatever card it gives.
- **`amd_crl` on a CPU other than the EPYC 8124P, live.** Row 6 ran AMD's Genoa list with the Siena chain. The path
  for Milan, Genoa and Turin is tested with go-sev-guest's recorded Milan attestation (DESIGN §14.1).
- **A certificate that NVIDIA or AMD revoked, live.** NVIDIA's responder stated `good` for every certificate asked
  about; AMD's Genoa list names one earlier ASK, which the tests use. Revoked, unknown and expired OCSP answers come
  from the synthetic PKI of the tests.
- **The responder as a dependency over time.** One VM sent NVIDIA's responder about 270 requests in 17 minutes
  (row 5) and the lab guests more than 1,500 in 45 minutes (row 6), and every one was answered; rate limits, outages
  and the behaviour of a fleet behind one address were not explored.
- **GPUs with CC off.** On 2026-12-02 three GPUs rented on Vast.ai (H100 SXM, RTX PRO 6000 Blackwell Server Edition,
  GeForce RTX 5090) in containers on bare-metal hosts had CC off, and NVML's attestation calls failed (NVML error 999)
  on all three, so no attestor, `nvidia_gpu` included, has evidence to check there. In the lab, CC off also gave no
  evidence (row 1, run 4).
- **Also untested** (DESIGN §1): CC off with a modified guest driver, the Server Edition in devtools mode, a relay
  attack, any GPU under load (the lab and G4 runs were attestation only).

## Planned for the next release

Subject to access to the hardware:
- **The release binaries live** on the platforms of rows 3 and 4, so the matrix names the tagged build for every
  attestor (row 6 ran the published v0.3.0 binaries of `nvidia_gpu_snp`; row 5 ran the v0.3.0 code of the other
  two).
- **SEV-SNP with RTX PRO 6000 in a public cloud**, as the gate for the next item: the report must come from VMPL 0 and
  the AMD certificate chain of the host's CPU (Turin) must verify.
- **SEV-SNP and TDX with B200, two GPUs per VM**, including which multi-GPU CC mode the platform runs.
- **Hopper with SEV-SNP** on a bare-metal host where SEV-SNP can be enabled.
- **NVIDIA's multi-GPU protected-PCIe mode** (eight GPUs and NVSwitches).
- **The agent in a Confidential Containers pod VM.**
- **SEV-SNP behind a paravisor** (Azure's confidential H100 VMs): `nvidia_gpu` as is, and the refusal by
  `nvidia_gpu_snp`; accepting a paravisor-delivered report would be a design change, decided separately.
- **A driver between 615.71.09 and 620.70.10** on the lab boards, to narrow which first emits NVDAOD.

## How to reproduce

Every row's evidence is replayed on every commit:

```
make ci               # scripts/ci.sh in golang:1.27.5, the same script as the GitHub workflow
go test -race ./...   # the tests alone
```

The tests first check every fixture against `manifest.json` (SHA-256), and fail, never skip, when one is missing or
differs. Where to look, per row:

| Row | Tests |
|---|---|
| 1 | `internal/server`: `TestE2ERecordedAttestations`, `TestE2ENegative`, `TestE2EV2*`, `TestE2EProductionRefusesFormat1`, `TestCCMode*`; `pkg/snp`; `pkg/nvgpu`; `pkg/gpuattest` |
| 2 | `pkg/nvgpu` `TestMaxQVerifies`; `pkg/gpuattest` `TestBT_INFO_GPUEvidenceHasNoPlatformBinding`; `internal/server` `TestGPUWithoutSNPRefused`, `TestSameGPUTwiceDenied` |
| 3 | `pkg/tdx` `TestReal*`; `internal/tdxserver` and `internal/gpuserver` `TestGCP*`; `pkg/nvgpu` `TestH100*`, `TestHopperChip` |
| 4 | `pkg/nvgpu` `TestG4*`; `pkg/gpuattest` `TestG4*`; `internal/gpuserver` `TestG4MinSVN` |
| 5 | `internal/tdxserver` and `internal/gpuserver` `TestV030*`; `cmd/nvgpu-ocsp` `TestVerify_LiveStapledEvidence`; `pkg/nvgpu` `TestH100DriverDecidesTheOpaqueLayout`, `TestH100NVDAODRefusals`; `pkg/nvocsp` `TestReal_*` |
| 6 | `internal/server` `TestLiveV030*` |

What a replay does not reproduce:
- *NVIDIA's reference values.* No NVIDIA RIM content is in this repository; the offline tests use synthetic vendor
  values built from the captures (`internal/testrefs`), so a selector that depends on them, such as `gpu:coverage` on
  the H100 recordings of row 3, differs from the live one, and the tests say so. The recordings of row 5 replay
  with synthetic values that leave the same block uncovered as NVIDIA's did, and those of row 6 with one synthetic
  stand-in per reference-value file the live server loaded, so every selector and the refusal text equal the live
  server's. `NVGPU_FETCH_RIMS=1 go test -run NVIDIA ./pkg/refvals` runs the vendor path against
  NVIDIA's RIM service.
- *The network.* The replay of rows 5 and 6 verifies NVIDIA's recorded responses; it does not ask the responder. `nvgpu-ocsp
  check` on a capture does (OPERATIONS).
- *Time.* The challenge and the clock are hooked to the recording; TDX quotes are checked against the committed Intel
  collateral at their recording time, so they pass in any year.
- *Wire format 1.* The `e2e/` recordings replay with the format-1 derivation; the production plugin refuses them.

To run the attestors on another platform: build with `make build-linux`, then follow [OPERATIONS.md](OPERATIONS.md) (configuration,
reference values with `nvgpu-refvals`, `nvgpu-inspect` on a capture, `tdx-collateral` for Intel's collateral) and
DESIGN §1 "Shown live" (an SEV-SNP guest whose measurement names its image), §11 (GPU-only) and §12 (pinning a TD's
RTMRs). `tools/attest-probe` records a live attestation in the same layout as the fixtures here.
