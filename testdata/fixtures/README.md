# Fixtures

Real attestation evidence, from two sources:
- the author's lab boards: NVIDIA RTX PRO 6000 Blackwell (Server Edition and Max-Q) attestation reports and
  certificate chains, AMD SEV-SNP reports from an EPYC 8124P (Siena) host with their VCEK/ASK/ARK, and the owner
  reference values used to appraise them;
- rented Google Cloud Confidential VMs (2026-12-02): Intel TDX quotes with Intel's collateral and NVIDIA H100 evidence
  from two `a3-highgpu-1g` VMs, and RTX PRO 6000 Blackwell Server Edition evidence from two `g4-standard-48` VMs; and
  a third `a3-highgpu-1g` VM (2026-12-28) for the revocation check of v0.3.0.

`manifest.json` gives each capture's provenance (board, firmware, host, date, how it was captured) and the SHA-256 of
every file; the tests verify the whole set against it before using any of it, and fail, never skip, when it is missing
or differs.

Where each set was recorded, what ran there and what was not tested: [docs/VALIDATION.md](../../docs/VALIDATION.md).

## Lab boards

End-to-end attestations recorded live against a SPIRE v1.16.0 server running this plugin (the server's challenge, the
agent half's exact answer, the agent ID issued and the server's selectors), each for the Max-Q, the Server Edition and
both boards in one guest:
- `e2e-v2/` (2026-12-01, wire format 2, trust domain `example.org`): recorded in a **measured-boot** SEV-SNP guest: kernel, initrd and command line
  are in the launch measurement, the command line carries the dm-verity root hash of the read-only root filesystem,
  `host_data` is that root hash and an ID block signed by the lab's ID key sets the ID key digest, family and image ID.
  The three launches share one measurement because they boot the same image. Replayed through the production plugin
  with only the challenge and the clock hooked. In each launch a real spire-agent also got its node SVID and a workload
  its X.509 SVID from the same server.
- `e2e/` (2026-11-30, M2, wire format 1, the binding covered the challenge only): recorded in disk-boot guests whose
  measurement covers the firmware only (two different disks, one measurement, no identity field set). The production
  plugin refuses them; the tests replay them with the format-1 derivation (docs/DESIGN.md §10). Format 1 does not bind
  the trust domain and the agent ID path is the SNP report_id, so `result.json` gives the agent ID for `example.org`,
  the domain the tests replay them under (the live server ran under the lab's own domain).
- `cc-mode/` (2026-12-01, wire format 2, `example.org`): the Max-Q in the same measured-boot image with its GPU CC mode
  on (`maxq-on-01`, attested) and in devtools mode (`maxq-devtools-01`, refused for its measurements; the server's
  reason in `refusal.txt`), recorded live minutes apart. The signed opaque data is identical; measurement blocks 13,
  16, 49, 50 and 54 differ (docs/DESIGN.md §1). With CC mode off no evidence was produced, so there is no capture.

Standalone captures: `gpu/maxq-c01`, `gpu/se-c01` (each card in an SEV-SNP guest), `gpu/maxq-xeon-c09` (the Max-Q in a
plain KVM guest on an Intel Xeon host with no CPU TEE, CC forced on), `snp/` (an SEV-SNP report with its VCEK, ASK and
ARK) and `refvals/rvps-owner-maxq.json`, the operator's own measurement of the author's Max-Q card.

## Google Cloud

Captured on 2026-12-02 with this repository's agent-half collector (`pkg/collector`, `evidence.Collect`): the live
attestations through `tools/attest-probe`, as in the lab, the standalone captures through an e2e recorder built on the
same collector. Each VM was deleted the same day.

**Intel TDX + H100** (`a3-highgpu-1g`, one H100 SXM5 80 GB each, GPU CC mode on, Ubuntu 24.04 accelerator images):
VM A with driver 580.178.04 and VM B with driver 595.91.07, same VBIOS 96.00.db.00.02, on two hosts (two PPIDs, FMSPC
00806f050000):
- `gpu/h100-580-c01`, `gpu/h100-595-c01`: one standalone GPU capture per card (report, chain, nonce), taken with the
  GPU ready state **not** set (the measurements equal those taken after it was set).
- `e2e-gcp/`: live attestations against a SPIRE v1.16.0 server running this plugin on the VM, same layout as
  `e2e-v2/`: `{a580,b595}-gpu-01` (GPU-only attestor `nvidia_gpu`), `{a580,b595}-tdx-01` (`nvidia_gpu_tdx`, first
  boot), `a580-reboot-tdx-01` (VM A's second boot, whose RTMR1 differs from the first boot's), and
  `a580-boot3-tdx-01` (a third boot, recorder output only, equal to the second). The TDX groups carry the live
  server's configuration (`server.conf`) with the MRTD and RTMR0-2 it pinned. The live server used NVIDIA's RIMs (not
  here); the tests use synthetic Hopper vendor values (`internal/testrefs`), so the `gpu:coverage` selector differs
  from the recorded one and the tests say so.
- `intel/00806f050000.json`: Intel's collateral for that platform family (TCB info, QE identity, PCK CRL, root CA
  CRL) from `tdx-collateral fetch`, Intel-signed public data, current until 2027-01-01T18:41:07Z. The tests verify
  the real quotes against it at their recording times, so they pass in any year.

**Intel TDX + H100, the v0.3.0 run** (2026-12-28, VM C: a third `a3-highgpu-1g`, another host and another card,
device identity 411BD76F072D8A0922, the same VBIOS, driver 595.112.07; servers, agents and tools built from the
v0.3.0 sources, SPIRE v1.16.0; the VM was deleted after 17 minutes):
- `gpu/h100-595112-c01`: the card's standalone capture (`attest-probe -raw`). Its report is in NVIDIA's NVDAOD 2.0
  layout with field 37 = min-SVN 4: the first Hopper NVDAOD report here (the two earlier H100 captures are legacy).
  Against the two earlier cards one more measurement block differs (block 35), so the tests build synthetic values
  for this card on their own (`internal/testrefs`, `HopperC`).
- `e2e-gcp/c595-{tdx,gpu}-ocsp-01`: live attestations whose evidence carries NVIDIA's OCSP responses, fetched at
  attestation time by the code path an agent with `gpu_ocsp = true` runs, admitted by a server with
  `gpu_ocsp = "require"`: `selectors.txt` has `gpu:ocsp:good`. `result.json` also records the TLS version and key
  exchange group of the attestation RPC.
- `e2e-gcp/c595-{tdx,gpu}-plain-01`: the same seconds earlier without responses, admitted by a server with
  `gpu_ocsp = "accept"`, without that selector.
- `e2e-gcp/c595-{tdx,gpu}-ocsp-old-01`: evidence the live server **refused**: a fresh quote and GPU report with the
  genuine responses of an earlier attestation. `result.json` holds the refusal; there is no `selectors.txt`.
- Each admitted group carries the live `server.conf`. The tests replay all six under those policies with synthetic
  values that leave block 10 uncovered, as NVIDIA's RIMs did live, and compare every selector and the refusal text
  with the live server's.
- `intel-2026-12-28/00806f050000.json`: the collateral the live server loaded (current until 2027-01-27T02:34:26Z).
- `ocsp/h100-595112-c01/`: responses for the standalone capture, fetched inside the VM (see the next section).

**SEV-SNP + the lab's Blackwell boards, the v0.3.0 release binaries** (2026-12-29: the EPYC 8124P host and the two
RTX PRO 6000 Blackwell boards of the first sections; the published v0.3.0 binaries in the guests and in a SPIRE
v1.16.0 server on a second lab host; every server with AMD's Genoa list as `amd_crl`):
- `e2e-snp-v030/{se,maxq,both}-ocsp-01`: live attestations of the measured-boot guest (image ccmb-v4, driver
  615.71.09) whose evidence carries NVIDIA's OCSP responses, fetched at attestation time, admitted by a server with
  `gpu_ocsp = "require"`: `selectors.txt` has `gpu:ocsp:good`. `{se,maxq,both}-plain-01`: the same guests without
  responses, admitted under `gpu_ocsp = "accept"`.
- `e2e-snp-v030/se-drv620-ocsp-01`, `both-drv620-{ocsp,plain}-01`: the same boards in a disk-boot guest under driver
  620.70.10 (NVDAOD 2.0 reports), the Max-Q with an owner enrolment made under that driver.
- Evidence the live server **refused** (`result.json` holds the refusal; no `selectors.txt`):
  `both-ocsp-old-01` (fresh evidence with an earlier attestation's responses), `both-ocsp-partial-01` (responses
  for one of the two boards), `both-drv620-owner615-01` (the Max-Q's enrolment made under driver 615.71.09: block
  44) and `se-drv620-norim-01` (a server without NVIDIA's value for the new driver).
- Each group carries the live `server.conf` (its bind address, a lab address, replaced by 127.0.0.1). The tests
  replay all thirteen under those policies, with the repository's copies of AMD's certificates and list (the same
  bytes the live server loaded) and one synthetic stand-in per reference-value file, and compare every agent ID,
  selector and refusal text with the live server's (`internal/server` `TestLiveV030*`).
- `gpu/se-drv620-c01`, `gpu/maxq-drv620-c01`: standalone captures of the two boards under driver 620.70.10
  (`attest-probe -raw`): the cards of `gpu/se-c01` and `gpu/maxq-c01` after a driver change.

**G4 Blackwell** (`g4-standard-48`, plain AMD SEV: no SNP report device, so only the GPU-only attestor applies; GPU
CC mode on), two VMs and two cards:
- `gpu/g4-se-c01` and `gpu/g4-se-ready-c01` (us-east5-a): an RTX PRO 6000 Blackwell Server Edition (VBIOS
  98.02.c4.00.02, driver 595.91.07, device identity 41C0812A3EF72B6F5F), captured with the ready state not set and
  again 33 s after it was set (measurements and signed opaque data identical), with each recorder challenge
  (`challenge.hex`). Its report uses the legacy opaque-data layout and has no field 37; NVIDIA's VBIOS RIM for this
  VBIOS has a min-SVN record (`FSP_UCODE_MIN_SVN`) for field 37, so NVIDIA's current semantics refuse this card with
  this driver (docs/DESIGN.md §13). The tests show that with SYNTHETIC reference values and made-up minimums only (no
  NVIDIA RIM content here).
- `gpu/g4-se-drv595-c01` and `gpu/g4-se-drv620-c01` (us-west1-a): a second card of that model (VBIOS
  98.02.af.00.0d, device identity 41699D38F518EB60AB), captured in one VM before and after a driver change: driver
  595.91.07 (legacy layout, no field 37), then NVIDIA's open driver 620.70.10: the **first real NVDAOD report** here,
  header 2.0, a value type on every field, field 37 = min-SVN 3. The VBIOS measurements are the same under both
  drivers.

## Vendor revocation data (v0.3.0)

Fetched on 2026-12-28 with this repository's CLIs from the vendors' public services, as served, for the revocation
checks of docs/DESIGN.md §14. Both are vendor-signed public data.

- `amd-crl/{milan,genoa,turin}.crl`: AMD's certificate revocation lists (`snp-crl fetch`), each signed by the product
  line's ARK, issued 2026-11-24 and current until 2027-01-09T01:00:00Z. Genoa's list names one certificate (serial
  0x020001, revoked 2022-10-31), an earlier Genoa ASK; the ASK of the SNP fixtures (serial 0x020002) is not on it. The
  lab host's Siena chip is signed under Genoa's ARK and ASK, so Genoa's list is the one its tests use.
- `ocsp/<capture>/` (`se-c01`, `maxq-c01`, `h100-580-c01`, `g4-se-drv620-c01`): NVIDIA's OCSP responses
  (`nvgpu-ocsp check -o`) for the chain of the GPU capture of that name: `gpu0-0.ocsp` for the device identity
  certificate, `gpu0-1.ocsp` and `gpu0-2.ocsp` for the two NVIDIA CAs above it, asked with the nonce in
  `ocsp-nonce.hex`, which is the OCSP nonce derived from the capture's own nonce. All state `good` and are valid for
  24 hours from 2026-12-28T02:11Z. `ocsp/h100-595112-c01/` holds the same for the third H100, fetched from inside
  its VM at 03:39Z.
- `ocsp/e2e-v2-both-mb-02/`, `ocsp/e2e-gcp-a580-gpu-01/`, `ocsp/e2e-gcp-b595-tdx-01/`: the responses an agent with
  `gpu_ocsp = true` would have stapled in three of the recorded attestations (one per attestor; `gpu<N>-<M>.ocsp` is
  GPU N's response for certificate M+1 of its chain), asked with the nonce those attestations' challenges derive. They
  were fetched weeks after the attestations were recorded, which the CPU reports allow because they do not commit to
  the responses (DESIGN §14.2). The tests staple them into the recorded evidence and replay it at the manifest's
  `verify_time`, inside the responses' validity; other tests move the clock past it and expect the refusal. The
  recordings of the v0.3.0 run (above) need none of this: their responses were stapled live.

A response names the certificate it is about by serial number, which is the device identity the capture's chain
already carries; the responder certificates inside are NVIDIA's. No revoked NVIDIA certificate is among the fixtures:
the responder stated `good` for every certificate asked about.

## Synthetic evidence

The `nvidia_gpu_tdx` tests also use go-tdx-guest's own Intel-signed sample quote and collateral (from its module, not
copied here) and quotes and collateral made by a SYNTHETIC Intel-shaped PKI (`internal/tdxtest`: Intel's names, the
test's own keys, refused under the real Intel root), generated in memory, for the cases real evidence cannot show
(other TCB statuses, revoked certificates, DEBUG or MIGRATABLE TDs). Hostile GPU reports that are validly signed, and
since v0.3.0 OCSP responses of every kind NVIDIA's responder would not send (revoked, unknown, expired, signed by the
wrong party), come from a synthetic NVIDIA-shaped device PKI with its own responder (`internal/bttest`), also
generated in memory.

## Why device identifiers are published unmasked

The fixtures carry hardware identifiers, kept exactly as captured:
- NVIDIA GPU certificate serial numbers and device identities: the author's two lab boards, the three H100s and the
  two RTX PRO 6000 cards of the Google Cloud VMs;
- the AMD chip ID of the lab EPYC host, in the SNP report and its VCEK;
- Intel PCK certificates and the platform identity they carry (PPID, FMSPC, PCE ID) of the three Google TDX hosts, in
  the quotes; the agent IDs in `result.json` are hashes of a PPID and the GPU identities.

They are published unmasked because:
- every one is inside data signed by NVIDIA, AMD or Intel (device certificates and reports, the VCEK and the SNP
  report, PCK certificates and quotes). Masking any byte breaks those signatures, and the fixtures would stop being
  tests of the real verification path;
- none is a secret or a credential. An identifier names a device; impersonating it needs the device's private key
  (the GPU's device key, the AMD chip's VCEK, the Intel platform's PCK key), which never leaves the hardware;
- the cloud identifiers name hardware Google owns and assigns to its tenants: any tenant whose VM lands on that host or
  card receives the same values in its own evidence;
- there is no private key, no cloud VM name, project or account identifier, and no IP address other than loopback.
  The lab guests appear in `manifest.json` under their VM definition names (for example `cvm-mb`), nothing more. The TDX
  quotes also carry MROWNER, a value Google sets when it creates a TD; it differs per VM and is kept as captured;
- the author decided to publish them (2026-11-30).

## No NVIDIA RIM content

No NVIDIA RIM content is included, by design: NVIDIA's reference integrity manifests are NVIDIA's to distribute.
Vendor reference values come from NVIDIA's RIM service, fetched by the operator (`cmd/nvgpu-refvals fetch`) or by the
opt-in test `NVGPU_FETCH_RIMS=1 go test ./pkg/refvals` (cached in the gitignored `testdata/rim-cache/`). Offline
tests use synthetic vendor values built from the captures here (`internal/testrefs`).
