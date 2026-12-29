# Design — nvidia_gpu_snp, nvidia_gpu_tdx and nvidia_gpu node attestors (v0.3.0)

Facts and structure. Three SPIRE node attestors share one GPU half (`pkg/gpuattest`: verification, reference values,
`gpu:*` selectors) and differ in the CPU evidence:
- `nvidia_gpu_snp`: an AMD SEV-SNP report (§1-§10; v0.1.0, 2026-12-01);
- `nvidia_gpu`: no CPU TEE, `tee:none` (§11; v0.2.0);
- `nvidia_gpu_tdx`: an Intel TDX quote (§12; v0.2.0).
§13 (min-SVN records and NVIDIA's NVDAOD opaque-data layout) applies to all three, and so does the NVIDIA half of §14
(revocation, v0.3.0: NVIDIA's OCSP for the GPU certificates in all three, AMD's CRL in `nvidia_gpu_snp`). Everything
§1 says about the GPU evidence, reference values, owner enrolment and CC mode holds for all three; §11 and §12 state
what their own pass proves. The known limits of all three are listed together at the end of §1 ("Limits").

Status: `nvidia_gpu_snp` ran live in SPIRE v1.16.0 (milestone 2, 2026-11-30: agents inside SEV-SNP guests on an EPYC
8124P Siena with both RTX PRO 6000 Blackwell boards, alone and together). A separate, AI-assisted adversarial review (battle
test, same day) found no way past the cryptographic checks and eight findings, and a second review (re-check,
2026-12-01) seven more; v0.1.0 addresses them (docs/REVIEWS.md). The wire format changed for them (§2, format 2), which
then ran live in a measured-boot SEV-SNP guest whose launch measurement names its kernel, initrd, command line and,
through the dm-verity root hash on that command line, its root filesystem (§1 "Shown live"). `nvidia_gpu` and
`nvidia_gpu_tdx` ran live on 2026-12-02 on Google Cloud: two TDX Confidential VMs with an H100 each (§11, §12) and,
GPU-only, two G4 Confidential VMs with an RTX PRO 6000 Blackwell Server Edition (§11, §13). Recordings of all these runs
are test fixtures (§10). v0.3.0 adds the two revocation checks (§14) and the fixes of an AI-assisted security audit of
v0.2.0 (docs/REVIEWS.md); where its code ran live is in docs/VALIDATION.md.

The plugins verify attestation evidence only: they do not enable confidential computing on any device, change device
configuration or bypass any vendor check.

## 1. What a pass proves, and what it does not

This section is about `nvidia_gpu_snp`; its statements about the GPU half hold for all three attestors. `nvidia_gpu`
proves less (§11), `nvidia_gpu_tdx` the TDX counterpart (§12).

**Proves (`nvidia_gpu_snp`):**
- An AMD SEV-SNP report that verifies (VCEK → ASK → ARK, AMD's roots), requested at VMPL 0, with debug and migration
  agent off, whose launch measurement is in `allowed_snp_measurements`, and whose launch identity fields (`host_data`,
  ID key and author key digests, family and image ID) are in their allow-lists where the operator set one. All of them
  are selectors (identity fields only when non-zero).
- Every GPU presented is a genuine NVIDIA device (chain to the pinned NVIDIA Device Identity CA), the report is signed
  by its device key, fresh for this challenge and this trust domain, and its VBIOS + driver measurements equal the
  reference values: NVIDIA's RIM (`vendor`) or, where NVIDIA publishes no VBIOS RIM, the owner's enrolment (`owner`: the
  operator's own measurement of their own card), and with `owner_values = "supplement"` also the owner's values on top
  of NVIDIA's (§4). By default every non-zero measured block must be covered by a reference value
  (`uncovered_blocks = "refuse"`, §4). Where the reference values carry min-SVN records (at least one of NVIDIA's
  current VBIOS RIMs does), the signed opaque fields they name hold at least those security versions, with NVIDIA's SDK
  semantics (§13).
- The GPUs are distinct devices (device-identity certificate serial), so `gpu:count` counts cards, not reports.
- The SNP report commits to the trust domain, the challenge and the exact bytes of all GPU evidence (§2).

**What the launch measurement identifies.** It covers the guest's initial memory: the firmware (OVMF) and its
configuration, the vCPU state (count, type), and the kernel, initrd and command line only when the guest is launched
with measured direct boot (QEMU `kernel-hashes=on`). When the firmware boots a disk, as in the M2 lab, the measurement
covers **the firmware only**: two guests on two different disks attested with the same value
(`testdata/fixtures/e2e`: three launches, two disks, one measurement, every identity field zero). A bare measurement
then means "a confidential VM launched with this firmware", not "this guest image". That matters because the GPU half
cannot see its platform (the same card's evidence is identical in a plain KVM guest on a host with no CPU TEE and in
the SNP guest): what ties a GPU to *this* confidential VM is the guest software that put the GPU evidence into
report_data, and with a firmware-only measurement whoever controls the disk (the host operator SEV-SNP exists to
exclude) controls that software. The one way to make the image part of the evidence is measured direct boot
(`kernel-hashes=on`) with a root filesystem whose dm-verity root hash is on the measured kernel command line, and no
interactive access path in the image; the measurement then names the image.

**What `host_data` and an ID block prove (and do not).** Both are inputs of the launch, supplied by whoever launches
the guest, the same party a firmware-only measurement fails to constrain. `host_data` is a 32-byte label the PSP copies
into the report without interpreting it; it identifies an image only if measured guest code checks it against what it
boots. An ID block carries the expected launch digest, family ID, image ID, guest SVN and policy, signed by an ID key
(and optionally an author key); the PSP checks the signature and the digest at launch. It proves that the ID key holder
approved *this measurement*, nothing about what booted after the measured part: with a firmware-only measurement the
same block is valid for a launch on any disk. `family_id` and `image_id` alone carry no authority: without a pinned ID
key the launcher signs its own ID block. What an ID block is good for: `allow_any_snp_measurement = true` with
`allowed_id_key_digests` lets the owner approve new measurements by signing them, without changing the server. Whether
a measurement names the image is still decided by measured boot alone.

The plugin cannot tell which kind of measurement it is given. It says so at Configure whatever is pinned, and notes
once per measurement a report that carries neither `host_data` nor an ID block.

**Shown live (2026-11-30, measured-boot re-run, `testdata/fixtures/e2e-v2`).** A guest image built for this
(Ubuntu 26.04, NVIDIA 615.71.09, the agent half and spire-agent inside; the image recipe is not part of
this repository) launched with `kernel-hashes`, a dm-verity root whose root hash is on the command line,
`host_data` = that root hash and an ID block: the live measurement equals the value `sev-snp-measure` predicts from
OVMF, vCPU count and signature, kernel, initrd and command line; one changed command-line token (the image's debug
mode) gives another measurement, refused live; a one-byte change to the root filesystem leaves the measurement as it
is and stops the guest at the first read of that block (dm-verity, before the agent ran). Max-Q, Server Edition and both
boards attested as three launches of that one image with one measurement, `host_data`, ID key digest, family and image
ID, and got their SPIFFE IDs from their GPUs. What such a deployment also needs, learned there:
- the agent's trust bundle and server address inside the measured image: from host-controlled storage, the host could
  run its own server of the same trust domain, hand the guest a live challenge taken from the real server and present
  the answer with its own CSR (the same-trust-domain relay listed below);
- no key in the image file (the host reads it): ssh host keys and the agent's private key are made in guest memory
  (KeyManager `memory`, data directory on tmpfs);
- no host-controlled input path: no cloud-init seed, no qemu-guest-agent, no console login, no initrd shell.
Whoever may log in to the image (in the lab, the owner's SSH key; a sealed variant has no login at all) is part of what
the measurement names.

**Does not prove / limits:**
- Roots stay with the vendors: NVIDIA's device identity CA and AMD's ARK cannot be replaced; the owner path replaces
  only the *reference values*.
- Owner values are trust on first use: the enrolment day is the anchor. Values are per board SKU + VBIOS build, not
  per card: any card of the same SKU and VBIOS matches.
- Revocation is checked only where the operator turns it on (§14, since v0.3.0), and then within stated limits:
  `amd_crl` covers AMD's intermediate key (the ASK), not a single chip's VCEK; `gpu_ocsp` covers the GPU's device
  identity certificate and NVIDIA's intermediate CAs with NVIDIA's signed, fresh statuses, where "good" means "not
  revoked" and not "issued by NVIDIA". With both off (the default) no revocation status is consulted.
- The binding covers the trust domain and the challenge, not the server instance and not the agent's SVID key (SPIRE's
  plugin API does not expose the CSR): a server of the *same* trust domain that relays a live challenge could still
  obtain the answer.
- `spire-server agent ban` / `evict` names one guest launch (the agent ID is the SNP report ID, decision 1): the guest,
  relaunched, attests again as a new agent with the same selectors. To exclude a host, card or image, change the
  allow-lists or reference values (a denylist of chip IDs or device serials is a possible addition).
- `gpu:endorser:vendor` means "a reference value under `nvidia/rim/` matched": the RIM converter checks the document's
  sha256 field, not the RIM's XML signature, so vendor values are as trustworthy as the channel they came over (TLS to
  NVIDIA's RIM service, or a file verified with NVIDIA's tools).
- Selectors are sets over all GPUs: only `gpu:count`, `gpu:endorsers` and `gpu:coverage` describe the node as a whole;
  `{gpu:vbios_rim:<A>, gpu:endorser:vendor}` also matches a node where card A is the owner-endorsed one.
- The allow-lists are independent sets and admit their cross product: with two images allowed, the measurement of one
  with the `host_data` of the other passes. Pairing them is the job of registration entries that pin both selectors.
- **GPU CC mode: the plugin reads no CC-mode field. The reference values keep devtools mode out, and CC off gave no
  evidence.** Tested live 2026-12-01 on the Max-Q (driver 615.71.09, the measured-boot guest, the live server's policy
  with NVIDIA's RIMs; captures in `testdata/fixtures/cc-mode`). The card's mode was switched with NVIDIA's
  gpu-admin-tools and its GPU reset, no host reboot:
  - *CC off*: no evidence. The guest driver refuses the GPU in a CVM (`GPU confidential compute capability is not
    enabled`, also when loaded with `RmConfidentialCompute=0x1`), NVML has no device, the agent half collects nothing
    and the server never receives an answer. The refusal is the guest driver's, so it holds only as far as the
    measurement names the guest software. Whether the GPU firmware signs a report in CC off for a modified driver was
    not tested (on 2026-11-09, with driver 595 on a host, both NVML attestation calls failed in CC off).
  - *Devtools* (CC with NVIDIA's developer tools enabled): the driver loads, the ready state is set, NVML reports
    `devToolsMode` 1 (`nvidia-smi conf-compute -q` still prints "CC State: ON") and the card signs a report that passes
    every check but the appraisal: same device identity, chain, FWID, VBIOS and driver version, and the nonce and SNP
    binding hold. **Every signed opaque-data field is byte-identical to CC on** (`sys_enable_status` 0x0007,
    `feature_flag` 0, `cpr_info` 0, …): no field the plugin can read names the mode. The measurements differ in blocks 13 and
    16 (VBIOS) and 49, 50 and 54 (driver), the same in three captures over two launches. Refused live with
    `measurement mismatch in blocks [13 16 49 50 54]`.
  - What refuses devtools is the reference values. NVIDIA's driver RIM for 615.71.09 lists one value for blocks 49, 50
    and 54, the CC-on one, and driver values are vendor-only (§4), so an owner enrolment taken in devtools mode does not
    admit it either (`TestCCModeDevtoolsOwnerEnrolment`). That holds for this driver's RIM and this card: a RIM that
    listed the devtools digests as alternatives would admit devtools evidence, and the plugin would not notice. There is
    no `gpu:cc_mode` selector because no signed field the plugin can interpret carries the mode.
  - Not tested: CC off with a modified guest driver, the Server Edition in devtools mode, other drivers' RIMs,
    protected-PCIe and multi-GPU modes. A plain VM with no CPU TEE and CC forced by its driver gives the same
    measurements and opaque data as the SNP guest (`gpu/maxq-xeon-c09`), so the GPU evidence does not show the CPU TEE
    either; the SNP half does (§2).
- No relay attack was attempted live: the claim that a measured-boot image rules out relayed GPU evidence rests on
  the measurement's content (what the image runs and who may log in), not on a demonstration.
- The trust domain is compared byte for byte and not normalised by the plugin; the binding relies on SPIRE giving both
  halves the same string (an upper-case or trailing-dot spelling is another trust domain).
- SNP checks: only debug and migration agent are refused among the policy bits (the rest is visible in `snp:policy`);
  `platform_info`, the current/committed TCB and a TCB floor are not checked; the pinned VCEK fixes `reported_tcb`.
- The signed SPDM request must be the one the agent half sends (since v0.3.0): GET_MEASUREMENTS with a signature
  requested and all measurement blocks (operation 0xFF). The SPDM version byte and the slot are not pinned; the
  signature scheme is SPDM 1.1's, and the leaf key must be ECDSA P-384. ECDSA signatures are malleable: a second
  encoding of a report verifies, harmless because nothing uses report bytes as an identity.
- Identity strings from the signed opaque data (chip, project, SKU, versions) must be present and, since v0.3.0, made
  of letters, digits, `.`, `_` and `-` only (at most 64 characters), because they become selector values and RIM ids;
  what they say is as trustworthy as the firmware that signed them. The device identity is the subject serialNumber of
  the leaf's issuer, and any device under the NVIDIA Device Identity CA is accepted (the GB20X intermediate is not
  pinned).
- NVIDIA's device identity certificate is a CA certificate without a path length: the card issues its leaf with it at
  every boot. Since v0.3.0 a chain may run through a certificate that names a device (a subject serial number)
  directly above the leaf only, and the device identity is held to the same character set as the strings above.
  Before, a holder of one card's device key could insert a CA certificate of their own under the device certificate
  and have the server report any serial as the device (finding V2 in docs/REVIEWS.md). What remains is inherent: a
  device key that was extracted, and that NVIDIA has not revoked, signs reports for its own card.
- Not NVIDIA-supported configurations (e.g. CC mode on the Max-Q board; NVIDIA supports CC on the Server Edition) are
  the operator's choice; the plugin reports facts and the owner path never replaces NVIDIA's device identity or
  firmware signing.
- GPUs tested on real evidence: Blackwell GB202 (RTX PRO 6000 Server Edition and Max-Q) and Hopper GH100 (H100 SXM5,
  GCP; §11). Hopper reports carry no chip-info field: the chip comes from the verified device identity certificate,
  accepted that way for GH100 only. Other chips have not been through this code.

**Limits (all three attestors, v0.3.0).** Every known limit in one list; the details are in the section named.
- *Roots.* NVIDIA's, AMD's and Intel's roots are pinned and cannot be configured.
- *Revocation (§14).* Off unless configured. Intel's CRLs are always checked, as fresh as the last collateral fetch
  (§12). AMD (`amd_crl`, `nvidia_gpu_snp`): the list names revoked intermediate keys only; AMD publishes no list of
  revoked VCEKs, so a single compromised chip key is not caught, and the list is as fresh as the operator's last fetch.
  NVIDIA (`gpu_ocsp`, all three): NVIDIA's responder answers "good" for a device serial it has never issued, so the
  status adds "not revoked" to a chain that already verified and nothing more; the leaf certificate (issued by the
  card itself at boot) has no status; the responder certificates are not themselves checked for revocation (they carry
  ocsp-nocheck and are valid for years); the responses are not part of the CPU report's binding (they need no
  binding: each carries NVIDIA's signature and this attestation's nonce); with `gpu_ocsp = "accept"` a node chooses
  whether to be checked, so only `"require"`, or an entry that pins `gpu:ocsp:good`, enforces it. The agent's request
  tells NVIDIA the card's serial, the time and the agent's address, and an agent with `gpu_ocsp = true` cannot attest
  while NVIDIA's responder is unreachable. NVIDIA's reference values (RIMs) have their own signing chain and
  revocation status, neither of which is checked (next item).
- *Reference values.* Owner values are trust on first use and per board SKU + VBIOS, not per card. Vendor values are as
  trustworthy as the channel they came over: the RIM's XML signature is not checked (above).
- *Min-SVN records (§13).* An owner supplement's min-SVN records are checked against NVIDIA's only for a name reused
  on another field (refused); the SDK's driver/VBIOS conflict rule covers NVIDIA's two RIMs only, and a supplement
  record on a field NVIDIA's values also set adds a second floor there. Records only add floors, never relax one.
- *Owner supplements (§4)* never relax a vendor digest or floor, but they do turn an uncovered-block refusal into a
  pass for the blocks they cover; such a node shows `gpu:coverage:supplemented`. The opaque-data layout follows the driver release, and version order across driver branches does not predict it: legacy under 580.178.04, 595.91.07 and 615.71.09; NVDAOD 2.0 under 595.112.07 (an H100) and 620.70.10 (Blackwell) (§13).
- *Binding.* The trust domain and the challenge are bound, not the server instance or the agent's SVID key: a server
  of the same trust domain that relays a live challenge could obtain the answer. No relay attack was attempted live.
- *CC mode.* No signed field the plugin can read carries the GPU's CC mode; devtools mode is refused only because its
  measurements differ from the reference values (above).
- *Selectors* are sets over all GPUs, and independent allow-lists admit their cross product (above).
- *GPU parsing.* The SPDM version byte and slot are not pinned, identity strings are checked for their characters and
  not their meaning, the GB20X intermediate is not pinned (above). Tested chips: GB202 and GH100.
- *`nvidia_gpu_snp`.* A launch measurement names the guest image only for a measured direct boot, and the plugin cannot
  tell which kind it is given; `host_data` and an ID block do not change that. No SNP TCB floor; `platform_info` and
  the current/committed TCB are not checked; one offline VCEK per configuration (one chip and TCB, §5). A ban or
  eviction lasts one guest launch.
- *`nvidia_gpu_tdx` (§12).* MRTD names the TD firmware only; the boot chain is in RTMR1/RTMR2 and the plugin does not
  replay the event log. On cloud images RTMR1 can change after the first boot. Real hardware seen: one cloud (GCP), one
  FMSPC, Google's TDVF and Ubuntu boot chain, H100 only; Blackwell under TDX has not been seen. Quotes must carry their
  PCK chain; a PCK issued by Intel's processor CA would be refused (go-tdx-guest checks the platform CA's name only).
  A TD whose kernel turned SEPT #VE off through `TD_CTLS` but whose SEPT_VE_DISABLE attribute is clear is refused,
  although protected. Collateral is read at Configure only: once a file passes its nextUpdate every TDX attestation is
  refused until a fresh fetch and a restart. The agent ID names the platform and the GPU set, so a ban covers every TD
  on that host with those GPUs. No TDX Connect / TDISP. go-tdx-guest is pinned at an untagged commit. MRSERVICETD
  (format-5 quotes) is neither checked nor a selector; with a non-default `allowed_tcb_statuses`, go-tdx-guest's
  "relaunch advised" logic (TEE_TCB_SVN2) is skipped; go-tdx-guest checks the TDX module signer only against the TCB
  info's default module, not the matched module identity. The agent's
  zero-padding trim and its log of which quote interface answered (configfs-tsm or `/dev/tdx_guest`) are tested on the
  recorded GCP quotes, not yet on hardware.
- *`nvidia_gpu` (§11).* A pass says nothing about where the GPUs are, what runs on the CPU side or who can read the
  data: the host operator can run the agent, relay a genuine card's answer and obtain the identity. On a host without
  a CPU TEE the GPU needs the driver's CC override.
- *Platforms.* GCP's G4 Confidential VMs offer plain AMD SEV only (no SNP report device, no TDX), so only `nvidia_gpu`
  applies there; neither CPU-TEE attestor can run on them.

## 2. Binding (wire format 2: one challenge, one trust domain)

```
agent → server   hello {version: 2}
server → agent   challenge N (32 random bytes); the response must arrive within a minute
agent            TD = the trust domain both halves get from SPIRE (CoreConfiguration); LV(x) = len64 ‖ x
                 GPU nonce   = SHA-256("…/v2/gpu-nonce" ‖ LV(TD) ‖ LV(N))                     → every GPU report
                 report_data = SHA-512("…/v2/snp-report-data" ‖ LV(TD) ‖ LV(N) ‖ SHA-512(∀ GPU: LV(report) ‖ LV(chain)))
                 SNP report at VMPL 0 with that report_data
agent → server   evidence {version, snp_report, gpus[]} (strict JSON: exact keys, each once)
server           verify GPUs (nonce) → appraise each → verify SNP (report_data) → policy checks → selectors
```
Since v0.3.0 a GPU entry may also carry `ocsp`, NVIDIA's stapled OCSP responses (§14). The field is optional, outside
the binding hash, and the format number is unchanged: evidence without it is byte for byte what v0.2.0 agents send.
GPU evidence without valid SNP evidence → no identity (tested with the S2a capture: Max-Q in a plain KVM guest on a
Xeon, CC forced, no CPU TEE). An SNP report that commits to fewer, other or reordered GPUs, or to another trust domain
→ refused. Format 1 (M2) bound the challenge only; it is kept as `GPUNonceV1`/`SNPReportDataV1` to replay the
recordings and is never accepted by the plugin.

## 3. Selectors (type `nvidia_gpu_snp`; small and not positional)

The `gpu:*` rows hold for all three attestors; `nvidia_gpu` adds `tee:none` (§11), `nvidia_gpu_tdx` its `tdx:*`
selectors (§12).


| selector | meaning |
|---|---|
| `snp:measurement:<hex>` | SNP launch measurement (see §1: firmware only unless measured direct boot) |
| `snp:policy:<0x…>` | guest policy |
| `snp:host_data:<hex>` | host_data, a label the launcher sets (only when non-zero; not an image identity, §1) |
| `snp:id_key_digest:<hex>` / `snp:author_key_digest:<hex>` | key that approved this measurement in an ID block / its author key (only when an ID block was used) |
| `snp:family_id:<hex>` / `snp:image_id:<hex>` | from the ID block (only when non-zero) |
| `gpu:count:<n>` | number of GPUs, all passed, all distinct devices |
| `gpu:arch:<blackwell\|hopper>` | from the signed chip info |
| `gpu:endorser:<vendor\|owner>` | who supplied the VBIOS reference value (one per distinct value present) |
| `gpu:endorsers:<owner\|vendor\|owner+vendor>` | the exact set: SPIRE matches entries by subset, so `gpu:endorser:vendor` alone also matches a node that also has an owner-endorsed card |
| `gpu:coverage:<full\|supplemented\|partial>` | full: every non-zero measured block of every GPU is covered by a chosen reference value (vendor driver value and the VBIOS value §4 chooses); supplemented: every one is covered, some only by an owner supplement (only with `owner_values = "supplement"`, §4); partial: some are covered by nothing (only with `uncovered_blocks = "report"`). Node-wide the worst GPU counts (partial, then supplemented) |
| `gpu:owner_supplement:<VBIOS RIM id>` | the owner value `owner/nvidia/rim/<id>` was checked on top of NVIDIA's VBIOS value for every GPU with that VBIOS (only with `owner_values = "supplement"`; one per distinct id) |
| `gpu:vbios_rim:<id>` / `gpu:driver_rim:<id>` | NVIDIA RIM ids, derived from signed fields |
| `gpu:vbios:<version>` | VBIOS version |
| `gpu:device:<serial>` | one per card: its device identity (the subject serial of the NVIDIA-signed device identity certificate, upper-case hex), as `allowed_gpu_devices` (§11) spells it. All three attestors emit it (new for `nvidia_gpu_snp` in v0.2.0) |
| `gpu:svn:<name>:<value>` | the runtime value of a min-SVN field, for each record with `includeInResult` (e.g. `gpu:svn:FSP_UCODE_MIN_SVN:<n>`); one per distinct value on the node; the floor itself is enforced by the record (§13) |
| `gpu:ocsp:good` | every GPU's certificate chain carried NVIDIA's OCSP responses and all verified as good and fresh for this attestation (only with `gpu_ocsp = "accept"` or `"require"`, §14; v0.3.0) |

Agent ID: `spiffe://<td>/spire/agent/nvidia_gpu_snp/<SNP report_id>` (per guest launch); `can_reattest = true`
(decision 1, §8). Renewal re-attests with fresh evidence (seen live: every ~56 s with `agent_ttl = 2m`).

Worked example (owner-enrolled Max-Q; a measured-boot measurement, which names the image, and the ID key that approved
it):
```
spire-server entry create -node \
  -spiffeID spiffe://example.org/node/cc-gpu \
  -selector nvidia_gpu_snp:snp:measurement:<measured-boot launch measurement> \
  -selector nvidia_gpu_snp:snp:id_key_digest:<ID key digest> \
  -selector nvidia_gpu_snp:gpu:endorsers:owner \
  -selector nvidia_gpu_snp:gpu:coverage:full \
  -selector nvidia_gpu_snp:gpu:count:1
```
Refused, tested on real evidence offline (internal/server/e2e_test.go, e2e_v2_test.go and the battle-test cases) and
live (format 1 in M2; format 2 in the measured-boot run: measurement or ID key outside its allow-list, a debug variant
of the same image, tampered owner value, uncovered blocks, replay, a format-1 recording, evidence bound to another
trust domain): no owner enrolment for a VBIOS without a RIM; a tampered owner value; uncovered non-zero blocks (default);
measurement or identity outside its allow-list; replayed evidence; evidence for another trust domain; one bad GPU
among several; GPU evidence without SNP; SNP report_data not covering every GPU, or in another order; one card
presented twice; zero GPUs; bit flips in every signed region; a challenge answered after it expired. A node that
passes but matches no entry gets no workload identities (SPIRE semantics; seen live).

## 4. Reference values

The plugin ships no reference values. Vendor values are NVIDIA's: the operator fetches them from NVIDIA's RIM service
(`nvgpu-refvals fetch`; the repository and its tests contain no RIM content, offline tests use synthetic values built
from the fixtures' own measurements). Owner values are the operator's own enrolment (`nvgpu-refvals enroll`, from a
capture that verifies). Layout:
`{"nvidia/rim/<id>" | "owner/nvidia/rim/<id>": {"<SPDM block>": ["<sha384 hex>", …]}}`, block = RIM payload index + 1,
and optionally, next to the blocks, `"min_svn": [{"type_id": <field>, "name": "<name>", "min_svn": <n>,
"include_in_result": <bool>}]` (§13; a file without it loads exactly as before, a reader without §13 refuses one with
it). Files are strict: an id, block or key given twice, malformed indexes, digests or records are errors;
`ConvertRIM` accepts only `type="Measurement"` resources with `active="True"|"False"` and a matching `sha256`, and
turns opaque-data resources (index ≥ 0x1000) into min-SVN records (§13).

Rules: driver values are vendor-only; for the VBIOS a usable vendor value always wins; an empty value never counts;
every block of the chosen values must match, and every min-SVN record of the chosen values must hold (§13). By default
(`owner_values = "fallback"`) an owner value for a VBIOS is ignored while a usable vendor value for the same RIM id
exists, exactly as before v0.2.0. **Owner supplements (`owner_values = "supplement"`, opt-in, v0.2.0)** add an owner
value's checks to NVIDIA's: where a usable vendor VBIOS value exists, a usable owner value for the same RIM id is
checked as well. Every block it lists must match (where it and a vendor value cover the same block, both must match),
blocks only it covers count as covered, and its min-SVN records apply next to the vendor values' (they can only add
floors; a record that reuses the name of one of NVIDIA's records for another field is refused, because `gpu:svn`
selectors are keyed by name). It never relaxes a vendor digest or a vendor min-SVN floor: it can only add checks.
Because it can add coverage for blocks NVIDIA's values leave uncovered, it turns an `uncovered_blocks = "refuse"`
refusal into a pass for exactly those blocks, which is the feature's purpose; every other refusal by NVIDIA's values
stands. An owner value that exists but is unusable (no block, or a block without a digest) refuses the GPU; owner
driver values stay unused. The node shows it: `gpu:endorser:vendor`
(NVIDIA's VBIOS value is still the one chosen), `gpu:owner_supplement:<VBIOS RIM id>`, and `gpu:coverage:supplemented`
when some block is covered only by the owner value, so an entry written for `gpu:coverage:full` never matches a node
whose coverage relies on the owner. The case it is for: the H100's block 10, which NVIDIA's RIMs for VBIOS
96.00.db.00.02 leave uncovered (§11); `nvgpu-refvals enroll -blocks 10 -rv <NVIDIA's values> <capture>` makes that
owner value and says which blocks it adds (tested on the real GCP recordings with synthetic vendor values that leave
block 10 out: `internal/crosscheck`, `pkg/refvals`, `pkg/gpuattest`). To accept a card NVIDIA's value refuses, leave
that value out (the owner value is then the VBIOS value, `gpu:endorser:owner`). Non-zero measured blocks that no chosen
value (or owner supplement) covers (the Max-Q's blocks
16 and 44 against the 19-block VBIOS enrolment and NVIDIA's driver value) are **refused** by default; with
`uncovered_blocks = "report"` they are accepted, logged at Info on every attestation and the node gets
`gpu:coverage:partial`. `nvgpu-refvals enroll -rv <vendor.json>` enrols them with the VBIOS value (decision 7).

## 5. AMD VCEK

One offline VCEK/ASK/ARK set from files (the lab's offline store). go-sev-guest v0.15.0 cannot verify Siena or
Bergamo reports (CPUID model 0xA0 → product line "Unknown", which overrides `Options.Product`; go-sev-guest #184,
#192); `pkg/snp` then uses the configured product with go-sev-guest's essential checks (built-in ARK/ASK pinned by
byte equality, chain signatures, VCEK validity, report signature, VCEK HWID and TCB = report), not all of
`verify.SnpAttestation`'s. Next: a per-chip/TCB store directory and optional KDS fetch. AMD's revocation list for the
product line is an optional fourth file (`amd_crl`, §14).

## 6. Multi-GPU

Every GPU must verify and pass; one failure refuses the node. Selectors carry the set of facts (`gpu:endorser:vendor`
and `gpu:endorser:owner` can both be present), never `gpu0`/`gpu1` positions, unlike Trustee's per-submod naming.

## 7. Stacking / enhancer

- SPIRE allows one node attestor per agent (spiffe/spire#632 "Support multiple node attestors", closed 2022 asking for
  concrete use cases; #6640, open, stacking workload attestors). SPIRE contributor Kevin Fox in the `#spire` thread:
  attesting a node with e.g. a TPM *and* that its GPU is untampered needs ever more bespoke node attestors unless they
  can stack.
- A GPU is a device attached to a node and more fungible than a TPM or a CPU: the PCIe card moves between hosts and
  VMs. GPU identity should **enhance** whatever attested the node, bound to the same session (same challenge), not be
  a node identity of its own.
- The combinatorial problem: {SNP, TDX, TPM, AWS, GCP, Azure, k8s PSAT…} × {no GPU, NVIDIA GPU, other accelerators}
  → one bespoke attestor per pair.
- This code is split for that: `pkg/gpuattest` (GPU evidence + challenge → facts + selectors) depends on no CPU-TEE
  code; `pkg/snp`, `pkg/tdx` and the bindings are separate. Until SPIRE has stacking, each CPU TEE gets its own
  combined attestor (`nvidia_gpu_snp`, `nvidia_gpu_tdx`, §12) and the GPU check without a CPU TEE is one of its own
  (`nvidia_gpu`, §11).
- Assurance ladder: L1 node only; L2 + GPU CC without a
  CPU TEE; L3 SNP + GPU CC; L4 the same, gated: CPU and GPU evidence bound to one challenge before any key or identity
  is released. A pass of this plugin is L3 plus the binding; whether it is L4 depends on whether the measurement pins
  the guest software that performs the binding, which only measured direct boot does (§1; `host_data` and an ID block
  do not). The M2 deployment (firmware-only measurement) did not. The measured-boot deployment does: there a pass is L4
  against the host operator, for the software that image runs and whoever it lets log in (§1, "Shown live"). No relay
  was attempted live; that claim rests on the measurement's content. The plugin cannot tell the two kinds of measurement apart from the
  evidence, so it still emits no server-computed `cc:level` selector: the operator's allow-list decides.

## 8. Decisions (defaults; Stefano can change them)

1. **Agent ID per guest launch** (SNP `report_id`), `can_reattest = true`. A relaunch is a new agent; renewal
   re-attests. Consequences: any root process in the same guest launch that attests supersedes the running agent's SVID
   (seen live); a ban or eviction lasts one launch (§1). Alternatives: `chip_id`-based IDs (per host) or
   measurement-based (per image), both lose the per-launch property.
2. **`allowed_snp_measurements` required; whether it names the image is stated, not checked.** Without a measurement
   list the server does not start, unless `allow_any_snp_measurement = true` (warning). Only a measured direct boot
   makes a measurement name the guest image (§1), and the evidence does not show which kind a measurement is, so
   Configure states this every time, whatever is pinned; `host_data` and ID-block lists are optional extra checks on
   launch inputs and do not silence it. Their entries must be non-zero and a list, when present, non-empty.
3. **Fixtures committed** (Stefano, 2026-11-30): real evidence with serials, unmasked; no NVIDIA RIM content
   (`testdata/fixtures/README.md`). Tests fail, never skip, without them.
4. **Strict configuration**: unknown keys, repeated keys and values of the wrong type are errors; `plugin_data` over 64
   KiB is refused before parsing (hashicorp/hcl's recursive parser overflows the stack on megabytes of nesting, which
   no recover() catches), and within that size a panic inside hcl comes back as a configuration error; Validate shares
   Configure's checks and loads every file named.
5. **`gpu:endorsers` exact set** next to the per-value `gpu:endorser`, and **one device once** (device-identity serial).
6. Repository name `spire-nvidia-gpu-attestor` (published 2026-12-01 as v0.1.0).
7. **`uncovered_blocks = "refuse"` by default.** A measured component nobody appraised is the thing attestation is
   meant to rule out, so the safe default refuses it; the cost is that an owner enrolment must include every non-zero
   block the vendor values do not cover (`nvgpu-refvals enroll -rv` does), and on the Max-Q block 44 follows the driver
   version, so a driver update needs a re-enrolment. `"report"` accepts them, logs them and emits
   `gpu:coverage:partial`, so entries can still require `gpu:coverage:full`.
8. **Terse refusals by default.** The attesting caller is unauthenticated; the reason (which measurement, block or RIM
   id failed) would let anyone with one genuine device enumerate the server's policy. The agent gets a reference, the
   server logs the reason under it; `detailed_refusals = true` restores the reasons. That setting is a debugging aid:
   the reasons can name server-side facts, e.g. a TDX refusal names the collateral file path and the loaded FMSPCs.
   Malformed input keeps its detail (it describes the public wire format).
9. **Wire format 2 before the first release.** Binding the trust domain changes the derivation; doing it before
   anything is published means no deployed agent speaks format 1. The M2 recordings are format 1 (§10).
10. **Challenges expire after a minute** (`DefaultChallengeTimeout`; not a setting until someone needs one).
11. **Revocation is opt-in, and the server stays offline** (v0.3.0, §14). Both checks default to off, so an upgrade
    changes no verdict. The server reads AMD's list from a file and receives NVIDIA's statuses stapled by the agent; it
    makes no network call in either case. The cost of that choice is stated in §14: the agent needs a route to
    NVIDIA's responder, and what is asked of NVIDIA names the card. The designs it was weighed against are in §14.3.
12. **`gpu_ocsp` has three server values, not two.** `"require"` is the enforcing mode. `"accept"` exists for the
    rollout (servers first, then agents) and for fleets where only some nodes can reach NVIDIA; it is announced at
    Configure because a node can avoid the check under it by stapling nothing. Stapled responses that do not verify
    are refused in both modes: a node that presents a status is held to it.

## 9. Operational findings (M2 live test 2026-11-30, measured-boot run, GCP runs 2026-12-02)

- In a container, the server needs a writable `/tmp`: go-plugin opens the plugin's unix socket there (root with all
  capabilities dropped cannot write the image's `/tmp`).
- SPIRE's default attestation rate limit (1/s per source address) dominates back-to-back attestations (~950 ms);
  spaced 2 s apart, a probe attestation takes 71 ms median for one GPU (56 ms collecting evidence) and 109 ms for two
  (88 ms collecting); a real agent goes from unit start to node SVID in ~300 ms.
- Right after a new agent ID first attests, or right after an entry is deleted, the server's entry cache lags by a few
  seconds: a workload may get "no identity issued" (new node), or an SVID from a just-deleted entry (seen once, ~10 s).
  SPIRE behaviour, not the plugin's; revocation by entry deletion is not instant.

Measured-boot run (same day, format 2, `e2e-v2`): probe attestations 71 ms median for one GPU (Max-Q and SE, 55 ms
collecting) and 140 ms for two (119 ms collecting); a real agent from unit start to node SVID ~210 ms (memory key
manager, fresh each time); from guest resume to node SVID ~30 s (boot, driver, CC ready state); renewal re-attests every
~55 s with `agent_ttl = 2m`.

GCP runs (2026-12-02, SPIRE server and agent on the VM). With the rate limit on, back-to-back attestations took about
925 ms each, as above. With it off (`ratelimit { attestation = false }`, n = 20 per case), median probe attestation:
H100 VMs, GPU-only 46 ms (34 ms collecting) and TDX + GPU 86 ms (72 ms collecting), the same on both cards, both
drivers and in every phase, server-side verification about 12-14 ms; G4 Blackwell, GPU-only 37 ms (30 ms collecting)
with driver 595.91.07 and 32 ms with 620.70.10.

## 10. Fixtures and wire formats

`testdata/fixtures/e2e-v2` holds three attestations recorded live in wire format 2 in the measured-boot guest (§1),
against a server of trust domain `example.org` (re-recorded 2026-12-01 in the same image, so the published fixtures
carry a neutral domain: format 2 binds it, so a capture cannot be renamed; live, the same evidence was refused at an
`acme.example` server, and evidence bound to `acme.example` was refused at the `example.org` server). They
replay through the production plugin with only the challenge and clock hooked, must give the live agent IDs and
selectors exactly, and carry the full mutation suite and the policy refusals (`e2e_v2_test.go`).
`testdata/fixtures/e2e` keeps the three M2 attestations, in wire format 1 (agent IDs given for `example.org`: format 1
does not bind the trust domain). The production plugin refuses them
(`TestE2EProductionRefusesFormat1`; live too). The tests replay them with the format-1 decode and derivation swapped in
and everything else production, and they remain the record of the firmware-only measurement (battle-test F1).
`testdata/fixtures/cc-mode` holds two format-2 attestations of the Max-Q in the same measured-boot image, recorded live
minutes apart on 2026-12-01: `maxq-on-01` with GPU CC mode on (attested) and `maxq-devtools-01` in devtools mode
(refused; the server's reason is in `refusal.txt`). `TestCCMode*` replay them and pin what tells the two modes apart
(§1). CC off has no capture: no evidence was produced.
`testdata/fixtures/e2e-gcp` holds the GPU-only and TDX attestations recorded live on GCP TDX VMs with an H100
(2026-12-02, §11 and §12), with the TDX server's policy (`server.conf`), and `testdata/fixtures/intel` Intel's
collateral for their platform family. `testdata/fixtures/gpu/g4-se-c01` and `g4-se-ready-c01` are a Blackwell Server
Edition's captures from a GCP G4 VM, before and after the ready state was set (§11, §13); `gpu/g4-se-drv595-c01` and
`gpu/g4-se-drv620-c01` another card of that model under drivers 595.91.07 and 620.70.10, the second the first real
NVDAOD report (§13). `testdata/fixtures/amd-crl` holds AMD's revocation lists for Milan, Genoa and Turin, and
`testdata/fixtures/ocsp` NVIDIA's OCSP responses for the chains of five captures and three of the recorded
attestations, asked with the nonce each of those derives (§14). The run of 2026-12-28 (v0.3.0) added a third H100
(`gpu/h100-595112-c01`, driver 595.112.07, the first Hopper NVDAOD report) and six live recordings of it
(`e2e-gcp/c595-*`): attestations with NVIDIA's responses stapled at attestation time, the same without, and
evidence the live server refused, each with the live server's configuration or refusal. `testdata/fixtures/README.md` describes every set and
why device identifiers are published unmasked.

## 11. GPU-only attestor `nvidia_gpu` (no CPU TEE)

A second node attestor in the same repository (`cmd/nvidia-gpu-server`, `cmd/nvidia-gpu-agent`; `internal/gpuserver`,
`internal/gpuagent`; wire format in `pkg/evidence/gpuonly.go`) for nodes whose CPU side is not attested: a plain
server, a rented container, a VM without SEV-SNP or TDX. It runs the same GPU half as `nvidia_gpu_snp`
(`pkg/gpuattest`: chain, signature, nonce, FWID, appraisal, one device once) and nothing else. It is a separate
attestor, with its own selector type, so that no registration entry written for `nvidia_gpu_snp` can match a node
that proved less, and every node it admits carries `tee:none`.

**Wire format (GPU-only, version 1).** Hello `{version: 1, tee: "none"}`; challenge N (32 bytes); response
`{version: 1, gpus: [...]}`, every report requested with nonce `GPUNonce(TD, N)` (§2, the same derivation as format
2). Strict keys: `snp_report` is not one, so an `nvidia_gpu_snp` or `nvidia_gpu_tdx` agent is refused at its first
message, and the SNP and TDX servers refuse this hello. Every such refusal names the server and what the agent speaks,
e.g. `this is an nvidia_gpu_tdx server; the agent speaks nvidia_gpu (GPU-only, tee none) (…)`; the SNP and TDX agents
share the hello, so between them it is the challenge response that tells (all nine agent/server pairs:
`internal/crosscheck`). Sharing the nonce derivation is safe because each server's challenge is fresh and random;
it also lets the tests replay the GPU halves of the real e2e-v2 recordings.

**A pass proves:**
- every GPU presented is a genuine NVIDIA device (chain to the pinned NVIDIA Device Identity CA) of the chip the signed
  report names, the report is signed by its device key and is fresh for this challenge and trust domain;
- its measurements equal the reference values: the VBIOS (NVIDIA's RIM or the owner's enrolment) and the blocks
  NVIDIA's driver RIM covers, i.e. what the GPU measured of the firmware the driver loaded into it for that driver
  release. That is a statement about the GPU's firmware, not about the kernel module or any other code on the CPU;
- the GPUs are distinct cards (device-identity serial), each named by a `gpu:device:<serial>` selector, and with
  `allowed_gpu_devices` limited to a known set.

**A pass does not prove** (beyond §1's GPU limits, which all apply):
- *where the GPUs are.* The report carries no platform identity. Whoever controls the machine that presents the
  evidence (the host operator) can run the agent, relay the answer of a genuine card that is somewhere else, and
  receive the identity; the workload may run on other hardware. A shorter agent SVID TTL makes the node re-attest more
  often (`can_reattest`), which narrows the window but does not close it;
- *anything about the software on the CPU side*: the kernel, the NVIDIA kernel module, CUDA, the workload. Without a CPU
  TEE, nothing vouches for them;
- *confidentiality*: the host can read the node's memory and the data the GPU receives. **Do not release data or keys
  to an `nvidia_gpu` identity that the host operator must not have.** The plugin logs this at every Configure and
  returns it from Validate;
- *the CC mode itself* (§1): the plugin reads no mode field. Evidence exists only with the GPU in CC mode (CC off gave
  none on the Max-Q, §1); on the H100 it did not need the CC ready state (below); devtools mode is refused by the
  reference values. On a host without a CPU TEE the
  GPU in CC mode needs the driver's override (the lab ran it in a plain KVM guest on a Xeon with
  `RmConfidentialCompute=0x1`, fixture `gpu/maxq-xeon-c09`), and the bounce-buffer cost of CC mode applies.

**Agent ID** = first 16 bytes of SHA-256 over the sorted device identities (domain-separated, length-prefixed): it
names the set of cards. There is no launch or platform identity to name instead, so the same cards attest as the same
agent wherever they are presented from, and `spire-server agent ban` bans that card set.

**What it is for:** (1) hardware provenance where the host cooperates (a rented GPU is the model and firmware the
listing claims, and was attested during the run); (2) firmware compliance and drift detection on an owned fleet where
the host is trusted (an unexpected VBIOS or a driver firmware without a vendor value is refused); (3) per-card identity
for scheduling and inventory. Not for: gating secrets against the host operator; that needs `nvidia_gpu_snp` or `nvidia_gpu_tdx`
(§12) with an image its measurements name.

**Configuration:** `reference_values` (required), `min_gpus`, `allowed_gpu_devices` (optional; present but empty is an
error), `uncovered_blocks`, `owner_values`, `detailed_refusals`, with the same semantics as §4 and §8.

**Tested:** the GPU halves of the three e2e-v2 recordings (Max-Q, Server Edition, both boards) attest through the
production plugin with only the recorded challenge and clock hooked, and give the same `gpu:*` selectors the live
`nvidia_gpu_snp` server gave, plus `tee:none` and one `gpu:device` each; replay to a new challenge, another trust
domain, missing owner values, a device outside `allowed_gpu_devices`, one card twice, too few GPUs, SNP-format evidence
and the SNP hello are refused (`internal/gpuserver`).

**Tested on real hardware (2026-12-02, GCP TDX + H100).** Run live on two GCP `a3-highgpu-1g` Confidential VMs (Intel
TDX, one H100 SXM5 80 GB each, GPU CC mode on, VBIOS 96.00.db.00.02, drivers 580.178.04 and 595.91.07; the GPU-only
attestor does not use the TDX side), SPIRE 1.16.0 server and agent on the VM, NVIDIA's RIMs as vendor values. Both cards
attested with `tee:none`, their `gpu:device:<serial>`, `gpu:arch:hopper` and `gpu:endorser:vendor`, as
`gpu:coverage:partial`: NVIDIA's RIMs for this VBIOS and driver cover no value for measurement block 10, so the run
used `uncovered_blocks = "report"`; under the default the card is refused until its owner enrols that block. Refused
live: replay to a new challenge, another trust domain, a card outside `allowed_gpu_devices`, no driver RIM, the
uncovered block under the default, TDX-format evidence. One recording per card (`testdata/fixtures/e2e-gcp/*-gpu-01`)
replays byte for byte with the recorded challenge and clock (`internal/gpuserver/gcp_test.go`) to the live agent ID
and selectors, except `gpu:coverage`: the tests use synthetic Hopper vendor values (`internal/testrefs`) that cover
every block. Hopper reports carry no chip-info field (35): the chip comes from the verified device identity
certificate (`GH100 A01 GSP BROM`, accepted for GH100 only) and Hopper driver RIM ids are `NV_GPU_DRIVER_GH100_<version>`
(`pkg/nvgpu`, tested on both cards' captures).
- **CC ready state (H100; Blackwell since §13).** With CC on and the ready state **not** set (fresh boot,
  `nvidia-smi conf-compute`: not-ready), NVML returned the attestation report and certificate chain and both attestors
  attested; the measurements were identical before and after setting the ready state, and after a reboot (not-ready
  again). Nothing in the evidence shows the ready state. Blackwell too, since the GCP G4 run (§13): the RTX PRO 6000
  Server Edition there gave evidence with the ready state not set, and its measurements and signed opaque data were
  identical 33 s later with it set (fixtures `gpu/g4-se-c01`, `gpu/g4-se-ready-c01`; `pkg/nvgpu`).

## 12. TDX (`nvidia_gpu_tdx`, 2026-12-02; run live on GCP TDX + H100)

A second node attestor with the same model, for an Intel TDX guest (TD) with NVIDIA GPUs in CC mode: the CPU half is a
TDX quote instead of an SEV-SNP report. Separate binaries (`nvidia-gpu-tdx-server`, `nvidia-gpu-tdx-agent`), separate
code (`pkg/tdx`, `pkg/evidence/tdx.go`, `pkg/collector/tdxcollector`, `internal/tdxserver`, `internal/tdxagent`,
`cmd/tdx-*`); the GPU half (`pkg/gpuattest`, `pkg/nvgpu`, `pkg/refvals`) is used unchanged, so everything §1 says about
the GPU evidence, reference values, owner enrolment and CC mode holds here as written. It ran live on two GCP TDX
Confidential VMs with an H100 ("Tested on real hardware" below); what real evidence cannot show (other TCB statuses,
revoked certificates, DEBUG or MIGRATABLE TDs) is tested on a synthetic Intel-shaped PKI.

**Binding (wire format 2, TDX variant).** Same hello, challenge (32 bytes, one minute) and GPU nonce as §2; the
quote's 64-byte report_data is
`SHA-512("spire-nvidia-gpu-attestor/v2/tdx-report-data" ‖ LV(TD) ‖ LV(N) ‖ SHA-512(∀ GPU: LV(report) ‖ LV(chain)))`,
the SNP construction with its own domain string, so a value made for one TEE is never valid for the other. Evidence
`{version, tdx_quote, gpus}`, decoded as strictly as the SNP evidence (exact keys, each once, quote 1020 bytes to
32 KiB). The quote's own fields give its length (header, body, signed-data size); bytes after it are signed by nobody:
zero padding there is accepted (the GCP VMs returned 4,935- and 4,939-byte quotes in 8,000 bytes; the v0.2.0 agent
removes such padding and logs at debug level whether configfs-tsm or `/dev/tdx_guest` answered, which is tested on the
recorded quotes but has not yet run on hardware) and any non-zero byte is refused
(go-tdx-guest's sample quote, which carries 39 bytes of test text there, is refused as shipped); SNP evidence at the TDX server, and TDX evidence at the SNP server, are refused as the other attestor's
(`this is an nvidia_gpu_tdx server; the agent speaks nvidia_gpu_snp (an SEV-SNP report) (…)`, §11). The server
appraises the GPUs first, then the quote.

**Proves:**
- A TDX quote (format 4 or 5) whose signature verifies with the attestation key, which the quoting enclave's report
  binds; that report is signed by the PCK certificate the quote carries, which chains to the pinned Intel SGX Root CA
  (SHA-256 `44a0196b…74d3`, embedded) and is on neither the PCK CRL nor the root CA CRL (go-tdx-guest `verify`).
- Intel's collateral for the platform family (TCB info, QE identity, both CRLs) is Intel-signed and current at the
  attestation time, the PCK certificate's FMSPC and PCEID match the TCB info, the TDX module's signer and attributes
  match its TDX module identity, and the quoting enclave matches the QE identity (go-tdx-guest `verify`).
- The TCB levels that apply all have an accepted status: the platform's (CPU SVNs, PCE SVN, TDX TCB SVNs), the TDX
  module's (when the quote names a module identity) and the quoting enclave's. Default **UpToDate only**, which
  go-tdx-guest also enforces; `allowed_tcb_statuses` may add `SWHardeningNeeded`, `ConfigurationNeeded`,
  `ConfigurationAndSWHardeningNeeded`, `OutOfDate`, `OutOfDateConfigurationNeeded` (warned at Configure; `Revoked`
  never; the list must include UpToDate). The plugin then matches the levels itself (same rules as go-tdx-guest) and
  cross-checks the result against go-tdx-guest's `SupportedTcbLevelsFromCollateral`; a disagreement refuses. The
  statuses and advisory IDs are logged when not UpToDate; the statuses are selectors, so an entry can still require
  UpToDate.
- TD attributes: DEBUG clear (a debug TD's memory and state are open to the host), MIGRATABLE clear (a migration TD
  could move the TD's state elsewhere), SEPT_VE_DISABLE set (otherwise the host can make private-memory accesses raise
  #VE in the guest, an injection path the guest kernel must handle); PKS and PERFMON may be set (selector
  `tdx:td_attributes`); any other bit is refused (go-tdx-guest `validate`, fixed-0 mask). XFAM within go-tdx-guest's
  fixed masks (0x3 set, nothing outside 0x6DBE7). There is no knob for DEBUG, MIGRATABLE or SEPT_VE_DISABLE (decided
  for v0.2.0). What Linux does with the attribute clear depends on the TDX module (`arch/x86/coco/tdx/tdx.c`,
  `disable_sept_ve()`): on a module without `TDCS_CONFIG_FLEXIBLE_PENDING_VE` a non-debug TD panics at boot ("SEPT #VE
  has to be disabled"); on a module that offers it, the kernel sets `TD_CTLS.PENDING_VE_DISABLE` itself (unless the TD
  is a debug TD) and boots. `TD_CTLS` is not in the quote, so such a TD, protected but with the attribute clear, is
  refused; a knob to accept it would rest on the operator's word, not on evidence, and is not added until such a
  platform is seen. The GCP TDs had SEPT_VE_DISABLE set.
- report_data equals the binding value: the quote commits to the trust domain, the challenge and the exact GPU bytes.
- MRTD is in `allowed_mrtds` (required; `allow_any_mrtd = true` is warned), and RTMR0-3, MRCONFIGID, MROWNER and
  MROWNERCONFIG are in their allow-lists where the operator set one.

**What MRTD and the RTMRs identify.** MRTD is the TDX module's measurement of the TD's initial memory: the virtual
firmware (TDVF/OVMF) and the data the host loads with it. It does not cover the kernel. The guest kernel, initrd and
command line reach the evidence only through the run-time registers, which the firmware extends when it measures the
boot (TDVF maps TPM PCRs onto them: PCR 1 and 7 → RTMR0, firmware configuration and Secure Boot state; PCR 2-6 →
RTMR1, boot loader and kernel images; PCR 8-15 → RTMR2, command line and initrd as the boot loader or EFI stub measures
them; RTMR3 is left to the guest). So the analogue of SNP's measured direct boot is: pin MRTD **and** RTMR0-2 to values
predicted (or recorded once) for an image whose root filesystem is integrity-protected from the measured command line
(dm-verity root hash), with the same rules as §1 "Shown live" (trust bundle and server address inside the image, no
key in the image, no host-controlled input path, no login except whom the image names). Which component lands in
which RTMR depends on the firmware build and the boot path. On the GCP Ubuntu images (CCEL event log, 2026-12-02):
RTMR0 holds the firmware configuration and the UEFI variables (Secure Boot keys, `SbatLevel`, `Boot####`, `BootOrder`);
RTMR1 the disk's GPT and the EFI applications started (shim, GRUB); RTMR2 GRUB's configuration and environment files,
every GRUB command, the kernel image and the kernel command line (no initrd was loaded on these boots); RTMR3 stays
zero. Their root filesystem is not integrity-protected from the command line (`root=PARTUUID=…`, no dm-verity), so
there the RTMRs name the boot chain, not the root filesystem's content.
- An RTMR can only be extended: code running later can change it but not set it to a chosen value, so a pinned value
  means the measured sequence happened and nothing extended the register afterwards. It says nothing about unmeasured
  code that ran after the last measured step: that is why the root filesystem must be integrity-protected.
- **The plugin does not replay the event log** (CCEL). The agent does not send it; the server compares final RTMR
  values only. Policies over individual events (e.g. "any kernel signed by X") are not possible.
- MRCONFIGID, MROWNER and MROWNERCONFIG are set by whoever creates the TD (the host), like SNP's `host_data`: launch
  inputs that identify an image only if measured guest code checks them. They are selectors when non-zero; their
  allow-lists refuse an all-zero entry.
- Configure says, whatever is pinned, that MRTD names the firmware only, and adds when RTMR1 and RTMR2 are not both
  pinned.

**Agent ID (decision for TDX).** `spiffe://<td>/spire/agent/nvidia_gpu_tdx/<hex SHA-256("…/v2/tdx-agent-id" ‖
LV(PPID) ‖ LV(each GPU device identity, sorted))>`, `can_reattest = true` (as decision 1). The PPID comes from the
Intel-signed PCK certificate (per platform), the device identities from the NVIDIA-signed chains (per card). TDX has
no hardware-made per-launch identifier like SNP's report_id; an ID from report_data would be chosen by the guest, one
from MRCONFIGID by the host. So the TDX agent ID names "these GPUs in a TD on this platform": stable across renewals
and relaunches, different for another host or another GPU set. Consequences, which differ from decision 1 (§8):
- `spire-server agent ban` on that ID refuses every later TD on that host with those GPUs, relaunches included,
  whatever image it runs; `evict` lets the next attestation in. Banning one launch is not possible; to exclude an image,
  change the allow-lists.
- Two TDs cannot hold the same passthrough GPU at once, so concurrently running agents do not collide; one TD after
  another with the same GPUs gets the same ID (the later attestation supersedes, as a second attestation within one SNP
  launch does).
- The PPID is a platform identifier. The SPIFFE ID carries only the hash, but since the same platform and GPUs always
  give the same ID, it links every launch on that host (the SNP ID does not).
Kept for v0.2.0 (reviewed): a per-launch ID would need guest-chosen or host-chosen input; the ban semantics are under "Does not prove / limits (TDX)".

**Collateral and freshness.** The server never calls Intel. The operator runs `tdx-collateral fetch` (per FMSPC, or
`-quote` to read FMSPC and CA from a capture) and lists the files in `intel_collateral`; they are checked when loaded
(issuer chains to the pinned root, URLs, document types, FMSPC, one file per FMSPC), and each Intel-signed document
(TCB info, QE identity) must be exactly `{"tcbInfo" | "enclaveIdentity": …, "signature": …}` with no key repeated
anywhere, also across case. Intel's signature covers the raw value under that exact key, while go-tdx-guest and this
plugin decode the body with encoding/json, which matches keys case-insensitively and lets the last one win: without the
shape check, a second, unsigned `"TcbInfo"` or `"EnclaveIdentity"` would pass the signature check and be the copy every
policy decision reads (v0.2.0 review H1, docs/REVIEWS.md; the same parse differential is in go-tdx-guest's `verify`
package). go-tdx-guest checks each
document's nextUpdate at every attestation, so stale collateral **fails closed**: every TDX attestation is refused
until fresh collateral is fetched and the server restarted. The plugin checks the four nextUpdate dates itself first,
so the refusal says what to do: `Intel collateral for FMSPC <fmspc> is not current: <document> was due <time> (<file>);
fetch it again (tdx-collateral fetch) and restart the SPIRE server`. Configure warns when a file is past its nextUpdate
or within 7 days of it; `tdx-collateral check` says when each file stops being current. **No reload (decided for
v0.2.0):** the files are read at Configure only; reloading on a timer or on file change was left out as a moving part
in a security path, and the expiry is visible in advance. **Refresh procedure** (before the date `check` prints; the
TCB info and QE identity are current for about a month after Intel issues them):
`tdx-collateral fetch -fmspc <fmspc> -o <file>.new` (or `-quote <a quote of the platform>`), `tdx-collateral check
<file>.new`, `mv <file>.new <file>` (the path in `intel_collateral`), restart the SPIRE server; `spire-server
validate` with the new file before the restart shows the same checks. Revocation is
therefore as fresh as the last fetch: a PCK revoked after it is accepted until the next fetch, and a TCB recovery that
makes a platform OutOfDate takes effect at the next fetch. Platforms of another FMSPC need their own file.

**Does not prove / limits (TDX):**
- Roots stay with the vendors: Intel's SGX Root CA is embedded and cannot be configured, as NVIDIA's and AMD's.
- Real hardware: one cloud (GCP), one platform family (FMSPC 00806f050000, platform CA), Google's TDVF and the Ubuntu
  boot chain, Hopper GPUs only. Other providers' firmware, FMSPCs and boot chains, and Blackwell under TDX, have not
  been seen. go-tdx-guest's Intel sample quote (SPR E4 platform, 2023) verifies through signatures, chain, CRLs and
  collateral but reaches no TCB level of the sample TCB info and has SEPT_VE_DISABLE clear; the real GCP quotes pass
  end to end.
- Quotes must carry their PCK certificate chain (certification data type 6 wrapping the PCK chain), as quotes from a
  host QGS with Intel's DCAP stack do; quotes with only an encrypted PPID (PCCS lookup) are not supported. go-tdx-guest
  checks the PCK intermediate for the platform CA's name only, so a PCK issued by the processor CA would be refused
  (upstream gap).
- No TDX Connect / TDISP: the GPU is a passthrough device whose evidence the guest relays, exactly as with SNP. With
  TDX Connect the TD could accept the device into its trust boundary with a platform-verified binding (TDISP, IDE link
  encryption), which could change the "GPU evidence says nothing about the platform" limit of §1; nothing of it is
  implemented or tested here.
- The same-trust-domain relay of §1 applies unchanged.
- TD 1.5 and module details (v0.2.0 review I1): MRSERVICETD, which format-5 quotes carry (the measurements of service
  TDs bound to this TD), is neither checked nor a selector (the GCP quotes are format 4). With an
  `allowed_tcb_statuses` other than the default, go-tdx-guest's strict TCB check is off, and with it its TEE_TCB_SVN2
  "relaunch advised" logic; the plugin's own level matching does not consider TEE_TCB_SVN2. go-tdx-guest compares the
  TDX module's signer (MRSIGNERSEAM) and attributes with the TCB info's default `tdxModule` only, not with the matched
  `tdxModuleIdentities` entry (in Intel's TCB info both are Intel's signer).
- `spire-server agent ban` / `evict` (the TDX counterpart of §1's SNP item): the agent ID names the platform (PPID) and
  the exact set of GPU device identities, not a launch. A ban therefore refuses every later attestation from any TD on
  that host with exactly those GPUs, relaunches and other images included, until the agent is evicted; a TD on the same
  host with another GPU set (one card more or less), or the same cards on another host, has another agent ID and is not
  banned. `evict` removes the agent and the next attestation is a new one. Every renewal re-attests with fresh evidence
  (`can_reattest`), so a TD whose measurements, TCB status or GPU appraisal no longer pass loses its identity at its
  next renewal. To exclude an image, change the allow-lists (MRTD, RTMRs); to exclude a card, its reference values.
- go-tdx-guest is pinned at an untagged main commit (`v0.3.2-0.20261126170015-6df265d7c30a`, 2026-11-26) because the
  latest release (v0.3.1) cannot accept a status other than UpToDate, has no level-matching helper and no format-5
  quotes (checked again 2026-12-02: no newer tag, main unchanged; `go.mod` says so next to the requirement). It moves go-configfs-tsm from v0.2.2 to v0.3.2 in the module graph: the SNP agent links it through
  go-sev-guest's client but takes its report through the `/dev/sev-guest` ioctl, as before; the SNP binaries link no
  go-tdx-guest package.
- go-tdx-guest's `verify` and `client` packages point google/logger at the process's standard output in their `init`.
  go-plugin (v1.4.0) reads a plugin's original standard output only for the handshake and discards the rest, so
  go-tdx-guest's own log lines never reach the SPIRE log; the plugin's refusal reasons, which carry go-tdx-guest's
  errors, do.

**Tested (offline).** `pkg/tdx` on go-tdx-guest's Intel-signed sample (`testing/testdata`: `tdx_prod_quote_SPR_E4.dat`
with the TCB info, QE identity and CRLs that `testing.TestGetter` serves): signatures, chain, CRLs and collateral pass;
a body bit flip and expired collateral are refused. On the synthetic PKI (`internal/tdxtest`, labelled synthetic,
Intel's names with the test's own keys, refused under the pinned root): a full pass, wrong report_data, DEBUG, MIGRATABLE,
SEPT_VE_DISABLE clear, unknown attribute or XFAM bits, truncated, oversized and empty quotes, bit flips in the signed
regions, a revoked PCK or intermediate, expired collateral, TCB statuses per level (platform, TDX module, QE; refused by
default, accepted only when listed, Revoked never). `internal/tdxserver` with the real GPU fixtures and synthetic
quotes: pass and selectors, agent ID stability, MRTD/RTMR/MROWNER allow-lists, binding to another trust domain, fewer
or reordered GPUs, replay, SNP evidence, one card twice, no GPU, terse refusals, challenge expiry, every configuration
error. Fuzz targets `FuzzDecodeTDX` and tdxserver's `FuzzAppraise`.

**Tested on real hardware (2026-12-02, GCP TDX + H100).** Two GCP `a3-highgpu-1g` Confidential VMs on two hosts (one
H100 SXM5 each, GPU CC mode on, ready state not set: §11), Ubuntu 24.04 accelerator images for drivers 580 and 595,
SPIRE 1.16.0 server and agent on the VM (so this shows the mechanics; in production the server sits outside the TD),
NVIDIA's RIMs as vendor values with `uncovered_blocks = "report"` (§11), and a policy pinning MRTD and RTMR0-2 to the
values the first boot reported. The agent got quotes of format 4 (4,935 and 4,939 bytes, zero-padded to 8,000) carrying
the PCK chain; FMSPC 00806f050000; platform, TDX module and QE UpToDate, no advisories, TCB evaluation data number 20;
TD attributes SEPT_VE_DISABLE only, XFAM 0x602e7; the same MRTD on both VMs; MROWNER non-zero and different per VM (set
at TD creation by the cloud), MRCONFIGID and RTMR3 zero. Both VMs attested; one VM kept its agent ID across a reboot
(PPID and GPU unchanged; a third boot's recording replays to it too); the CCEL event log replays exactly to the quoted
RTMR0-3 in each of the four boots. Refused live: a wrong RTMR2 pin, the first boot's RTMR1 pin on the second boot,
replay to a new challenge, another trust domain, no driver RIM, the uncovered block under the default, GPU-only
evidence. The recordings are fixtures (`testdata/fixtures/e2e-gcp`, with the live `server.conf`; Intel's collateral in
`testdata/fixtures/intel`): `pkg/tdx` verifies the four real quotes against the real collateral at their recording
times, and refuses a flipped byte in the body or the signature and the collateral a second past its nextUpdate;
`internal/tdxserver` replays the live recordings byte for byte under the live policies to the live agent IDs and `tdx:*`
selectors exactly (`gpu:coverage` aside: synthetic Hopper vendor values), and refuses them for the first boot's RTMR1
pin, a new challenge, another trust domain, the other VM's RTMR pins, expired collateral and GPU-only evidence.

**Pinning the RTMRs of a cloud image (operator guidance, from the GCP run).**
- **RTMR1 changes after the first boot.** On these images cloud-init grows the root partition to the disk during the
  first boot, which rewrites the GPT the firmware measures into RTMR1 (boot 1: the image's 8 GiB layout; boot 2 on:
  the 200 GB disk). Between boot 1 and boot 2 the GPT event is the only event that differs; boots 2 and 3 gave the same
  RTMR1. Pin RTMR1 as observed (or predicted) from the second boot on, and per disk size: the grown partition's size
  is in the measured GPT, so another disk size should give another RTMR1 (inferred, not tried). The first boot is then
  refused; attest after a reboot.
- **RTMR0 and RTMR2 are per image build.** A boot entry (`Boot0004`), GRUB's filesystem UUIDs and the kernel command
  line's `root=PARTUUID=…` are measured, so the two images (driver 580 and 595 families) had different RTMR0-2 under
  the same MRTD. Pin them per image; MRTD alone names Google's TD firmware, not the image.
- **MRTD changes on the provider's schedule.** The three VMs of 2026-12-02 had one MRTD. The VM of 2026-12-28 (the
  same machine type, zone and image family) had another, so a server still pinned to the earlier value refuses it
  (`internal/tdxserver` `TestV030EarlierMRTDPinRefusesTheNewFirmware`). The cause was not determined; a TD firmware
  update by the provider is the likely one. `allowed_mrtds` therefore needs every firmware measurement the fleet may
  boot with, and a way to learn of a new one before the nodes that boot with it are refused.

| selector (type `nvidia_gpu_tdx`) | meaning |
|---|---|
| `tdx:mrtd:<hex>` | TD firmware measurement (not the kernel) |
| `tdx:rtmr0:<hex>` … `tdx:rtmr3:<hex>` | run-time measurement registers (always present; zero when nothing extended them) |
| `tdx:mr_config_id:<hex>` / `tdx:mr_owner:<hex>` / `tdx:mr_owner_config:<hex>` | host-set launch fields (only when non-zero) |
| `tdx:td_attributes:0x<16 hex>` / `tdx:xfam:0x<16 hex>` | TD attributes / XFAM |
| `tdx:tcb_status:<s>` / `tdx:qe_tcb_status:<s>` / `tdx:tdx_module_tcb_status:<s>` | Intel TCB status of the platform / quoting enclave / TDX module (the last only when a module identity applies) |
| `tdx:fmspc:<hex>` | platform family |
| `gpu:*` | as in §3 |

## 13. Min-SVN records and the NVDAOD opaque-data layout (2026-12-02)

**Why.** On GCP G4 (`g4-standard-48` Confidential VM, plain AMD SEV) an RTX PRO 6000 Blackwell Server Edition with VBIOS
98.02.C4.00.02 and driver 595.91.07 has a VBIOS RIM on NVIDIA's service, `NV_GPU_VBIOS_G153_0210_895_9802C40002`
(last_updated 2026-10-30), that contains a resource the converter did not understand: `type="Measurement" index="4133" …
ns3:minSvn="…" ns3:includeInResult="True" name="FSP_UCODE_MIN_SVN"`, with no Hash0. `nvgpu-refvals fetch` failed on it
(`resource index "4133"`), and so did NVIDIA's deprecated Python verifier (nv-local-gpu-verifier 2.7.3). The older
Server Edition VBIOS RIM (98.02.8D.00.01) has no such resource.

**Reference semantics.** NVIDIA's attestation SDK (github.com/NVIDIA/attestation-sdk, Apache-2.0, commit 14ac893 of
2026-12-01), reimplemented in Go (no code copied), with the files cited in `pkg/nvgpu/opaque.go`,
`pkg/refvals/minsvn.go` and `pkg/refvals/rim.go`:
- *RIM* (`nv-attestation-sdk-cpp/src/rim.cpp` `get_opaque_records`, `include/nv_attestation/rim.h`): a Resource with
  index ≥ 0x1000 (`OPAQUE_DATA_RIM_INDEX_BASE`) is an opaque-data record for report opaque field index − 0x1000 (4133 →
  field 37); an index above 0x1000 + 0xFFFF is an error, even on an inactive record; only `active="True"` records count;
  `ns3:minSvn` (namespace `https://docs.nvidia.com/attestation/specs/latest/opaque-data.html`, a decimal u64) and `name`
  are required, a Hash0 is not valid there; `ns3:includeInResult="True"` is optional. Measurement parsing skips these
  indexes.
- *Report* (`src/spdm/spdm_opaque_data_parser.cpp`, `include/nv_attestation/spdm/spdm_opaque_data_parser.hpp`,
  `src/gpu/spdm/gpu_opaque_data_parser.cpp`): the opaque data is either **legacy** (entries of type u16, size u16, data)
  or **NVDAOD**: the magic `NVDAOD`, profile u16 LE at offset 6 (must be 0), major u8 at 8, minor u8 at 9, a 12-byte
  header, then entries of type u16, **value type** u16, size u16, data (all LE). The opaque-data version is the NVDAOD
  major (an entry of type 34 is then ignored for it) or, in legacy data, field 34; above 2 the report is refused.
  Truncated headers or entries and trailing bytes are errors; unknown types are kept with their value type.
- *Appraisal* (`src/gpu/verify.cpp`): `check_opaque_records_conflict`: the same field type or name in both the driver
  and the VBIOS RIM is an error. `compare_opaque_data` / `read_opaque_u16`: for each record the report's field must
  exist, be exactly 2 bytes and have value type 0x87 (`MIN_SVN_OPAQUE_VALUE_TYPE`), and its u16 LE value must be ≥
  `minSvn`; otherwise it is a mismatch and the measurement result fails. **A missing field is a mismatch**, and so is
  any field of a legacy report (it has no value type). With `includeInResult` the runtime value is a claim.

**What this plugin does.**
- `pkg/nvgpu` parses both layouts with those bounds (also the SDK's size rules for the measurement-count and switch-PDI
  arrays) and returns, as signed facts, the layout and header version (`OpaqueFormat`), the opaque-data version
  (`OpaqueVersion`) and every opaque field with its value type (`Opaque`). All earlier checks (FWID, identity fields,
  the Hopper chip fallback, duplicates, bounds) run on both layouts. Stricter than the SDK: a field type given twice is
  refused (the SDK keeps the last one).
- `pkg/refvals.ConvertRIM` (used by `nvgpu-refvals fetch` and `convert`) keeps a RIM's records next to its digests; the
  file layout is in §4. Stricter than the SDK, all fail-closed: a Hash on an opaque record is refused even next to a
  `minSvn` (the SDK ignores it), `minSvn` must be plain digits (the SDK's `strtoull` also takes a sign or blanks),
  `includeInResult` must be `True` or `False` in the ns3 namespace (the SDK treats anything else as false), the name
  must be 1-64 of `A-Za-z0-9_.-` (it becomes part of a selector; the SDK only requires it), and a field type or name
  given twice in one RIM is refused (the SDK would enforce both). `FromRIM` (digests only) refuses a RIM with records
  instead of dropping them; `refvals.Load`/`Parse` likewise refuse a file with records (`LoadRefs` reads them).
- The appraisal (`refvals.Refs.AppraiseGPU`, used by `pkg/gpuattest` and all three server plugins) enforces every record
  of the values in use (the vendor driver value, and the VBIOS value chosen by §4's precedence), driver records first,
  with exactly the SDK's rules above, after the measurement checks; any failure fails the GPU and so the node. The
  reason names the record, the field, the value it came from, the floor and the runtime value or what is missing, e.g.
  `min-SVN FSP_UCODE_MIN_SVN (opaque field 37, from nvidia/rim/NV_GPU_VBIOS_…) requires SVN >= N: the report has no
  field 37 because it uses the legacy opaque-data layout (no NVDAOD header, no value types), which cannot carry a
  min-SVN field: NVIDIA's RIM requires the field, and driver 595.91.07 does not emit it`.
- A record with `includeInResult` makes the GPU's runtime value the selector `gpu:svn:<name>:<value>` (§3; one per
  distinct value on the node, like `gpu:vbios`; an entry cannot express "at least": the floor is the record's job).
- **Owner values may carry min-SVN records** (same layout, hand-written: `nvgpu-refvals enroll` writes digests only).
  They are enforced when that owner VBIOS value is the one in use; records on an owner driver value are never used,
  like owner driver values. With `owner_values = "supplement"` an owner VBIOS value's records also apply next to a
  vendor value's (§4). An owner record can only add a refusal, never relax a vendor one: an owner value is either the
  VBIOS value where no usable vendor value exists, or (supplement) an extra check on top of it.

**The G4 finding, stated exactly.** The G4 card's report (driver 595.91.07) is in the **legacy** layout, opaque-data
version 1, and has **no field 37** (`gpu/g4-se-c01`, `TestG4LegacyOpaqueFormatNoField37`); the lab's Server Edition and
the GCP H100 reports are legacy too. Under NVIDIA's own current semantics a missing field is a mismatch, so **NVIDIA's
SDK @14ac893 refuses this card with driver 595.91.07** when its VBIOS RIM is used (read from the SDK's code above; the
SDK itself was not run on it), and so does this plugin now: offline
with NVIDIA's real RIMs (fetched for that test, not kept in this repository), every block of NVIDIA's VBIOS value (19) and driver
value (22) matches the capture, and the card is refused only for field 37. The RIM is not defective; it requires a field
this driver does not emit. **A newer driver does (observed 2026-12-02):** on a second G4 card (VBIOS 98.02.AF.00.0D),
in one VM, driver 595.91.07 reported the legacy layout with no field 37, and after replacing it with NVIDIA's open driver
620.70.10 (CUDA repository) the same card reported **NVDAOD 2.0 with field 37 = SVN 3, value type 0x87**, which meets
the floor of 3 (`gpu/g4-se-drv595-c01`, `gpu/g4-se-drv620-c01`; `TestG4DriverDecidesTheOpaqueLayout`,
`TestG4_DriverUpgradeMeetsMinSVN`). Its VBIOS measurements are identical under both drivers. So the layout is the
driver's, and the remedy for the refused card is a driver upgrade, not an exception. Which driver first emits NVDAOD
is known only to come after 615.71.09 (the lab Blackwell captures under it are legacy) and no later than 620.70.10
(615.71.10 also has a Blackwell driver RIM; not tested). On Hopper it was seen on 2026-12-28: an H100 under driver
595.112.07 reported NVDAOD 2.0 with field 37 = SVN 4, where H100s with the same VBIOS reported the legacy layout
under 595.91.07 and 580.178.04 (`gpu/h100-595112-c01`, `TestH100DriverDecidesTheOpaqueLayout`). The 595 branch thus
changed layout in a later release than 595.91.07, while 615.71.09 is still legacy: the layout follows the driver
release, not the version order across branches. NVIDIA's RIMs for that H100 carry no min-SVN record. That G4 card's
own VBIOS RIM has no min-SVN record, so it passes NVIDIA's values under either driver; live with 620.70.10 and NVIDIA's
real RIMs, the `nvidia_gpu` attestor attested it (24/24, five refusal cases refused, the real spire-agent attested).
Not a bypass: with NVIDIA's values the card is refused, with the reason. An operator who accepts such a card
anyway leaves NVIDIA's VBIOS value out and enrols the card as owner; it then attests as `gpu:endorser:owner`, which is
the operator's decision and visible as such (`TestG4_INFO_OwnerValueDoesNotOverrideVendorMinSVN`). Live on 2026-12-02
the GPU-only attestor ran that way on the first G4 VM, the 98.02.C4.00.02 card (owner enrolment standing in for the
VBIOS RIM the converter could not read before §13; driver RIM 22/22; 24 live attestations per phase, ready state unset
and set, the refusal cases refused).

**Tested.** Two real NVDAOD reports are in the fixtures (`gpu/g4-se-drv620-c01`, Blackwell, and `gpu/h100-595112-c01`,
Hopper, above); the other NVDAOD cases (every
refusal) are validly signed reports of the synthetic device PKI (`internal/bttest`) built from real captures, and every RIM in the tests is synthetic XML in
NVIDIA's shape with made-up floors (`internal/testrefs.RIMDoc`). `pkg/nvgpu`: both layouts give the same facts
(Blackwell and the Hopper path), value types are kept, header profile ≠ 0, version 3, a header cut short, entries cut
short and trailing bytes are refused, the version source (type 34 ignored in NVDAOD), and the identity/FWID checks in
NVDAOD. `pkg/refvals`: conversion (active and inactive records, index range, missing or malformed `minSvn`, Hash0,
namespaces, names, duplicates), the file format (round trip, old files unchanged, strict records), and the appraisal
rules (at and above the floor, below, value type, size, missing, legacy, conflict, which values' records apply).
`pkg/gpuattest` and `internal/gpuserver`: the real G4 capture (both phases) passes without a record and is refused
with the reason with one, through the production `nvidia_gpu` plugin as well; synthetic NVDAOD reports pass at and
above the floor with their `gpu:svn` selector and are refused below it, on value type 0x86 or 0, on 1 or 3 bytes and
when field 37 is missing. Fuzz targets: `FuzzParseOpaque`, `FuzzSignedNVDAOD`, `FuzzConvertRIM`, `FuzzParseRefs`.

## 14. Revocation (v0.3.0)

Until v0.3.0 a certificate chain that verified to a vendor root was accepted whatever the vendor had since said about
it (except Intel's, whose CRLs are part of the TDX collateral, §12). v0.3.0 adds the two checks the vendors make
possible, both optional and both off by default:

| | `amd_crl` | `gpu_ocsp` |
|---|---|---|
| attestors | `nvidia_gpu_snp` | all three |
| vendor source | AMD's certificate revocation list for the product line, on the Key Distribution Service | NVIDIA's OCSP responder, `https://ocsp.ndis.nvidia.com/` |
| certificates covered | the ASK (the intermediate key that signs VCEKs) | per GPU: the device identity certificate and NVIDIA's intermediate CAs |
| not covered | the chip's VCEK (AMD publishes no such list) | the leaf (issued by the card at boot), the pinned root |
| who fetches, when | the operator, with `snp-crl fetch`, before the list's nextUpdate | the agent, at every attestation |
| freshness | the list's validity window (46 days in the lists seen) | this attestation: the responses carry its nonce |
| server network calls | none | none |
| when the status is unavailable | every SNP attestation is refused once the list has expired | the agent's attestation fails; the server refuses under `"require"` |

Neither check replaces a chain check; both run after the chain verified to the pinned root.

### 14.1 AMD: `amd_crl`

**What AMD publishes.** For each product line the ARK signs one CRL (RSASSA-PSS with SHA-384) at
`https://kdsintf.amd.com/vcek/v1/<line>/crl`, the address in the ASK's CRL distribution point. It lists revoked
intermediate certificates: the ASK that signs VCEKs and the ASVK that signs VLEKs. On 2026-12-28 the lists for Milan,
Genoa and Turin were issued 2026-11-24 with nextUpdate 2027-01-09; Milan's and Turin's were empty, Genoa's named one
certificate (serial 0x020001, revoked 2022-10-31), which is not the Genoa ASK that go-sev-guest embeds and every
attestation must chain to (serial 0x020002). Siena and Bergamo chips are signed under the Genoa ARK and ASK, so the
Genoa list covers them. AMD publishes no list of revoked VCEKs: a chip's key is derived from its TCB, and AMD answers a
firmware compromise by raising the TCB, not by revoking keys one by one.

**Which certificates the check is about.** Not simply the ones in `ask_path` and `ark_path`. For Milan, Genoa and
Turin reports go-sev-guest verifies the VCEK against the ARK and ASK it carries for the product line and does not
look at the certificates handed to it; only this plugin's Siena/Bergamo path compares the files with them. The chain
that verifies a report is therefore the one the server carries for `amd_product`, and the revocation check is tied to
it: the list must carry the signature of that ARK, and the certificate looked up is that ASK. With `amd_crl` set,
`ark_path` and `ask_path` must be those two certificates and `vcek_path` must carry that ASK's signature; anything
else is a configuration error. (Without `amd_crl`, files that differ give a warning: they are not what a report is
verified against.) The pre-release review found the check anchored on the files alone, finding V1 in
docs/REVIEWS.md.

**What the server does.** With `amd_crl = "<file>"`:
- at Configure the file is parsed (DER or PEM, at most 1 MiB, nothing after the list) and its signature verified with
  the ARK of `amd_product`. The list must be a complete list of that ARK's revocations: a delta list, a list for one
  distribution point, an entry about another issuer's certificate and an unknown critical extension are refused
  (RFC 5280 §5.2). A list of another product line, a list signed by anything else, or a list that names the ASK,
  whether or not that list is still current, is a configuration error and the server does not start;
- at every attestation the list must be current (thisUpdate ≤ now < nextUpdate) and the ASK's serial must not be on
  it. Otherwise the attestation is refused with `SNP revocation check: …`;
- a list that has expired is a warning at Configure and a refusal at every attestation after it, like stale Intel
  collateral (§12): the check fails closed. Configure also warns when the list expires within 7 days. Refreshing is a
  fetch into a new file, `snp-crl check`, a move over the old file and a server restart. `snp-crl fetch` writes a
  list that names the ASK and exits with an error, so that the list reaches the server and stops it.

**What a pass adds.** AMD had not revoked the intermediate key of this product line when the list was issued, and the
list is one AMD still stands behind. That is the event the list exists for: the compromise of an ASK, after which
every VCEK chain under it is worthless.

**What it does not cover.**
- *A single chip.* A VCEK whose key was extracted from one machine stays valid until AMD's TCB for that product line
  moves, and this plugin has no TCB floor (§1). The CRL does not change that.
- *Freshness beyond the file.* A revocation AMD publishes today reaches the server at the operator's next fetch. The
  window is the operator's fetch interval, bounded by the list's own nextUpdate.
- *VLEK.* The plugin verifies VCEK chains only; the ASVK entries of the list are not looked at.
- *The ARK.* A root cannot be revoked by its own list; it is pinned.

**Tested, and validated on one platform.** The check ran on AMD's real lists (`testdata/fixtures/amd-crl`). `pkg/snp`: the lab's
recorded report and chain pass under the Genoa list; the serial AMD revoked in 2022, presented as the ASK, is refused
with AMD's revocation date; a list is refused under another product line's ARK, when it only carries the ARK's name
over another key, with any changed byte, outside its validity window, in another PEM type, with data after it (PEM
or DER), with an extension that changes its meaning and above the size bound; a certificate of another issuer is not
covered by a list. The path go-sev-guest takes for Milan, Genoa and Turin is tested with that library's own recorded
Milan attestation: it passes with Milan's chain and list, and is refused with another product line's files and list,
with a self-made ARK and list, and with another certificate in the ASK file. `internal/server`: the recorded
attestations pass through the production plugin with the list, an expired list refuses every one of them and warns at
Configure, the configuration errors, and a server without `amd_crl` behaves as v0.2.0. `cmd/snp-crl`: fetch writes
nothing it cannot verify, and writes a list that names the ASK. Fuzz target `FuzzParseCRL`. Validated on one platform
(docs/VALIDATION.md row 6: the lab's EPYC 8124P with AMD's Genoa list, 2026-12-29, the v0.3.0 release binaries):
every live `nvidia_gpu_snp` server of that run had `amd_crl` set, a server given Milan's list did not start, and the
recordings replay with the list in force (`internal/server` `TestLiveV030*`). No test has a
list in which the ARK revokes the current ASK with AMD's signature: only AMD can sign one. The tests that need such a
list place it past the signature check, or use the certificate AMD did revoke in 2022.

### 14.2 NVIDIA: `gpu_ocsp`

**What NVIDIA publishes.** An OCSP responder (RFC 6960) that answers one certificate per request. Observed on
2026-12-28 for the chains of the lab boards and the Google Cloud cards: the request names the certificate by SHA-384
hashes of its issuer's name and key and by its serial; the response is about 1 KiB, signed ecdsa-with-SHA384 by a
responder certificate embedded in it, echoes the request's nonce, and is valid for 24 hours (`thisUpdate` = the time
of the request, `nextUpdate` = 24 hours later). Each responder certificate is issued **directly by the CA that issued
the certificate in question** (RFC 6960 §4.2.2.2), carries the OCSP-signing extended key usage, is not a CA, and has a
lifetime of years:

| certificate asked about | its issuer | responder seen |
|---|---|---|
| device identity (`GB20X A01 GSP BROM`) | NVIDIA GB202 Provisioner ICA 00000 | NVIDIA OCSP Responder L3 GB202 ICA 00000 |
| NVIDIA GB202 Provisioner ICA 00000 | NVIDIA GB20X Identity | NVIDIA OCSP Responder L2 GB20X Identity |
| device identity (`GH100 A01 GSP BROM`) | NVIDIA GH100 Provisioner ICA 1 | NVIDIA OCSP Responder L3 GH100 ICA1 Identity |
| NVIDIA GH100 Provisioner ICA 1 | NVIDIA GH100 Identity | NVIDIA OCSP Responder L2 GH100 Identity |
| NVIDIA GB20X Identity, NVIDIA GH100 Identity | NVIDIA Device Identity CA (the pinned root) | NVIDIA OCSP Responder L1-A 02 |

**The exchange.**
```
agent, gpu_ocsp = true    after the GPU reports are collected, before the CPU report is requested:
                          OCSP nonce = SHA-256("spire-nvidia-gpu-attestor/v2/ocsp-nonce" ‖ LV(GPU nonce))
                          for every GPU, for every certificate C between its leaf and the root, with issuer I:
                            POST <responder>   OCSPRequest{ CertID{SHA-384, H(I.subject), H(I.key), C.serial}, nonce }
                            verify the response exactly as the server will (below); any failure fails the attestation
                          gpus[i].ocsp = [response for the device certificate, …, response for the CA under the root]
server, gpu_ocsp = accept | require
                          per GPU, after its report and chain verified and before its firmware is appraised:
                            verify gpus[i].ocsp against the chain the server itself verified, with the nonce the server
                            derives from its own challenge
                          all GPUs checked → selector gpu:ocsp:good
```
The GPU nonce is §2's, so the OCSP nonce commits to the trust domain and the server's challenge through it, under its
own domain string; NVIDIA receives a hash from which neither can be recovered. One request is made per device
certificate and one per distinct intermediate CA of an attestation (a node with one GPU makes three requests, with two
GPUs of one family four, with eight ten). The agent gives one exchange 10 seconds and all of them 30, inside the
server's one-minute challenge timeout.

**What the server verifies** (`pkg/nvocsp`, the same function on the agent). For each certificate, in chain order:
1. the response is a successful basic OCSP response, at most 4 KiB, and is byte for byte the DER encoding of what was
   parsed from it. Go's `encoding/asn1` ignores the length of an explicit tag and elements after the ones it knows, and
   the envelope around the signed data is not signed. Besides the signature, that envelope may hold the signature
   algorithm without parameters and at most four certificates, each signed by the issuing CA or the CA's own; an
   element that is no certificate, or a certificate of another issuer, is refused;
2. it holds exactly one certificate status, and that status names this certificate: SHA-384, the hashes of the name
   and the key of the issuer the server verified, and the serial. A response about the same serial under another CA,
   about another serial, or with a second status is refused;
3. the status is `good`. `revoked` is refused whatever the reason, **certificateHold included**, and so is `unknown`.
   The status is one element, read by its tag: a response cannot carry two;
4. the response carries exactly one nonce extension and it equals the nonce of this attestation; an unknown critical
   extension is refused;
5. `thisUpdate` and `producedAt` are not more than 5 minutes ahead of the server's clock, and `nextUpdate`, when
   present, is still ahead;
6. the signature is ecdsa-with-SHA384 with a P-384 key that belongs either to the issuer itself or to a certificate
   embedded in the response (at most four) that the issuer signed directly, that names OCSP signing among its extended
   key usages and that is valid now. No other path is accepted: not the device's own key, not a certificate issued by
   the device (a device identity certificate is a CA), not a responder of another branch of NVIDIA's hierarchy, not
   the root for a certificate the root did not issue.

The responses of a GPU must be exactly as many as its chain has certificates between leaf and root (three in every
chain seen; at most seven). With several GPUs it is all or none: evidence with responses for some GPUs only is
refused. The check runs before the appraisal, so a revoked card is refused as revoked even when its firmware would
also have been refused.

**Server settings.**

| `gpu_ocsp` | evidence without responses | evidence with responses |
|---|---|---|
| `"off"` (default) | as v0.2.0 | the responses are ignored, not even parsed beyond the wire bounds; no selector |
| `"accept"` | admitted, no `gpu:ocsp:good` | every response must verify, or the node is refused; then `gpu:ocsp:good` |
| `"require"` | refused | every response must verify, or the node is refused; then `gpu:ocsp:good` |

Under `"accept"` the check is the node's choice: a node with a revoked card staples nothing and is admitted without
the selector. `"accept"` therefore enforces revocation only through registration entries that pin `gpu:ocsp:good`,
and Configure says so. `"require"` enforces it for every node of that server.

**What `gpu:ocsp:good` proves.** For every GPU of the node, NVIDIA's responder for each CA in the chain stated, in a
response made for this attestation, that the certificate that CA issued is not revoked: the card's device identity
certificate and each NVIDIA CA above it up to the root.

**What it does not prove.**
- *That NVIDIA issued the device.* NVIDIA documents that its responder answers `good` for a device serial it does
  not know when the issuer is valid (NVIDIA Attestation documentation, "OCSP responses"). The chain signature already
  shows that NVIDIA issued the certificate; the status adds "not revoked", nothing else. This was read in NVIDIA's
  documentation and not probed against the responder.
- *Anything about the leaf.* The leaf (the GSP FMC alias certificate, issued by the card when it boots) has no OCSP
  status; NVIDIA's own verifiers skip it as well. What the leaf attests is appraised through its FWID and the
  measurements.
- *That the responder is sound.* The responder certificates name ocsp-nocheck and are not checked for revocation, as
  RFC 6960 allows; they are valid for three to four years (the five seen expire between 2027-11-13 and 2029-09-30).
  A compromised responder key of a CA can state `good` for that CA's certificates until it expires or NVIDIA replaces
  the CA.
- *That NVIDIA's reference values are current.* RIM signing certificates have their own revocation status, which is
  not checked (§1, limits).
- *A choice about held certificates.* NVIDIA's own verifiers have an opt-in to accept a certificate whose status is
  `revoked` with the reason `certificateHold`. This verifier has no such setting: a held certificate is refused.

**Why the responses are outside the CPU binding.** The CPU report commits to the GPU reports and chains (§2), not to
the stapled responses. They need no such commitment: each is NVIDIA's signed statement about a certificate, and it
names this attestation through the nonce, so a response cannot be moved between attestations, and one made by anyone
else for the same nonce says the same thing. Whoever relays the evidence can remove the responses, which `"require"`
refuses and `"accept"` shows as a missing selector; nobody without NVIDIA's responder keys can add one. Keeping them
out of the binding also keeps wire format 2 unchanged.

**Costs.**
- *Availability.* An agent with `gpu_ocsp = true` fails its attestation, initial or renewal, when the responder is
  unreachable, slow or wrong. The failure is the agent's (`collect evidence: OCSP responses for the GPU certificates:
  …`) and names the certificate. SPIRE re-attests on renewal (§3), so the dependency is permanent, not a boot-time one.
- *Privacy.* Each request tells NVIDIA the certificate serial, which is the card's identity, with the agent's source
  address and the time. `gpu_ocsp_url` can point the agent at a forwarding proxy (HTTPS only); a response is verified
  by its signature wherever it came through.
- *Size and time.* Three responses add about 4.3 KiB of base64 per GPU to the evidence. Round trips measured from the
  development machine on 2026-12-28 took 70 to 215 ms per request. In the live run of that day (a Google Cloud VM,
  docs/VALIDATION.md row 5) the three exchanges of one GPU took 244 to 318 ms together, median about 260 ms, which
  raised the median attestation from 46 to 323 ms (`nvidia_gpu`) and from 84 to 349 ms (`nvidia_gpu_tdx`).
- *The agent's trust in the network path.* None: redirects are followed over HTTPS and on the configured responder's
  host only, at most three, so the request, which names the device, is not sent on to another host; a response over
  4 KiB is not read, and nothing is accepted that does not verify under the pinned root.

**Compatibility.** The field is optional and the wire format number is unchanged.

| agent | server | result |
|---|---|---|
| v0.3.0, `gpu_ocsp` off | v0.2.0 or v0.3.0 | as before |
| v0.2.0 | v0.3.0 `"off"` or `"accept"` | as before |
| v0.2.0 | v0.3.0 `"require"` | refused: no responses |
| v0.3.0, `gpu_ocsp = true` | v0.3.0 | checked under `"accept"` and `"require"`, ignored under `"off"` |
| v0.3.0, `gpu_ocsp = true` | v0.2.0 | refused: the v0.2.0 decoder knows no `ocsp` key |

So the order of a rollout is: servers to v0.3.0 with `"accept"`, agents to v0.3.0 with `gpu_ocsp = true`, then
`"require"`.

**Compared with NVIDIA's verifiers** (from reading their sources on 2026-12-27, with AI assistance; they were not run
for this comparison). NVIDIA's Python verifier (nvtrust) checks the same certificates, skips the leaf and the root,
sends a nonce and refuses `unknown` and `revoked`, with an opt-in for `certificateHold`; it does not check the
response's validity window. NVIDIA's C++ attestation SDK fetches and caches responses and leaves acceptance to its
policy layer. This implementation adds the validity window, the canonical-encoding rule and the all-or-none rule, has
no hold opt-in and no cache, and moves the fetch to the agent so that the verifier stays offline.

**Tested and validated.** `pkg/nvocsp`: every rule above on a synthetic device PKI with its own responder
(`internal/bttest`), 56 cases on a single response, and on NVIDIA's real responses (`testdata/fixtures/ocsp`, eight groups):
each verifies under the embedded root only, every single-bit change to a real response is refused, and the responder
certificates are the ones in the table. `pkg/gpuattest`, `pkg/evidence`, the three agents (`internal/agenttest`) and
`internal/crosscheck`: the setting matrix on all three attestors with recorded live attestations and the real
responses fetched for their challenges, the refusals, the wire bounds, and the loop from each real agent plugin
through a local responder to each real server plugin. Fuzz target `FuzzVerify`. A revoked certificate has only been
seen in the synthetic PKI: NVIDIA's responder has stated `good` for every certificate asked about.

Validated on one platform (docs/VALIDATION.md row 5: Google Cloud, Intel TDX, one H100; `nvidia_gpu_tdx` and
`nvidia_gpu`, 2026-12-28, the v0.3.0 code): the three server modes, real spire-agents with `gpu_ocsp = true` through
two renewals, a workload identity through a node entry on `gpu:ocsp:good`, and 27 refusals. The recordings of that
run carry the responses the agent side stapled at attestation time; `internal/tdxserver`, `internal/gpuserver`
(`TestV030*`) and `cmd/nvgpu-ocsp` replay them to the live server's selectors and to its refusal, word for word.
Validated on a second platform (row 6: the lab's SEV-SNP host with the two RTX PRO 6000 Blackwell boards, alone and
both in one guest, 2026-12-29, the v0.3.0 release binaries of `nvidia_gpu_snp`): the three server modes, real
spire-agents through two renewals, a workload identity through `gpu:ocsp:good`, and the same refusal cases, among
them responses for one of two boards only; `internal/server` `TestLiveV030*` replays those recordings.

### 14.3 The designs considered

Since v0.1.0 the server has verified with no vendor service in its path: reference values and Intel's collateral are
files the operator fetched beforehand. Revocation is the first check whose plain form breaks that, because the plain
form is a verifier that asks the vendor about the certificate in front of it. The question for both vendors was
therefore who asks, and when. What was weighed, and what decided it:

**The GPU certificates.** NVIDIA states the status of one certificate per OCSP request, and an answer is valid for 24
hours (§14.2).

| design | in its favour | what decided |
|---|---|---|
| The server asks NVIDIA's responder at attestation time. NVIDIA's own verifiers work this way. | The agent does not change. NVIDIA sees the server's address, not each node's. | Not chosen. Every SPIRE server would need a route to NVIDIA at each attestation and renewal, and a server on an isolated network could not run the check at all. |
| The statuses are fetched ahead of time and kept in a cache or a file, as reference values are. | The server stays offline. | Not chosen. A stored answer can be a day old and says nothing about this attestation, and whoever fills the store needs either the server's route to NVIDIA again or a list of every card before it attests. |
| The agent asks, with a nonce derived from the server's challenge, and staples the answers to its evidence. The server verifies them offline. | The server stays offline, the status is as fresh as the attestation, and there is no store to keep. | Chosen (§8, decision 11). |

Stapling is the idea TLS uses for the same problem, with the nonce added. It is sound although the agent is the party
under suspicion: an answer is NVIDIA's signed statement about a named certificate, so the agent cannot make one, and
the nonce ties it to this attestation, so the agent cannot reuse one. What the agent can do is leave the answers out,
which is why the server has an enforcing mode (`"require"`) next to the rollout mode (§8, decision 12). The price is
in §14.2, "Costs": the route to NVIDIA moves to the agent, which needs it at every attestation and renewal, and
NVIDIA learns each node's address together with the card's serial unless the requests go through a proxy.

**AMD's intermediate key.** AMD publishes one signed list per product line. It names intermediate keys only, is the
same for every node and is valid for weeks (§14.1).

| design | in its favour | what decided |
|---|---|---|
| The server downloads the list from AMD's Key Distribution Service, at start or on a timer. | No step for the operator. | Not chosen. The server would need a route to AMD, for a list that changes rarely and is valid for weeks. |
| The operator fetches the list into a file with `snp-crl fetch`. The server verifies it at Configure and requires it to be current at every attestation. | The server stays offline, and the handling is the one Intel's collateral already has (§12). | Chosen. The cost: the file must be refreshed before it expires, or every SNP attestation is refused. |

Stapling would add nothing here: the list does not name an attestation, so there is nothing for a nonce to bind.

**Three smaller choices.**
- *Off by default.* An upgrade changes no verdict; turning a check on is the operator's decision, with its costs.
- *No soft failure.* Neither check turns into a pass when the status cannot be had: an agent with `gpu_ocsp = true`
  sends no evidence without its answers, and an expired AMD list refuses every SNP attestation.
- *No setting for held certificates.* NVIDIA's verifiers can be told to accept a certificate on hold; this verifier
  refuses it (§14.2).

## 15. The attestation in transit, and post-quantum cryptography

**What carries the evidence.** The plugins open no network listener and make no connection to each other. Each is a
child process of its SPIRE agent or server and talks to it over a local socket (go-plugin, gRPC). The evidence
travels inside SPIRE's own `AttestAgent` RPC: TLS from the agent to the server, with the server authenticated by the
trust bundle the agent was given and the agent not authenticated at all (it has no identity yet; the evidence is
what stands for the node). From the node SVID on, SPIRE uses mutual TLS. The only connections the code of this
repository opens are outbound HTTPS: the operator's tools to the vendors' services, and, with `gpu_ocsp = true`, the
agent to NVIDIA's responder (§14.2).

**What the verdict rests on.** Not on that channel. The evidence is signed by the hardware vendors' keys and bound
to the server's challenge and trust domain (§2), so a party on the network path can neither alter it nor reuse it;
it can read it, and so learn the device identities in it.

**Post-quantum, stated exactly.**
- *Key exchange of the attestation RPC: SPIRE's and Go's, and already hybrid.* SPIRE and `tools/attest-probe` are Go
  programs, and Go's TLS offers the hybrid group X25519MLKEM768 by default. Measured on 2026-12-28 (docs/VALIDATION.md
  row 5): every attestation against a SPIRE 1.16.0 server with default settings negotiated TLS 1.3 with
  X25519MLKEM768, and a client offering classical groups only was served with P-384. With SPIRE's experimental
  server setting `require_pq_kem = true` (accepted by 1.16.0 and 1.17.0) both attestors attested over
  X25519MLKEM768, real 1.17.0 agents included, and the classical-only client was refused in the TLS handshake. The
  plugins neither enable nor prevent this.
- *Signatures of the evidence: classical, and not the plugins' to change.* NVIDIA signs device certificates, reports
  and OCSP responses with ECDSA P-384; AMD signs the ARK and ASK with RSA-4096 (RSASSA-PSS) and the VCEK and report
  with ECDSA P-384; Intel signs PCK certificates, quotes and collateral with ECDSA P-256. These keys live in the
  vendors' hardware and PKIs. An attacker able to forge them defeats the attestation whatever protects the channel;
  a post-quantum key exchange does not change that.
- *SVIDs.* The key types of the identities SPIRE issues, post-quantum ones included where a SPIRE version offers
  them, are SPIRE settings. The plugins return an agent ID and selectors and take no part in signing.

So the accurate claim is: the plugins run unchanged under a SPIRE deployment that requires a post-quantum key
exchange; the attestation evidence is as quantum-resistant as the vendors' signatures, which today are not.
