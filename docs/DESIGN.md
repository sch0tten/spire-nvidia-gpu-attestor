# Design — nvidia_gpu_snp node attestor (milestone 2 + battle-test fixes + measured-boot run, 2026-11-30)

Facts and structure. Status: milestone 2 ran live in SPIRE v1.16.0 (server on one host, agents inside SEV-SNP guests
on an EPYC 8124P Siena with both RTX PRO 6000 Blackwell boards, alone and together); three of those live attestations
are end-to-end test fixtures. An independent adversarial review (battle test, same day) found no way past the
cryptographic checks and eight findings; this version addresses them. It changes the wire format (§2, format 2), which
then ran live (same day) in a measured-boot SEV-SNP guest whose launch measurement names its kernel, initrd, command
line and, through the dm-verity root hash on that command line, its root filesystem (§1 "Shown live"); those three
attestations are the format-2 fixtures (§10).

The plugin verifies attestation evidence only: it does not enable confidential computing on any device, change device
configuration or bypass any vendor check.

## 1. What a pass proves, and what it does not

**Proves:**
- An AMD SEV-SNP report that verifies (VCEK → ASK → ARK, AMD's roots), requested at VMPL 0, with debug and migration
  agent off, whose launch measurement is in `allowed_snp_measurements`, and whose launch identity fields (`host_data`,
  ID key and author key digests, family and image ID) are in their allow-lists where the operator set one. All of them
  are selectors (identity fields only when non-zero).
- Every GPU presented is a genuine NVIDIA device (chain to the pinned NVIDIA Device Identity CA), the report is signed
  by its device key, fresh for this challenge and this trust domain, and its VBIOS + driver measurements equal the
  reference values: NVIDIA's RIM (`vendor`) or, where NVIDIA publishes no VBIOS RIM, the owner's enrolment (`owner`:
  the operator's own measurement of their own card). By default every non-zero measured block must be covered by a
  reference value (`uncovered_blocks = "refuse"`, §4).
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
- No revocation check (no NVIDIA OCSP, no AMD CRL) unless an offline snapshot is added later.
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
    `feature_flag` 0, `cpr_info` 0, …): no field we can read names the mode. The measurements differ in blocks 13 and
    16 (VBIOS) and 49, 50 and 54 (driver), the same in three captures over two launches. Refused live with
    `measurement mismatch in blocks [13 16 49 50 54]`.
  - What refuses devtools is the reference values. NVIDIA's driver RIM for 615.71.09 lists one value for blocks 49, 50
    and 54, the CC-on one, and driver values are vendor-only (§4), so an owner enrolment taken in devtools mode does not
    admit it either (`TestCCModeDevtoolsOwnerEnrolment`). That holds for this driver's RIM and this card: a RIM that
    listed the devtools digests as alternatives would admit devtools evidence, and the plugin would not notice. There is
    no `gpu:cc_mode` selector because no signed field we can interpret carries the mode.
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
- SPDM header fields (version, request attributes, slot) are not pinned; the signature scheme is SPDM 1.1's. ECDSA
  signatures are malleable: a second encoding of a report verifies, harmless because nothing uses report bytes as an
  identity.
- Identity strings from the signed opaque data (chip, project, SKU, versions) are checked for presence only; the
  device identity is the subject serialNumber of the leaf's issuer, and any device under the NVIDIA Device Identity CA
  is accepted (the GB20X intermediate is not pinned).
- Not NVIDIA-supported configurations (e.g. CC mode on the Max-Q board; NVIDIA supports CC on the Server Edition) are
  the operator's choice; the plugin reports facts and the owner path never replaces NVIDIA's device identity or
  firmware signing.
- Tested on Blackwell (GB202) evidence only. The Hopper FWID layout follows Trustee's parser; no Hopper evidence has
  been through this code.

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
GPU evidence without valid SNP evidence → no identity (tested with the S2a capture: Max-Q in a plain KVM guest on a
Xeon, CC forced, no CPU TEE). An SNP report that commits to fewer, other or reordered GPUs, or to another trust domain
→ refused. Format 1 (M2) bound the challenge only; it is kept as `GPUNonceV1`/`SNPReportDataV1` to replay the
recordings and is never accepted by the plugin.

## 3. Selectors (type `nvidia_gpu_snp`; small and not positional)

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
| `gpu:coverage:<full\|partial>` | full: every non-zero measured block of every GPU is covered by a reference value; partial only with `uncovered_blocks = "report"` |
| `gpu:vbios_rim:<id>` / `gpu:driver_rim:<id>` | NVIDIA RIM ids, derived from signed fields |
| `gpu:vbios:<version>` | VBIOS version |

Agent ID: `spiffe://<td>/spire/agent/nvidia_gpu_snp/<SNP report_id>` (per guest launch); `can_reattest = true`
(decision 1, §8). Renewal re-attests with fresh evidence (seen live: every ~56 s with `agent_ttl = 2m`).

Worked example (owner-enrolled Max-Q; a measured-boot measurement, which names the image, and the ID key that approved
it):
```
spire-server entry create -node \
  -spiffeID spiffe://example.org/node/cc-gpu \
  -selector nvidia_gpu_snp:snp:measurement:<measured-boot launch measurement> \
  -selector nvidia_gpu_snp:snp:id_key_digest:<your ID key digest> \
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
`{"nvidia/rim/<id>" | "owner/nvidia/rim/<id>": {"<SPDM block>": ["<sha384 hex>", …]}}`, block = RIM payload index + 1.
Files are strict: an id or block given twice, malformed indexes or digests are errors; `FromRIM` accepts only
`type="Measurement"` resources with `active="True"|"False"` and a matching `sha256`.

Rules: driver values are vendor-only; for the VBIOS a usable vendor value always wins; an empty value never counts;
every block of the chosen values must match. Non-zero measured blocks that no chosen value covers (the Max-Q's blocks
16 and 44 against the 19-block VBIOS enrolment and NVIDIA's driver value) are **refused** by default; with
`uncovered_blocks = "report"` they are accepted, logged at Info on every attestation and the node gets
`gpu:coverage:partial`. `nvgpu-refvals enroll -rv <vendor.json>` enrols them with the VBIOS value (decision 7).

## 5. AMD VCEK

One offline VCEK/ASK/ARK set from files (the lab's offline store). go-sev-guest v0.15.0 cannot verify Siena or
Bergamo reports (CPUID model 0xA0 → product line "Unknown", which overrides `Options.Product`; go-sev-guest #184,
#192); `pkg/snp` then uses the configured product with go-sev-guest's essential checks (built-in ARK/ASK pinned by
byte equality, chain signatures, VCEK validity, report signature, VCEK HWID and TCB = report), not all of
`verify.SnpAttestation`'s. Next: a per-chip/TCB store directory and optional KDS fetch.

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
  code; `pkg/snp` and the binding are separate. The plugin stays SNP+GPU combined until SPIRE has stacking.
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
6. Working name `spire-nvidia-gpu-attestor`.
7. **`uncovered_blocks = "refuse"` by default.** A measured component nobody appraised is the thing attestation is
   meant to rule out, so the safe default refuses it; the cost is that an owner enrolment must include every non-zero
   block the vendor values do not cover (`nvgpu-refvals enroll -rv` does), and on the Max-Q block 44 follows the driver
   version, so a driver update needs a re-enrolment. `"report"` accepts them, logs them and emits
   `gpu:coverage:partial`, so entries can still require `gpu:coverage:full`.
8. **Terse refusals by default.** The attesting caller is unauthenticated; the reason (which measurement, block or RIM
   id failed) would let anyone with one genuine device enumerate the server's policy. The agent gets a reference, the
   server logs the reason under it; `detailed_refusals = true` restores the reasons (lab use). Malformed input keeps its
   detail (it describes the public wire format).
9. **Wire format 2 before the first release.** Binding the trust domain changes the derivation; doing it before
   anything is published means no deployed agent speaks format 1. The M2 recordings are format 1 (§10).
10. **Challenges expire after a minute** (`DefaultChallengeTimeout`; not a setting until someone needs one).

## 9. Operational findings (M2 live test, 2026-11-30)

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
