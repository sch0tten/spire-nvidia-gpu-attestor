# Operating the attestors

Reference for operators: reference values, server and agent configuration, selectors, and building from source. What
the attestors are and how they work: [README](../README.md). Design and every known limit: [DESIGN.md](DESIGN.md).

## Choosing an attestor

| attestor | CPU evidence | binaries (server / agent) | use it when |
|---|---|---|---|
| `nvidia_gpu_snp` | AMD SEV-SNP report | `nvidia-gpu-snp-server` / `nvidia-gpu-snp-agent` | the GPUs are in an SEV-SNP guest (`/dev/sev-guest` present) |
| `nvidia_gpu_tdx` | Intel TDX quote | `nvidia-gpu-tdx-server` / `nvidia-gpu-tdx-agent` | the GPUs are in a TDX guest (TD) with a quote generation service on the host |
| `nvidia_gpu` | none (`tee:none`) | `nvidia-gpu-server` / `nvidia-gpu-agent` | there is no CPU TEE to attest: a plain server or VM, or a VM with plain SEV (no SNP report), such as a GCP G4 Confidential VM |

The GPU half is the same code in all three (`pkg/gpuattest`): the same verification, reference values and `gpu:*`
selectors. Each attestor has its own selector type and wire format, so an entry written for one never matches a node
that attested with another, and a server refuses another attestor's agent with a message that names both. SPIRE runs
one node attestor per agent, so a node uses one of the three.

Pick the strongest one the platform offers. Only the SNP and TDX attestors tie the GPUs to a confidential VM, and only
when the VM's measurements name its software (below). `nvidia_gpu` proves which GPUs and which firmware answered, not
where they are: the host operator can obtain its identity.

## How an attestation runs

The agent half runs inside the trust boundary, at the lowest layer that can ask the hardware for evidence: the confidential VM's own OS, which reads the SEV-SNP report or TDX quote and the reports of the GPUs passed through to it. The workloads it vouches for run above it: processes in that VM or, with Confidential Containers, the containers in the pod VM (not yet validated, see [VALIDATION.md](VALIDATION.md)). It never runs on the host, which is outside the TEE and is what the TEE protects against. Only `nvidia_gpu`, which attests no CPU TEE, runs wherever the GPUs are visible, including a bare-metal server.

One attestation, for all three attestors:

1. The server sends a fresh challenge.
2. The agent answers with the CPU TEE's evidence, if the attestor has one, and every GPU's attestation report, all
   bound to that challenge and to the SPIRE trust domain.
3. The server verifies the CPU TEE's evidence against its vendor's roots and the configured allow-lists.
4. It verifies every GPU, the same way in all three attestors (`pkg/gpuattest`): the report is signed under NVIDIA's
   device identity root and answers this challenge, and each VBIOS and driver measurement matches the operator's reference
   values, block by block, including any minimum security versions they set.
5. If everything holds, it issues the node identity with selectors that say what was verified; any failure refuses it.

What step 3 checks:

| attestor | CPU TEE evidence | verified against | the server refuses | selectors (examples) |
|---|---|---|---|---|
| `nvidia_gpu_snp` | AMD SEV-SNP attestation report | AMD's ARK, ASK and the chip's VCEK (configured as files) | a report not from VMPL 0, a debug guest, a launch measurement not on the allow-list | `snp:measurement`, `snp:policy`, `snp:host_data` |
| `nvidia_gpu_tdx` | Intel TDX quote | Intel's SGX root (embedded) and Intel collateral fetched beforehand | a TCB status not accepted (UpToDate only by default), a DEBUG or MIGRATABLE TD, SEPT_VE_DISABLE clear, an MRTD not on the allow-list | `tdx:mrtd`, `tdx:rtmr`, `tdx:tcb_status` |
| `nvidia_gpu` | none | — | — | `tee:none` |

GPU selectors are common to all three: `gpu:count:2`, `gpu:endorsers:vendor`, `gpu:vbios_rim:<id>`, `gpu:svn:<name>:<value>`, and more (see Selectors).

**No network at attestation time.** The servers call no vendor service. AMD certificates and revocation lists, Intel
collateral and NVIDIA's reference values are fetched beforehand with the bundled CLIs (`snp-crl`, `tdx-collateral`,
`nvgpu-refvals`) and loaded from files, so a server can run in an air-gapped network. The agents make no network call
either, with one opt-in exception: an agent with `gpu_ocsp = true` asks NVIDIA's OCSP responder about its GPUs'
certificates at each attestation (Revocation, below). One dependency on NVIDIA remains in every case: the driver's
reference value must come from NVIDIA's RIM, even where the operator's own values cover the VBIOS. A mode based on
owner values alone is planned (Reference values, below).

The plugin only verifies evidence. It does not enable confidential computing on any device, change device settings or bypass a vendor check.

## What a pass proves, and what it does not

The GPU report says nothing about the machine the GPU is in. What ties the GPUs to this VM is the guest software that collects and binds the evidence, so the CPU TEE's measurement has to identify that software.

**SEV-SNP.** With plain OVMF the launch measurement covers the firmware only, and any disk booted with it would pass. Use measured direct boot: kernel, initrd and command line in the measurement, and a dm-verity root hash on the command line. That is the only way the measurement names the image. `host_data` and an ID block do not: the host supplies both at launch. An ID block pinned to the operator's key shows that the operator signed that measurement, nothing more.

It has been run that way: the live measurement matched the value computed before boot, a changed byte in the root disk stopped the guest before the agent ran, and the old firmware-only measurement was refused.

Not covered today: an SNP TCB floor, binding the SVID key to the evidence, revocation of a single chip's VCEK. Revocation of AMD's intermediate key and of NVIDIA's GPU certificates is checked only when configured (Revocation, below). Owner reference values are trust on first use. The details are in [DESIGN.md](DESIGN.md) §1.

**TDX.** MRTD names the TD firmware only. The kernel, initrd and command line reach the quote through RTMR1 and RTMR2
when the firmware measures the boot, so pin MRTD and RTMR0-2 for an image whose root filesystem is integrity-protected
from the measured command line. The plugin compares final RTMR values; it does not replay the event log. On GCP's
images RTMR1 changes after the first boot (the root partition is grown to the disk, which changes the measured GPT):
pin it from the second boot on, per image and disk size. MRTD is the provider's to change: VMs of one machine type
and image family rented 26 days apart had different values, and the earlier pin refused the later VM. The agent ID
names the platform (the PCK certificate's PPID)
and the GPU set, not a launch, so a ban covers every TD on that host with those GPUs. Intel collateral is as fresh as
the last fetch, and once a file passes its nextUpdate every TDX attestation is refused until it is fetched again and
the server restarted. Details: DESIGN §12.

**GPU-only.** A `nvidia_gpu` pass shows that genuine NVIDIA GPUs running the reference VBIOS and driver firmware
answered this challenge. It does not show where they are or what runs on the CPU, and whoever controls the machine can
run the agent and receive the identity. Use it for hardware provenance, firmware compliance and per-card inventory, not
to release data or keys the host operator must not have. Details: DESIGN §11.

All known limits are listed in one place, DESIGN §1 "Limits".

## Reference values

- **Vendor values** come from NVIDIA's RIM service, fetched by the operator with the bundled CLI. The plugin does not ship them:
  `nvgpu-refvals fetch <RIM id>... > vendor.json` (`nvgpu-inspect` prints the RIM ids of a capture).
- **Owner values** are the operator's own measurements of the operator's own card, for a VBIOS NVIDIA publishes no RIM for:
  `nvgpu-refvals enroll -blocks <indexes> -rv vendor.json <capture dir> > owner.json`.
  Measured blocks that no value covers are refused by default.
- **Min-SVN records.** Some of NVIDIA's current RIMs also set minimum security versions (rollback protection) for
  fields of the report's opaque data. `fetch` keeps them next to the digests (`"min_svn"`, listed on stderr) and the
  servers enforce them with the semantics of NVIDIA's attestation SDK: the field must be present, carry the min-SVN
  value type of NVIDIA's newer NVDAOD opaque-data layout and hold at least the minimum. A report in the older layout
  has no such field and is refused, as NVIDIA's SDK would refuse it: an RTX PRO 6000 Server Edition with VBIOS
  98.02.C4.00.02 and driver 595.91.07 (GCP G4) is refused under its VBIOS RIM; the same model with driver 620.70.10
  reports the field and passes. A record with `includeInResult` gives the selector `gpu:svn:<name>:<value>`. A v0.1.0
  server refuses a reference-value file that contains records. Details: DESIGN §13.
- **Owner supplements** (`owner_values = "supplement"`, opt-in). By default an owner value is ignored while a usable
  NVIDIA value for the same VBIOS exists. With `"supplement"` it is checked on top of NVIDIA's value: every block it
  lists must match too, blocks only it covers count as covered, its min-SVN records add floors. It never relaxes a
  vendor digest or min-SVN floor; it can only add checks. Because it can cover blocks NVIDIA's values leave uncovered,
  it turns an `uncovered_blocks = "refuse"` refusal into a pass for exactly those blocks. That is its purpose: a
  block NVIDIA's RIMs leave uncovered, such as the H100's block 10 (`nvgpu-refvals enroll -blocks 10 -rv vendor.json
  <capture dir>`). The node then shows
  `gpu:coverage:supplemented` and `gpu:owner_supplement:<VBIOS RIM id>`. Details: DESIGN §4.
- `enroll -rv` enrols, besides `-blocks`, every non-zero measured block that neither `-blocks` nor NVIDIA's driver and
  VBIOS values cover, warns about `-blocks` that NVIDIA's driver value also covers (they change with the driver), and
  prints what the server decides with each `owner_values` mode. `nvgpu-inspect -rv vendor.json,owner.json
  [-owner-values supplement] <capture dir>` appraises a capture as a server would.
- **Enrol again after a driver change.** A block that only the owner's value covers can change with the driver. On
  the RTX PRO 6000 Blackwell Max-Q, block 44 has another digest under driver 620.70.10 than under 615.71.09, and a
  server holding the earlier enrolment refuses the node with `measurement mismatch in blocks [44]`
  (docs/VALIDATION.md row 6). Take a capture under the new driver, run `enroll -rv` with NVIDIA's value for that
  driver, compare the result with the earlier enrolment (only such blocks may differ; the VBIOS blocks must not),
  and give the server the new file together with NVIDIA's value for the new driver.

Running a board that NVIDIA does not support for confidential computing is the operator's decision. The plugin only reports what it verified.

**Planned: owner values alone, for air-gapped sites.** Today the driver's reference value must be NVIDIA's. A later
release adds a mode in which the owner's own values, enrolled from the owner's hardware, cover the driver too, so no
NVIDIA reference value is needed at all. It moves trust: NVIDIA's driver value is also what
shows that a GPU runs in CC mode rather than devtools mode, so in that mode the enrolment itself has to establish it.
The same owner-endorsed model is under discussion with the Confidential Containers Trustee project for its `Local`
GPU verifier.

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
    # owner_values      = "fallback" # default; "supplement" checks owner values on top of NVIDIA's
    # detailed_refusals = false      # default: the agent gets a reference, the reason goes to the server log
    # min_gpus = 1
    # amd_crl  = "/etc/spire/amd/genoa.crl"   # optional: AMD's revocation list, from snp-crl fetch (Revocation)
    # gpu_ocsp = "off"                        # default; "accept" or "require" check NVIDIA's OCSP responses (Revocation)
  }
}
```

Agent: `NodeAttestor "nvidia_gpu_snp" { plugin_cmd = "…/nvidia-gpu-snp-agent" plugin_checksum = "…" plugin_data {} }`. It runs as root in the VM, with the GPUs in CC mode. Its two optional settings, `gpu_ocsp` and `gpu_ocsp_url`, are under Revocation.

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

### `nvidia_gpu_tdx`

```hcl
NodeAttestor "nvidia_gpu_tdx" {
  plugin_cmd      = "/opt/spire/plugins/nvidia-gpu-tdx-server"
  plugin_checksum = "<sha256 of the binary>"
  plugin_data {
    reference_values = ["/etc/spire/nvgpu/vendor.json", "/etc/spire/nvgpu/owner.json"]
    intel_collateral = ["/etc/spire/intel/00806f050000.json"]   # required; one file per FMSPC
    allowed_mrtds    = ["<96 hex: TD firmware>"]                 # required (or allow_any_mrtd = true, warned)
    allowed_rtmr0    = ["<96 hex>"]                              # optional; RTMR1 and RTMR2 name the boot chain
    allowed_rtmr1    = ["<96 hex>"]
    allowed_rtmr2    = ["<96 hex>"]
    # allowed_rtmr3, allowed_mr_config_ids, allowed_mr_owners, allowed_mr_owner_configs (host-set; non-zero values)
    # allowed_tcb_statuses = ["UpToDate"]   # default; may add SWHardeningNeeded, ConfigurationNeeded,
    #   ConfigurationAndSWHardeningNeeded, OutOfDate, OutOfDateConfigurationNeeded (warned); never Revoked
    # uncovered_blocks, owner_values, detailed_refusals, min_gpus, gpu_ocsp: as for nvidia_gpu_snp
  }
}
```

Agent: `NodeAttestor "nvidia_gpu_tdx" { plugin_cmd = "…/nvidia-gpu-tdx-agent" plugin_checksum = "…" plugin_data {} }`,
as root in the TD, the GPUs in CC mode. It gets its quote through the kernel's configfs-tsm interface
(`/sys/kernel/config/tsm/report`: Linux 6.7 or later with `CONFIG_TSM_REPORTS` and the TDX guest driver, configfs
mounted, a quote generation service on the host) and falls back to the `/dev/tdx_guest` ioctl some vendor kernels
carry; it logs which one answered at debug level. Quotes must carry their PCK certificate chain (certification data
type 6), as quotes from a host QGS with Intel's DCAP stack do.

Intel collateral (TCB info, QE identity, PCK CRL, root CA CRL) is fetched once per platform family with `tdx-collateral`:
```
tdx-collateral fetch -quote quote.bin -o /etc/spire/intel/00806f050000.json   # FMSPC and CA from a quote's PCK certificate
tdx-collateral fetch -fmspc 00806f050000 -ca platform -o /etc/spire/intel/00806f050000.json
tdx-collateral check /etc/spire/intel/*.json                                    # when each file stops being current
tdx-collateral verify -collateral /etc/spire/intel/00806f050000.json -quote quote.bin   # offline; binding only with -report-data
```
The files are read at Configure only, and a file is refused when an Intel-signed document in it carries anything
besides the signed value and its signature (such as a second, case-variant copy, which would not be covered by the
signature). Configure warns when one is past its nextUpdate or within 7 days of it. To
refresh: fetch into a new file, `check` it, move it over the old one and restart the SPIRE server (`spire-server
validate` first runs the same checks).

Example entry (`<m>`, `<r0>`, `<r1>`, `<r2>` predicted or recorded for one image):
```
spire-server entry create -node -spiffeID spiffe://example.org/node/tdx-h100 \
  -selector nvidia_gpu_tdx:tdx:mrtd:<m> -selector nvidia_gpu_tdx:tdx:rtmr0:<r0> \
  -selector nvidia_gpu_tdx:tdx:rtmr1:<r1> -selector nvidia_gpu_tdx:tdx:rtmr2:<r2> \
  -selector nvidia_gpu_tdx:tdx:tcb_status:UpToDate \
  -selector nvidia_gpu_tdx:gpu:endorsers:vendor -selector nvidia_gpu_tdx:gpu:coverage:full
```

### `nvidia_gpu` (GPU-only)

```hcl
NodeAttestor "nvidia_gpu" {
  plugin_cmd      = "/opt/spire/plugins/nvidia-gpu-server"
  plugin_checksum = "<sha256 of the binary>"
  plugin_data {
    reference_values = ["/etc/spire/nvgpu/vendor.json", "/etc/spire/nvgpu/owner.json"]
    # allowed_gpu_devices = ["<device identity>"]   # optional: only these cards (the gpu:device selector values)
    # uncovered_blocks, owner_values, detailed_refusals, min_gpus, gpu_ocsp: as for nvidia_gpu_snp
  }
}
```

Agent: `NodeAttestor "nvidia_gpu" { plugin_cmd = "…/nvidia-gpu-agent" plugin_checksum = "…" plugin_data {} }`, as root
on the node, the GPUs in CC mode (NVML returns no report otherwise; on a host without a CPU TEE that needs the driver's
override). The server warns at every Configure, and Validate returns the warning, that the host operator can obtain
this identity.

Example entry: `spire-server entry create -node -spiffeID spiffe://example.org/node/gpu-pool -selector
nvidia_gpu:tee:none -selector nvidia_gpu:gpu:endorsers:vendor -selector nvidia_gpu:gpu:coverage:full`.

### Settings

| key | attestors | default | meaning |
|---|---|---|---|
| `reference_values` | all | required | reference-value files (vendor and owner values) |
| `min_gpus` | all | 1 | minimum number of GPUs (at most 16); every GPU present must pass |
| `uncovered_blocks` | all | `"refuse"` | `"report"` accepts measured non-zero blocks no value covers, logs them, emits `gpu:coverage:partial` |
| `owner_values` | all | `"fallback"` | `"supplement"`: owner VBIOS values are also checked on top of NVIDIA's |
| `detailed_refusals` | all | `false` | send the refusal reason to the agent; a debugging aid (the caller is unauthenticated and a reason can name server-side facts, e.g. TDX collateral paths; the server always logs it) |
| `vcek_path`, `ask_path`, `ark_path` | snp | required | AMD certificates of one chip and TCB (offline) |
| `amd_product` | snp | required | `milan`, `genoa`, `siena`, `bergamo` or `turin` |
| `allowed_snp_measurements` / `allow_any_snp_measurement` | snp | one required | launch measurements allowed / any (warned) |
| `allowed_host_data`, `allowed_id_key_digests`, `allowed_author_key_digests`, `allowed_family_ids`, `allowed_image_ids` | snp | unset | allow-lists for the launch identity fields; non-zero values, a present list must not be empty |
| `intel_collateral` | tdx | required | collateral files from `tdx-collateral fetch`, one per FMSPC |
| `allowed_mrtds` / `allow_any_mrtd` | tdx | one required | MRTD values allowed / any (warned) |
| `allowed_rtmr0` … `allowed_rtmr3` | tdx | unset | allow-lists for the run-time measurement registers |
| `allowed_mr_config_ids`, `allowed_mr_owners`, `allowed_mr_owner_configs` | tdx | unset | allow-lists for the host-set launch fields; non-zero values |
| `allowed_tcb_statuses` | tdx | `["UpToDate"]` | accepted Intel TCB statuses for platform, TDX module and quoting enclave; must include UpToDate, never Revoked |
| `allowed_gpu_devices` | gpu | unset | device identities allowed; a present list must not be empty |
| `amd_crl` | snp | unset | AMD's certificate revocation list for the product line (a file from `snp-crl fetch`); when set, the ASK must not be on it and the list must be current at every attestation |
| `gpu_ocsp` | all | `"off"` | `"accept"`: stapled NVIDIA OCSP responses must verify when present; `"require"`: they must be present and verify. Both emit `gpu:ocsp:good` for a node whose GPUs were all checked |

Agent settings (all three agents; both optional, `plugin_data {}` remains valid):

| key | default | meaning |
|---|---|---|
| `gpu_ocsp` | `false` | `true`: at each attestation, ask NVIDIA's OCSP responder about every GPU's certificates and staple the responses into the evidence |
| `gpu_ocsp_url` | `https://ocsp.ndis.nvidia.com/` | another responder address, such as a forwarding proxy; HTTPS only; needs `gpu_ocsp = true` |

Unknown or repeated keys and wrongly typed values are refused in both halves (`gpu_ocsp` is a string on the server
and `true` or `false` on the agent), and `spire-server validate` reports configuration errors through the plugin's
Validate RPC.

## Revocation

Two optional checks, both off by default. What each proves and does not: DESIGN §14.

### AMD: `amd_crl` (`nvidia_gpu_snp`)

AMD signs one revocation list per product line. It names revoked intermediate keys (the ASK), not single chips.

```
snp-crl fetch -product genoa -o /etc/spire/amd/genoa.crl   # downloads from AMD's KDS, verifies, then writes
snp-crl check -product genoa /etc/spire/amd/genoa.crl      # as the server loads it; prints when it stops being current
```

`-product` is the server's `amd_product`; Siena and Bergamo chips are signed under Genoa's keys, so their list is
Genoa's. `fetch` writes nothing it could not verify against AMD's ARK for that product line. Then set
`amd_crl = "/etc/spire/amd/genoa.crl"` and restart the server.

- With `amd_crl` set, `ark_path` and `ask_path` must hold AMD's ARK and ASK of `amd_product`, and `vcek_path` a VCEK
  that this ASK signed; otherwise the server does not start. The list is checked against the chain a report is
  verified against, which for Milan, Genoa and Turin is the one the server carries (DESIGN §14.1).
- The list has a validity window (46 days in the lists seen). Past its nextUpdate **every SNP attestation is refused**
  until a fresh list is in place and the server restarted; Configure warns from 7 days before. Schedule the fetch
  (weekly is ample), `check` the new file, move it over the old one, restart.
- A list of another product line, or one that names the ASK (expired or not), stops the server at Configure.
- `snp-crl check` exits 1 when a file has expired or names the ASK, so it can gate the restart.
- `snp-crl fetch` writes the file with mode 0600. Run it as the user the SPIRE server runs as, or make the file
  readable to that user (the list is public data); a server that cannot read it does not start and names the file.
- **When AMD's list names the ASK**, `snp-crl fetch` still writes the file, prints `REFUSED: AMD revoked …` and exits
  1. Treat that exit as an incident and not as a failed download: AMD has revoked the key that signs the VCEKs of
  the product line. Put the list in place; the server then refuses to start with it, and no SNP node of that
  product line attests until AMD's new chain is installed.

### NVIDIA: `gpu_ocsp` (all three attestors)

The agent asks NVIDIA's OCSP responder whether the GPU's device identity certificate and NVIDIA's intermediate CAs
are revoked, and staples NVIDIA's signed answers into the evidence. The server verifies them offline.

Server, in `plugin_data`:
```
gpu_ocsp = "require"    # or "accept"
```
Agent:
```hcl
NodeAttestor "nvidia_gpu_tdx" {
  plugin_cmd      = "/opt/spire/plugins/nvidia-gpu-tdx-agent"
  plugin_checksum = "<sha256 of the binary>"
  plugin_data {
    gpu_ocsp = true
    # gpu_ocsp_url = "https://ocsp-proxy.example.org/nvidia"   # optional: a forwarding proxy, HTTPS only
  }
}
```

| server `gpu_ocsp` | agent staples nothing | agent staples responses |
|---|---|---|
| `"off"` | admitted | admitted; the responses are ignored |
| `"accept"` | admitted, without `gpu:ocsp:good` | admitted with `gpu:ocsp:good` if all verify; refused otherwise |
| `"require"` | refused | admitted with `gpu:ocsp:good` if all verify; refused otherwise |

**Roll out in this order:**
1. Servers to v0.3.0, `gpu_ocsp = "accept"`. Nothing changes for existing agents.
2. Agents to v0.3.0 with `gpu_ocsp = true`. Their nodes gain the selector `gpu:ocsp:good`.
3. Either set `gpu_ocsp = "require"` on the servers, or add `gpu:ocsp:good` to the registration entries that must
   have the check.

Do not turn `gpu_ocsp` on in an agent whose server is still v0.2.0: that server refuses evidence with the new field.
`"accept"` alone enforces nothing: a node decides whether it is checked. The server says so at Configure.

**What the agent needs.** Outbound HTTPS (TCP 443) to `ocsp.ndis.nvidia.com`, or to the `gpu_ocsp_url` proxy, from
inside the confidential VM, at every attestation and every renewal. One request per GPU and one per NVIDIA CA above
them (3 for one GPU, 4 for two GPUs of one family). Each exchange has 10 seconds, all of them 30. The request names the
card's certificate serial; NVIDIA also sees the source address and the time. Measured from a Google Cloud VM
(VALIDATION row 5): about 260 ms for the three exchanges of one GPU, added to every attestation and renewal.

**When it fails.** The agent fails the attestation and logs the reason; it sends no evidence. The same reason is in
the server log when a server refuses stapled responses (and reaches the agent with `detailed_refusals = true`).

| message contains | meaning | action |
|---|---|---|
| `the responder answered HTTP …`, a timeout or a connection error | NVIDIA's responder, the proxy or the route is down | restore egress, then let the agent attest again |
| `refusing a redirect … to another host` or `not HTTPS` | the responder or the proxy redirected the request elsewhere; the agent does not send the card's serial on | set `gpu_ocsp_url` to the address that answers |
| `certificate revoked by NVIDIA on <time> (<reason>)` | NVIDIA revoked the card's certificate or one of its CAs | the card must not be trusted: remove it; the reason is NVIDIA's |
| `status unknown` | NVIDIA's responder does not vouch for the certificate | not a pass; take it up with NVIDIA |
| `the response expired at …` or `from the future` | a clock is wrong (responses are valid for 24 hours) | fix the agent's or the server's clock |
| `nonce is not the one of this attestation` | the responses belong to another attestation (a replay, or a caching proxy) | the proxy must forward, not cache |
| `the evidence carries no OCSP responses and gpu_ocsp = "require" requires them` | the agent does not staple | set `gpu_ocsp = true` on the agent |
| `OCSP responses for <n> of <m> GPUs: all or none` | the evidence was altered in transit, or an agent bug | report it |

**Checking by hand: `nvgpu-ocsp`.**
```
nvgpu-ocsp check <capture dir | chain.pem | evidence.json>...     # ask NVIDIA now, verify, print the statuses
nvgpu-ocsp check -o saved/ <capture dir>                          # also save the responses and the nonce
nvgpu-ocsp verify -gpu-nonce <hex> chain.pem saved/gpu0-*.ocsp    # verify saved responses later, offline
nvgpu-ocsp verify -challenge <hex> -trust-domain example.org evidence.json   # the responses stapled in recorded evidence
```
`check` is what an agent does and exits 1 when a certificate is revoked or the responder cannot be reached, so it
serves as an egress test from inside the VM and as a fleet check on recorded chains. `verify` is what a server does;
`-at <time>` verifies as of a past moment.

## Transport and post-quantum key exchange

The plugins open no listener: the evidence travels in SPIRE's own agent-to-server TLS, and nothing here configures
it. SPIRE 1.16.0 with default settings already negotiated the hybrid group X25519MLKEM768 for every attestation in
the validation run. To refuse clients that offer classical groups only, set SPIRE's experimental option in the
server configuration (a SPIRE setting; see SPIRE's documentation for its status):
```hcl
server {
  experimental { require_pq_kem = true }
}
```
Both attestors, probe and real agents, attested under it with SPIRE 1.16.0 and 1.17.0 (VALIDATION row 5). The
signatures the verdict rests on are the vendors' and are classical: DESIGN §15 states what this does and does not
give.

## Selectors

The `gpu:*` set is the same from all three attestors:

| selector | meaning |
|---|---|
| `gpu:count:<n>` | number of GPUs, all passed, all distinct cards |
| `gpu:arch:<blackwell\|hopper>` | architecture |
| `gpu:device:<serial>` | one per card: its device identity (NVIDIA-signed certificate serial, upper-case hex) |
| `gpu:endorser:<vendor\|owner>` | who supplied a VBIOS value in use (one per distinct value) |
| `gpu:endorsers:<owner\|vendor\|owner+vendor>` | the exact set; SPIRE matches entries by subset, so pin this one |
| `gpu:coverage:<full\|supplemented\|partial>` | every non-zero measured block covered / some only by an owner supplement / some by nothing (`uncovered_blocks = "report"`) |
| `gpu:owner_supplement:<VBIOS RIM id>` | an owner supplement was checked (`owner_values = "supplement"`) |
| `gpu:vbios_rim:<id>`, `gpu:driver_rim:<id>` | NVIDIA RIM ids, from signed fields |
| `gpu:vbios:<version>` | VBIOS version |
| `gpu:svn:<name>:<value>` | the GPU's runtime value of a min-SVN field whose record has `includeInResult` |
| `gpu:ocsp:good` | NVIDIA's OCSP responses for every GPU's certificate chain verified as good and fresh for this attestation (`gpu_ocsp = "accept"` or `"require"`) |

Per attestor:
- `nvidia_gpu_snp`: `snp:measurement:<hex>`, `snp:policy:<0x…>`; when non-zero `snp:host_data`, `snp:id_key_digest`,
  `snp:author_key_digest`, `snp:family_id`, `snp:image_id`. Agent ID: the SNP report ID (one guest launch).
- `nvidia_gpu_tdx`: `tdx:mrtd`, `tdx:rtmr0` … `tdx:rtmr3`, `tdx:td_attributes`, `tdx:xfam`, `tdx:fmspc`,
  `tdx:tcb_status`, `tdx:qe_tcb_status`, `tdx:tdx_module_tcb_status` (when a module identity applies); when non-zero
  `tdx:mr_config_id`, `tdx:mr_owner`, `tdx:mr_owner_config`. Agent ID: a hash of the PPID and the GPU device identities.
- `nvidia_gpu`: `tee:none`. Agent ID: a digest of the card set.

Meanings and examples: DESIGN §3, §11, §12, §13, §14.

## Build and test

```
go test -race ./...            # real evidence in testdata/fixtures, checked against its manifest
make ci                        # lint, vet, race tests, fuzz smoke, govulncheck, builds
make build-linux
NVGPU_FETCH_RIMS=1 go test -run NVIDIA ./pkg/refvals   # optional: the vendor path on NVIDIA's RIMs, fetched live
make build                     # this machine's binaries in bin/
scripts/release-build.sh       # on Linux: the release archive for this architecture, in dist/
FUZZTIME=5m scripts/fuzz.sh    # every fuzz target
```

What the test suite covers, layer by layer, and how to add to it: [TESTING.md](TESTING.md).

`make build-linux` builds in a golang container: `bin/linux-amd64` (the three servers, the three agents with cgo for
NVML, the CLIs) and `bin/linux-arm64` (the three servers). Every binary is stamped with the release in `VERSION` and the
git commit: `<binary> -version` prints them, and each plugin logs `plugin loaded plugin=… version=… commit=…` when SPIRE
loads it. A plain `go build` falls back to Go's build information.

The fixtures are real evidence from bare-metal servers and Google Cloud confidential VMs, including end-to-end attestations recorded against a live SPIRE server and replayed through the same server code the plugins run. No NVIDIA RIM content is included.

Layout: `pkg/nvgpu` (one GPU's evidence), `pkg/refvals` (reference values, RIM conversion, min-SVN), `pkg/nvocsp`
(NVIDIA OCSP responses: verification, and the agent's fetch), `pkg/gpuattest` (the GPU half alone), `pkg/snp` (SEV-SNP
reports, AMD's CRL), `pkg/tdx` (quote verification, Intel collateral), `pkg/evidence` (wire formats, binding),
`pkg/collector` and `pkg/collector/tdxcollector` (NVML, `/dev/sev-guest`, TDX quotes), `internal/{server,agent}`
(`nvidia_gpu_snp`), `internal/{tdxserver,tdxagent}`, `internal/{gpuserver,gpuagent}`, `internal/serverkit` and
`internal/agentkit` (what the three servers and the three agents share), `cmd/` (plugins and the CLIs `nvgpu-inspect`,
`nvgpu-refvals`, `nvgpu-ocsp`, `tdx-collateral` and `snp-crl`), `tools/attest-probe` (own module: plays an agent
against a live server, records evidence, with switches for evidence a real agent never sends).
