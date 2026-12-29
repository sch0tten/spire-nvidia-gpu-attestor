# Changelog

All notable changes to this project are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [Semantic Versioning](https://semver.org/)
(pre-1.0: a minor version may change behaviour, and says how below).

## [Unreleased]

### Validation

- **The published v0.3.0 binaries ran live on SEV-SNP with the two RTX PRO 6000 Blackwell boards** (2026-12-29,
  docs/VALIDATION.md row 6): `nvidia_gpu_snp` with `amd_crl` in every server and the three `gpu_ocsp` modes, each
  board alone and both in one guest, in the measured-boot guest and under driver 620.70.10. 246 probe attestations,
  80 refusals, 18 real spire-agent attestations, workload identities through `gpu:ocsp:good`. This closes the "not
  run live" items of v0.3.0. Stapling raised the median attestation from 94 to 467 ms for one board and from 142 to
  657 ms for two.
- Under driver 620.70.10 both boards report the NVDAOD 2.0 opaque-data layout. On the Max-Q, block 44, which the
  owner's enrolment covers, changes with the driver: an owner enrolment is made again after a driver change
  (OPERATIONS).

### Added

- Fixtures `e2e-snp-v030/` (13 recordings of that run, four of them refusals), `gpu/se-drv620-c01` and
  `gpu/maxq-drv620-c01`; `internal/server` `TestLiveV030*` replays them through the production plugin to the live
  server's agent IDs, selectors and refusal reasons.

### Changed

- Documentation: VALIDATION (a "Validated on" list, row 6, the driver table), DESIGN §14, OPERATIONS (enrolment
  after a driver change; the mode of the file `snp-crl fetch` writes), README ("Validated on").

## [0.3.0] - 2026-12-28

Revocation checks, and the fixes of a security audit of v0.2.0. Both checks are off by default: an upgrade changes no
verdict until the operator turns one on.

The server still calls no vendor service. Three designs were weighed for the GPU certificates (the server asks
NVIDIA, the statuses are fetched ahead of time, the agent staples them) and two for AMD's list (the server downloads
it, the operator fetches it into a file). The designs, what decided between them and what the choice costs are in
DESIGN §14.3.

### Added

- **NVIDIA OCSP check for GPU certificates** (`gpu_ocsp`, all three attestors; DESIGN §14.2). An agent with
  `gpu_ocsp = true` asks NVIDIA's OCSP responder about every GPU's device identity certificate and the NVIDIA CAs
  above it, with a nonce derived from the server's challenge, and staples the signed responses into the evidence. A
  server with `gpu_ocsp = "accept"` or `"require"` verifies them offline against the chain it verified itself:
  status good, this attestation's nonce, inside the validity window, signed by the issuing CA or a responder it
  authorised. The server makes no network call.
  - Server: `gpu_ocsp = "off"` (default), `"accept"` (verify when stapled) or `"require"` (refuse without). New
    selector `gpu:ocsp:good` when every GPU of the node was checked.
  - Agent: `gpu_ocsp = true`, and optionally `gpu_ocsp_url` (HTTPS) for a forwarding proxy. The agents accepted no
    settings before; `plugin_data {}` stays valid.
  - Evidence: an optional per-GPU field `ocsp`. The wire format number is unchanged.
- **`nvgpu-ocsp`** CLI: `check` asks NVIDIA's responder about a capture, a chain or recorded evidence as an agent
  does (an egress and fleet check); `verify` verifies saved or stapled responses offline as a server does.
- **AMD CRL check** (`amd_crl`, `nvidia_gpu_snp`; DESIGN §14.1): the server refuses an attestation whose ASK is on
  AMD's certificate revocation list for the product line, loaded from a file. The list is verified against the ARK
  of `amd_product` at Configure and must be current at every attestation; Configure warns 7 days before it expires.
  With `amd_crl` set, `ark_path`, `ask_path` and `vcek_path` must be AMD's chain of `amd_product`.
- **`snp-crl`** CLI: `fetch` downloads and verifies AMD's list for a product line; `check` reports its validity
  window and whether it names the ASK. A fetched list that names the ASK is written and reported with exit code 1.
- `tools/attest-probe`: `-ocsp`, `-ocsp-url`, `-ocsp-from` and `-ocsp-tamper` (drop, swap, flip, other-nonce,
  partial) for live positive and negative runs; the result records the time spent on OCSP, and the TLS version and
  key exchange group negotiated with the SPIRE server. `-raw` collects evidence without a server and writes the TDX
  quote and one capture directory per GPU for the offline tools. `-tls-classical` offers the server no post-quantum
  key exchange group.
- **Fixtures:** AMD's revocation lists for Milan, Genoa and Turin; NVIDIA's OCSP responses for five GPU captures
  (Blackwell and Hopper, lab and Google Cloud) and for three recorded attestations, one per attestor; and the
  recordings of the live run below: a third H100 (driver 595.112.07, the first Hopper report in the NVDAOD
  layout), attestations with responses stapled at attestation time, the same without, and evidence the live server
  refused.
- `docs/DESIGN.md` §14.3: the designs considered for the two checks, and what decided each.
- `docs/DESIGN.md` §15: what carries the evidence in transit, and what "post-quantum" does and does not apply to.
- README: "Updates in this release", a diagram of the exchange, and where the project is going (SPIRE, Trustee,
  policy in Rego as a likely next step).
- Fuzz targets `FuzzVerify` (`pkg/nvocsp`) and `FuzzParseCRL`; the three evidence decoders' targets cover the new
  field.
- `docs/TESTING.md`: the layers of the test suite, its conventions, and where each revocation rule is tested.
- Tests that the settings tables of docs/OPERATIONS.md name exactly the keys the plugins accept, and that its agent
  configuration examples parse.

### Validated

- **The NVIDIA OCSP check ran live** on a Google Cloud Intel TDX Confidential VM with one H100 (2026-12-28,
  docs/VALIDATION.md row 5), with `nvidia_gpu_tdx` and `nvidia_gpu` built from this release's code: the three
  `gpu_ocsp` modes, 100 probe attestations, 27 refusals, real spire-agents through two renewals, and a workload
  identity through a node entry on `gpu:ocsp:good`. Stapling raised the median attestation from 46 to 323 ms
  (GPU-only) and from 84 to 349 ms (TDX + GPU).
- The plugins ran with SPIRE 1.17.0 (server and agents) as with 1.16.0, and under SPIRE's experimental
  `require_pq_kem`: the attestation RPC negotiated TLS 1.3 with X25519MLKEM768.
- **Not run live:** the AMD CRL check, and OCSP on `nvidia_gpu_snp` and on Blackwell cards. The lab's SEV-SNP host
  was not available for this release; both are tested on the vendors' real data (docs/VALIDATION.md, "Not
  validated").

### Changed

- **A GPU report must answer the request the agent sends** (audit finding A2): GET_MEASUREMENTS for all measurement
  blocks, with a signature. A report for a single block or for the block count is refused, and so is a leaf key that
  is not ECDSA P-384. Reports collected by the v0.1.0 and v0.2.0 agents are unaffected.
- **A GPU certificate chain may name a device directly above the leaf only** (review finding V2). A chain with a
  further CA certificate between the leaf and NVIDIA's device identity certificate is refused. No chain a card
  produces has one; every recorded chain is unaffected.
- **Identity strings** from a report's signed opaque data (chip, project, SKU, versions), the RIM ids built from
  them and the device identity are limited to letters, digits, `.`, `_` and `-` (A3, V2).
- `nvidia_gpu_snp` warns at Configure when `ark_path`, `ask_path` and `vcek_path` are not AMD's chain of
  `amd_product`: for Milan, Genoa and Turin a report is verified against the ARK and ASK the server carries, not
  against other certificates in those files (V1). The verdicts are unchanged.
- **Intel collateral is verified when it is loaded** (A5): a file whose TCB info, QE identity or CRL does not carry
  Intel's signature is refused at Configure and by `tdx-collateral check`, not at the first attestation.
- `nvgpu-refvals fetch` follows redirects only over HTTPS to the same host; `tdx-collateral fetch` uses a bounded
  HTTPS-only client with a timeout (A6).
- Toolchain and dependencies: Go 1.27.5, `golang.org/x/net` v0.64.0, `golang.org/x/crypto` v0.60.0,
  `google.golang.org/grpc` v1.85.1 (A1).
- CI and release workflows: `actions/checkout` v7.0.1 and `actions/setup-go` v7.1.0, pinned by commit, without
  persisted credentials (A7).

### Fixed

- Duplicate JSON keys are detected with the case folding `encoding/json` applies, so a key spelt with U+017F or
  U+212A no longer passes as a different key (A4).
- Test suite: a server that refuses before it reads the first message (a plugin that is not configured) could fail
  a refusal test on a busy machine, because the refusal reached the test's client before its first send and the
  send error was taken for a failure. It happened once on the public CI and was reproduced under load (112 of
  40,000 runs). The four server test harnesses now read the server's status in that case. The plugins are
  unchanged.
- `scripts/ci.sh` prints what a failed test and a failed build printed; before, a failure on the public CI showed
  the test's name only.

### Security

- An AI-assisted audit of v0.2.0 (docs/REVIEWS.md, "v0.3.0 audit") produced findings A1-A7, all fixed in this
  release. None gives an identity from forged evidence. The one that affects a decision of a v0.2.0 server:
  - **A2 (medium), GPU report:** the signed SPDM request was not checked, so an agent could present a validly signed
    report that holds only the measurement blocks it chose to ask for, and the rule that every measured block is
    covered by a reference value did not see the others. Blocks named by the reference values still had to be
    present and equal.
- An AI-assisted review of the v0.3.0 changes before release (docs/REVIEWS.md, "v0.3.0 pre-release review")
  produced findings V1-V9, all fixed in this release. It found no way to pass the OCSP check with a revoked
  certificate or with responses of another attestation. The one that affects a v0.2.0 server:
  - **V2 (medium), GPU device identity:** NVIDIA's device identity certificate is a CA certificate, and the server
    took whichever certificate stood directly above the leaf as the device's. A holder of one card's extracted device
    key could insert a CA certificate of their own and have the server report any serial number as the device
    identity: `gpu:device`, `allowed_gpu_devices`, the GPU-only agent ID, and the GPU count. The measurements still
    had to match the reference values.
  The others concern code that is new in this release: the AMD list is tied to the chain a report is verified
  against (V1), `snp-crl` keeps and reports a list that names the ASK (V3, V5), stricter reading of OCSP responses
  and CRLs (V4, V6, V7), and OCSP requests follow redirects on the configured responder's host only.
- Revocation is no longer an unchecked limit: see Added. What the two checks do not cover is stated in DESIGN §14,
  among it: AMD publishes no revocation list for single chips, and NVIDIA's responder answers good for a device
  serial it does not know.

### Upgrading from v0.2.0

- **Configuration:** no change needed. Every v0.2.0 key keeps its meaning and default. New server keys: `gpu_ocsp`
  (default `"off"`) and, for `nvidia_gpu_snp`, `amd_crl` (default unset). New agent keys: `gpu_ocsp` (default
  `false`), `gpu_ocsp_url`.
- **Wire format:** unchanged. v0.2.0 agents work with v0.3.0 servers, and v0.3.0 agents without `gpu_ocsp` work with
  v0.2.0 servers. An agent with `gpu_ocsp = true` is refused by a v0.2.0 server, which does not know the new field.
- **Turning OCSP on:** servers first (`gpu_ocsp = "accept"`), then agents (`gpu_ocsp = true`), then `"require"` or
  entries that pin `gpu:ocsp:good` (docs/OPERATIONS.md, Revocation). The agents need outbound HTTPS to
  `ocsp.ndis.nvidia.com` at every attestation and renewal from then on.
- **Turning the AMD CRL on:** fetch the list with `snp-crl fetch`, set `amd_crl`, restart, and schedule the fetch:
  an expired list refuses every SNP attestation.
- **Selectors:** none added or removed unless `gpu_ocsp` is `"accept"` or `"require"`.
- **Intel collateral:** a collateral file that was edited or damaged after the fetch now stops the server at
  Configure. `tdx-collateral check` shows it beforehand.
- **Building:** Go 1.27.5.

## [0.2.0] - 2026-12-03

### Added

- **Releases built and signed by GitHub Actions** (`.github/workflows/release.yml`): one archive per Linux
  architecture (amd64, arm64) with all binaries, `SHA256SUMS`, and a build-provenance attestation
  (`gh attestation verify`). v0.1.0 shipped loose amd64 binaries built locally.
- **`go install …/cmd/...@<version>`** installs every binary under its release name: the `cmd/` directories are now
  named after the binaries (`cmd/nvidia-gpu-snp-server`, …; was `cmd/server`, …).
- **`nvidia_gpu_tdx`**, a node attestor for Intel TDX guests with NVIDIA GPUs (`nvidia-gpu-tdx-server`,
  `nvidia-gpu-tdx-agent`). The CPU half is a TDX quote (format 4 or 5) verified with google/go-tdx-guest against
  Intel's root (embedded) and Intel collateral the operator saved beforehand; the server never calls Intel. Policy:
  `intel_collateral`, `allowed_mrtds` (or `allow_any_mrtd`), optional allow-lists for RTMR0-3, MRCONFIGID, MROWNER and
  MROWNERCONFIG, `allowed_tcb_statuses` (UpToDate by default, Revoked never). DEBUG and MIGRATABLE TDs are refused and
  SEPT_VE_DISABLE is required. Agent ID: a hash of the PCK certificate's PPID and the GPU device identities. Selectors
  `tdx:*` (DESIGN §12). The agent reads quotes through configfs-tsm, with `/dev/tdx_guest` as fallback.
- **`tdx-collateral`** CLI: `fetch` Intel's collateral (by FMSPC or from a quote), `check` when files stop being
  current, `verify` a quote offline.
- **`nvidia_gpu`**, a GPU-only node attestor for nodes without a CPU TEE (`nvidia-gpu-server`, `nvidia-gpu-agent`):
  the same GPU verification and appraisal, selector `tee:none`, optional `allowed_gpu_devices`, agent ID a digest of
  the card set. It warns at every Configure that the host operator can obtain its identity (DESIGN §11).
- **Hopper (H100) support.** Hopper reports carry no chip-info field; the chip now comes from the verified device
  identity certificate (GH100 only), and Hopper driver RIM ids are `NV_GPU_DRIVER_GH100_<version>`.
- **NVIDIA's NVDAOD opaque-data layout** is parsed next to the legacy layout, with the bounds of NVIDIA's attestation
  SDK (DESIGN §13).
- **Min-SVN records.** `nvgpu-refvals fetch`/`convert` keep a RIM's opaque-data records (minimum security versions)
  under `"min_svn"` in the reference-value file, and the servers enforce them with NVIDIA's SDK semantics: the field
  must be present, have value type 0x87 and hold at least the minimum. New selector `gpu:svn:<name>:<value>` for
  records with `includeInResult` (DESIGN §13).
- **Owner supplements** (opt-in): `owner_values = "supplement"` in all three attestors checks an owner VBIOS value on
  top of NVIDIA's. It never relaxes a vendor digest or min-SVN floor; it adds checks, and coverage for blocks NVIDIA's
  values leave uncovered, so it turns an uncovered-block refusal into a pass for exactly those blocks. New selectors `gpu:coverage:supplemented` and
  `gpu:owner_supplement:<VBIOS RIM id>` (DESIGN §4).
- **`gpu:device:<serial>`** from every attestor (`nvidia_gpu_snp` did not emit it).
- `nvgpu-inspect` prints the device identity, the opaque-data layout and version and the min-SVN fields; new flag
  `-owner-values`.
- `nvgpu-refvals enroll` prints which blocks each value covers and what the server decides with each `owner_values`
  mode, and warns about `-blocks` that NVIDIA's driver value also covers.
- **`-version`** on every binary (release from `VERSION` and git commit, stamped by `scripts/version-ldflags.sh`);
  each plugin logs `plugin loaded plugin=… version=… commit=…` at Info when SPIRE loads it. `make build`.
- **Real cloud fixtures** (Google Cloud, 2026-12-02): TDX quotes, Intel's collateral and H100 evidence from two
  `a3-highgpu-1g` VMs, including live GPU-only and TDX attestations replayed through the production plugins; RTX PRO
  6000 Blackwell Server Edition evidence from two `g4-standard-48` VMs, including one card under drivers 595.91.07 and
  620.70.10 (the first real NVDAOD report). Their identifiers are published unmasked; `testdata/fixtures/README.md`
  says why.
- `tools/attest-probe -attestor snp|gpu|tdx`.
- Fuzz targets `FuzzDecodeTDX`, `FuzzAppraise` (tdxserver), `FuzzDecodeGPUOnly`, `FuzzParseOpaque`,
  `FuzzSignedNVDAOD`, `FuzzConvertRIM`, `FuzzParseRefs`, `FuzzTrimQuote`.
- A test that the example configurations in docs/OPERATIONS.md and docs/DESIGN.md parse with each server's configuration.
- `SECURITY.md`, `docs/REVIEWS.md` and this changelog in the repository.
- `docs/VALIDATION.md`: the platforms the three attestors ran on (bare-metal AMD EPYC 8124P with SEV-SNP, Google
  Cloud TDX + H100 and G4 + RTX PRO 6000 Blackwell), what was exercised on each, the independent cross-checks, the
  versions, what was not validated, and which fixtures and tests replay each platform's evidence.

### Changed

- Refusal reasons say what was seen: an SNP or TDX report_data mismatch and a GPU nonce mismatch give the first 8
  bytes of the value received and expected; the SNP guest-policy refusal names the bit and the raw policy (`SNP guest
  policy 0x…: DEBUG is allowed …` / `…: MIGRATE_MA is allowed`). An agent of another attestor is refused with a message
  naming both (`this is an nvidia_gpu_tdx server; the agent speaks nvidia_gpu (GPU-only, tee none) (…)`). A refused
  hello is now logged like a refused response. The agent still gets only a reference unless `detailed_refusals` is set.
- `nvgpu-refvals enroll -rv` counts NVIDIA's VBIOS value in `-rv` as coverage, so it enrols fewer blocks (see
  Upgrading).
- `nvgpu-refvals fetch`/`convert` refuse a RIM id given twice.
- Go API: `refvals.FromRIM`, `refvals.Load` and `refvals.Parse` refuse input with min-SVN records instead of dropping
  them (use `ConvertRIM`, `LoadRefs`, `ParseRefs`); the three servers load with `LoadRefs`.
- The three server plugins share one attestation exchange and GPU settings (`internal/serverkit`); the
  uncovered-blocks log line names the device in all three.
- Dependencies: google/go-tdx-guest (new, pinned to an untagged main commit, see `go.mod`); go-configfs-tsm v0.2.2 →
  v0.3.2 through it. The SEV-SNP binaries link no go-tdx-guest package.
- CI: actions pinned by commit SHA; the NVIDIA RIM job runs only on demand.
- Docs: a short README; the operator's reference (reference values, configuration, selectors, building) moved to
  docs/OPERATIONS.md; DESIGN covers the three attestors and §1 lists every known limit in one place.

### Fixed

- H100 reports were refused as "missing a signed identity field" (no chip-info field).
- `nvgpu-refvals fetch` failed on NVIDIA RIMs that carry min-SVN resources (`resource index "4133"`), e.g. the VBIOS
  RIM for an RTX PRO 6000 Server Edition with VBIOS 98.02.C4.00.02.
- `nvgpu-refvals enroll -rv` ignored NVIDIA's VBIOS value: it called the VBIOS blocks uncovered and enrolled them (on
  an H100, 16 blocks instead of 1), and did not say that the owner value would be unused while NVIDIA's value exists.
- A test comment in the published v0.1.0 tree named an internal results folder.

### Security

- An independent review of the v0.2.0 code before release found one high and three low-severity issues, all in code
  new in v0.2.0, so no released version was affected; all are fixed (docs/REVIEWS.md, "v0.2.0 review"):
  - **H1 (high), TDX collateral:** a collateral file could carry a second, unsigned, case-variant copy of the signed
    TCB info or QE identity (`"TcbInfo"`, `"EnclaveIdentity"`), and that copy drove every policy decision (shown: an
    OutOfDate platform accepted as UpToDate; Intel's real QE identity kept current past its expiry with a real GCP
    quote). Collateral is now refused when loaded unless each signed document is exactly `{<key>, "signature"}` with
    no key repeated anywhere, also across case. The same parse differential is in go-tdx-guest.
  - **L1 (low), min-SVN:** an owner supplement's record could reuse the name of NVIDIA's record for another field and
    so add a second `gpu:svn` selector under NVIDIA's name. Refused; the same name on the same field (which only
    raises NVIDIA's floor) is allowed.
  - **L2 (low), min-SVN:** a reference value with min-SVN records and no measurement block was accepted, counted as
    unusable, and its floors dropped. Refused when the file is read.
  - **L3 (low):** `tdx-collateral verify -allow-status` accepted `Revoked` and misspelt statuses; it now applies the
    server's rule.
- Min-SVN records in NVIDIA's RIMs (rollback protection for GPU firmware) are enforced; a report without the field,
  including any report in the legacy layout, fails the record. Owner values cannot relax a vendor record.
- NVDAOD parsing refuses a header profile other than 0, an opaque-data version above 2, truncated headers or entries,
  trailing bytes and malformed measurement-count or switch-PDI arrays; a repeated field type stays refused. RIM
  conversion is stricter than NVIDIA's SDK where the SDK is lenient (a hash on an opaque record, a non-numeric
  `minSvn`, an `includeInResult` other than True/False, names that are not selector-safe, duplicates).
- TDX: stale Intel collateral fails closed, and the refusal says how to refresh it; bytes after a quote's signed data
  are accepted only when all zero; no setting relaxes DEBUG, MIGRATABLE or SEPT_VE_DISABLE.
- Each attestor's wire format has strict keys, so evidence of one attestor never reaches another's appraisal.

### Upgrading from v0.1.0

- **Configuration:** no change needed. Every v0.1.0 key keeps its meaning and default (`uncovered_blocks = "refuse"`,
  `detailed_refusals = false`, `min_gpus = 1`). The one new key, `owner_values`, defaults to `"fallback"`, which is
  v0.1.0's behaviour.
- **Wire format:** unchanged for `nvidia_gpu_snp` (format 2); v0.1.0 agents and v0.2.0 servers work together, and the
  other way round.
- **Selectors:** `nvidia_gpu_snp` nodes gain one `gpu:device:<serial>` per card. Entries match by subset, so existing
  entries still match. `gpu:svn:*`, `gpu:coverage:supplemented` and `gpu:owner_supplement:*` appear only with min-SVN
  records or `owner_values = "supplement"`.
- **Refusal texts:** the reasons listed under Changed read differently in the server log (and at the agent with
  `detailed_refusals = true`); the old detail is kept in parentheses for the cross-attestor case. Update anything that
  matches the old texts. New Info line at load: `plugin loaded …`.
- **Reference values:** files made by v0.1.0 load unchanged. Fetching NVIDIA's values again with v0.2.0 can add
  `"min_svn"` records, which the servers enforce: a card whose driver emits the legacy opaque-data layout is then
  refused where its VBIOS RIM sets a floor (seen on GCP G4: VBIOS 98.02.C4.00.02 with driver 595.91.07; driver
  620.70.10 emits the field). A v0.1.0 server refuses a file with records.
- **`nvgpu-refvals enroll -rv`:** with NVIDIA's VBIOS value in `-rv` it enrols only the blocks nothing else covers,
  where v0.1.0 also enrolled the VBIOS value's blocks. Under the default `owner_values = "fallback"` that owner value
  is unused while NVIDIA's VBIOS value is loaded. If NVIDIA's VBIOS value is later removed so that the owner value
  becomes the VBIOS value, enrol again without it in `-rv`, or its blocks become uncovered and are refused by default.
- **`nvgpu-inspect`:** its JSON output has new fields.
- **TDX (new):** the server refuses a quote followed by any non-zero byte; zero padding, which the v0.2.0 agent
  removes, is accepted. Intel collateral must be refreshed before its nextUpdate (about a month), or every TDX
  attestation is refused.
- **H100:** cards that v0.1.0 refused now verify.

## [0.1.0] - 2026-12-01

First release. `nvidia_gpu_snp`, a SPIRE node attestor for AMD SEV-SNP confidential VMs with NVIDIA GPUs: the SNP
report verified against AMD's roots, every GPU's report against NVIDIA's device root, both bound to the server's
challenge and the trust domain (wire format 2), and each GPU's VBIOS and driver measurements appraised against
NVIDIA's RIMs or the owner's enrolment, with uncovered measured blocks refused by default. Strict configuration, terse
refusals by default, `nvgpu-inspect` and `nvgpu-refvals`, and real evidence from RTX PRO 6000 Blackwell boards and an
EPYC 8124P host as test fixtures, including live attestations. Reviewed twice before release (docs/REVIEWS.md).
