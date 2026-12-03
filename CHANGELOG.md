# Changelog

All notable changes to this project are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [Semantic Versioning](https://semver.org/)
(pre-1.0: a minor version may change behaviour, and says how below).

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
