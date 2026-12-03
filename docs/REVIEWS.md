# Reviews before release

Each review was adversarial and AI-assisted, run separately from the build, with its findings reproduced as tests
before they were fixed.

Test names and comments refer to these labels.

- **M2** (2026-11-30): the first live run against a SPIRE 1.16.0 server, wire format 1, on SNP guests booted from disk.
  Its recordings are kept in `testdata/fixtures/e2e/`.
- **Battle test** (2026-11-30, findings F1-F8): an adversarial review of the M2 code, done separately from the build.
  It found no way past the signature, certificate chain, nonce or binding checks.
- **Re-check** (2026-12-01, findings R1-R7): a second separate review of the fixes, before publication.

The core held both times. What they found, and what changed:

| | finding | change |
|---|---|---|
| F1 | The launch measurement of a disk-booted guest covers the firmware only, so it does not name the guest image | Docs say so; measured direct boot shown live (`testdata/fixtures/e2e-v2/`); SNP identity fields as selectors |
| F2 | Measured GPU blocks that no reference value covers were accepted silently | Refused by default (`uncovered_blocks`), coverage selector |
| F3 | The evidence was bound to the challenge but not to the trust domain | Wire format 2: trust domain in the GPU nonce and the SNP report data |
| F4 | Repeated config keys and loosely typed values were accepted | Refused |
| F5 | Reference-value files: duplicate ids last-wins, lenient RIM conversion | Refused; strict conversion |
| F6 | Malformed `plugin_data` could panic the plugin | Parser panics recovered as errors |
| F7 | A ban or eviction lasts one guest launch (per-launch agent ID) | Documented (DESIGN §1) |
| F8 | Fuzzing stopped at the signature check | Fuzz targets on signed inputs |
| R1 | Docs listed `host_data` and an ID block as ways to identify the image; the host supplies both | Corrected: measured boot is the only way; what the two do prove is stated |
| R2 | An all-zero identity allow-list entry admitted reports with no identity | Refused |
| R3 | Refusal reasons had no size bound in the log | Capped at 512 bytes |
| R4 | A present but empty identity allow-list failed open | Refused |
| R5 | No fuzz target ran wire format 2 | Added |
| R6 | RIM conversion skipped some malformed documents | Fails closed |
| R7 | Very deeply nested `plugin_data` could exhaust the stack | Size cap before parsing |

Still open, and listed as limits in DESIGN §1: revocation, a TCB floor, binding the SVID key to the evidence, a
chip or device denylist, a signed CC-mode field (none of the fields we can read carries the mode; devtools mode is refused by its measurements, DESIGN §1), and a live relay test.

## v0.2.0 review

A separate adversarial review (2026-12-02) of the v0.2.0 code against v0.1.0, before release: the TDX and GPU-only
attestors, min-SVN records and the NVDAOD layout, owner supplements, the shared server code. Findings H1, M1, L1-L3 and
I1-I3; every one is in code or text new in v0.2.0, so no released version was affected. It found no way to get an
identity from evidence alone: H1 needs write access to a collateral file or the channel it is fetched over.

| | finding | change |
|---|---|---|
| H1 (High) | Intel collateral could carry a second, unsigned, case-variant copy of the signed TCB info or QE identity (`"TcbInfo"`, `"EnclaveIdentity"`), and that copy drove every policy decision. Shown: an OutOfDate platform accepted as UpToDate, and Intel's real QE identity kept current after its expiry with a real GCP quote | Collateral is refused at load unless each signed document is exactly `{<key>, "signature"}` with no key repeated anywhere, also across case. The same parse differential is in go-tdx-guest |
| M1 (Medium) | The docs said owner supplements never accept what vendor values refuse. With the default `uncovered_blocks = "refuse"`, a supplement does turn an uncovered-block refusal into a pass; that is its purpose | Docs corrected: a supplement never relaxes a vendor digest or min-SVN floor; it adds checks, and coverage for the blocks NVIDIA's values leave uncovered (DESIGN §4) |
| L1 (Low) | An owner supplement's min-SVN record could reuse the name of NVIDIA's record for another field, giving a second `gpu:svn` selector | Refused; the same name on the same field is still allowed, since it only raises NVIDIA's floor |
| L2 (Low) | A value with min-SVN records and no block was accepted, counted as unusable, and its floors dropped | Refused when the file is read |
| L3 (Low) | `tdx-collateral verify -allow-status` accepted `Revoked` and typos | It uses the server's rule |
| I1 (Info) | MRSERVICETD in format-5 quotes is neither checked nor a selector; with a non-default status list, go-tdx-guest's "relaunch advised" logic (TEE_TCB_SVN2) is skipped; go-tdx-guest checks the TDX module signer only against the TCB info's default module, not the matched module identity | Documented as limits (DESIGN §1, §12) |
| I2 (Info) | Stale docs: "no Hopper evidence"; the README's selector list lacked `gpu:coverage:supplemented` | Corrected |
| I3 (Info) | With `detailed_refusals = true` the agent sees the collateral file path and the loaded FMSPCs | Documented: `detailed_refusals` is a debugging aid (DESIGN §8, decision 8) |

What held (tried, with the code read against go-tdx-guest's and NVIDIA's SDK sources):
- TDX quote parsing and binding: non-zero bytes after the signed data refused; go-tdx-guest's size and type checks;
  bit flips in MRTD, report_data, TEE_TCB_SVN and the signature refused; report_data commits to the trust domain, the
  challenge and every GPU's report and chain, under a domain string SNP does not use; the GPUs are appraised against
  the bytes the binding covers.
- TD attributes and XFAM: DEBUG, MIGRATABLE and SEPT_VE_DISABLE-clear refused, unknown attribute bits refused, XFAM
  within go-tdx-guest's fixed masks.
- TCB policy: strict by default with go-tdx-guest's own check as well; Revoked, unknown statuses and a list without
  UpToDate refused; QE and TDX module levels checked independently; level matching cross-checked against
  go-tdx-guest's.
- PCK and CRLs: chain to the pinned root, CRL issuer equal to the PCK issuer, collateral issuer chains verified at
  every attestation; an exact duplicate `tcbInfo` key fails the signature.
- Allow-lists, agent IDs (TDX: PPID and GPU IDs from verified certificates, domain-separated and sorted; GPU-only: a
  hash of the sorted device IDs), one card presented twice refused.
- Cross-protocol: the three wire formats' strict key sets make their evidence mutually undecodable; selector types
  are per attestor.
- The serverkit refactor kept every v0.1.0 check of `nvidia_gpu_snp`.
- GPU-only: `tee:none` on every pass, `allowed_gpu_devices` enforced; DESIGN §11's claims match the code.
- NVDAOD parsing and min-SVN appraisal match NVIDIA's SDK @14ac893, stricter where the SDK is lenient.
- Owner supplements never relax a vendor digest (an overlapping block must match both); an unusable owner value
  refuses the GPU; owner driver values stay unused; in fallback mode an owner value is ignored while a vendor value is
  usable.
- `-version` acts only on an exact argument; new configuration keys are strictly typed; duplicate collateral FMSPCs
  are refused.
