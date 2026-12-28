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

Still open, and listed as limits in DESIGN §1: a TCB floor, binding the SVID key to the evidence, a chip or device
denylist, a signed CC-mode field (none of the fields the plugin can read carries the mode; devtools mode is refused by
its measurements, DESIGN §1), and a live relay test. Revocation, open until v0.2.0, is an optional check since v0.3.0
with the limits of DESIGN §14.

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

## v0.3.0 audit

An AI-assisted security audit of the released v0.2.0 code (2026-12-27): the verification paths read again against
the SPDM, RFC and vendor sources, the dependencies and the toolchain checked against the Go vulnerability database,
the build and release workflows. Findings A1-A7. Each was reproduced as a test before it was fixed
(`audit_v030_test.go` in the package named). None gives an identity from forged evidence: every signature, chain,
nonce and binding check of v0.2.0 held. A2 is the one that weakens a decision the server makes.

| | finding | affects v0.2.0 | change |
|---|---|---|---|
| A1 (Low) | govulncheck reported two known vulnerabilities as reachable, both excessive CPU use: GO-2026-7052 (HTTP/2, in Go 1.27.4 and `golang.org/x/net` v0.63.0), reached from the plugins' gRPC serving and from `nvgpu-refvals fetch`; GO-2026-7051 (IDNA processing, `golang.org/x/net`), reached from `nvgpu-refvals fetch` | yes. In the plugins the HTTP/2 peer is SPIRE itself over a local socket | Go 1.27.5, `golang.org/x/net` v0.64.0, `google.golang.org/grpc` v1.85.1; govulncheck reports none |
| A2 (Medium) | The signed SPDM request inside a GPU report was not checked. A report made with a GET_MEASUREMENTS request for a single block, or for the block count, is signed like any other and was returned as the GPU's measurements, so the rule "every measured block is covered by a reference value" held only for the blocks the agent chose to ask for. A leaf key on a curve other than P-384 also verified | yes: an agent could leave a measured block out of the appraisal. The blocks named by the reference values still had to be present and equal | The request must ask for all measurement blocks with a signature; the leaf key must be ECDSA P-384 (`pkg/nvgpu`) |
| A3 (Low) | Identity strings from the signed opaque data (chip, project, SKU, versions) were checked for presence only and reach selector values, RIM ids and log lines | yes: only firmware NVIDIA signed can set them, so this is defence in depth | Letters, digits, `.`, `_`, `-`, at most 64 characters; RIM ids built from them are checked the same way |
| A4 (Low) | Duplicate JSON keys were detected after `strings.ToLower`; `encoding/json` matches keys by Unicode simple case folding, under which U+017F and U+212A spell `s` and `k`. `{"sha256": …, "ſha256": …}` passed as two keys and the second filled the field | yes, in files the operator supplies (reference values, collateral) and in the evidence decoders, where the exact key set already refused such a key | Keys are compared as `encoding/json` folds them (`internal/jsonstrict`) |
| A5 (Low) | Intel's signatures over the TCB info, the QE identity and the two CRLs were verified at the first attestation, not when the collateral file was loaded. An edited or damaged file loaded, `tdx-collateral check` called it current, and every attestation then failed | yes: a late check, not a bypass. Nothing unsigned was used for a decision | The four signatures are verified at load (`pkg/tdx`) |
| A6 (Low) | `nvgpu-refvals fetch` followed redirects to any host and to plain HTTP; `tdx-collateral fetch` used an HTTP client without a timeout or a size bound. The RIM's XML signature is not verified (DESIGN §1), so the TLS channel to NVIDIA's host is what authenticates a fetched RIM | yes, for an operator fetching over a network that can redirect | Redirects only over HTTPS to the same host; a bounded HTTPS-only getter with a timeout |
| A7 (Info) | The workflows used old major versions of `actions/checkout` and `actions/setup-go` (an older Node runtime) and left the checkout token in the work tree for the later steps | the build, not the binaries | `actions/checkout` v7.0.1 and `actions/setup-go` v7.1.0, pinned by commit as before; `persist-credentials: false` |

What held (tried again in this audit):
- The GPU report's signature, chain, nonce and FWID checks, on real captures and on reports signed by the synthetic
  PKI; bounds on every length the parser reads.
- The CPU↔GPU binding of the three wire formats, and their strict key sets.
- The SNP checks of v0.1.0 and the TDX checks of v0.2.0, including the H1 fix.
- Reference-value appraisal: an owner value never relaxes a vendor digest or a min-SVN floor.
- Configuration: unknown, repeated and wrongly typed keys refused in all three servers.
- The plugins open no listener and make no network call; the release workflow builds from the tag, attests the
  artifacts and publishes nothing else.

Not changed, and stated as limits: the SPDM version byte and slot are not pinned; RIM XML signatures are not
verified; no SNP TCB floor (DESIGN §1).

## v0.3.0 pre-release review

An AI-assisted adversarial review of the v0.3.0 changes (2026-12-27), run separately from the work that wrote them:
the revocation checks (`amd_crl`, `gpu_ocsp`, the two tools) and the audit fixes A1-A7. Findings V1-V9, each
reproduced as a test before it was fixed (`review_v030_test.go` in the package named).

The review found no way to pass `gpu_ocsp = "require"`, or to obtain the selector `gpu:ocsp:good`, with a revoked
certificate, with responses of an earlier attestation or with responses about other certificates. It did find that
the AMD check could be anchored on the wrong certificates (V1), and a defect that predates v0.3.0 in what the server
takes as a GPU's device identity (V2), on which the OCSP check relied.

| | finding | affects v0.2.0 | change |
|---|---|---|---|
| V1 (Medium) | The AMD list was verified against the certificate in `ark_path` and looked up for the certificate in `ask_path`. For Milan, Genoa and Turin reports go-sev-guest verifies the VCEK against the ARK and ASK it carries for the product line and does not look at the certificates handed to it, so nothing tied the files to the chain that had verified the VCEK. `amd_product = "milan"` with Genoa's files and Genoa's list, a self-made ARK with its own list, or the VLEK signing certificate in `ask_path` all passed the check without the ASK that signed the VCEK ever being looked up | no: `amd_crl` is new. Found before release | The list must be signed by the ARK the server carries for `amd_product`, and the certificate looked up is the ASK it carries; `ark_path` and `ask_path` must be those two certificates and `vcek_path` must carry that ASK's signature, or `amd_crl` is a configuration error. Without `amd_crl` such files give a warning (`pkg/snp`, `internal/server`) |
| V2 (Medium) | NVIDIA's device identity certificate is a CA certificate without a path length, because the card issues its leaf with it at each boot. The server took the certificate directly above the leaf as the device identity certificate. A holder of one card's device key could put a CA certificate of their own between the leaf and the real device certificate, with any subject serial number, and the server then reported that number as the device: a chosen `gpu:device` value and GPU-only agent ID, a pass of `allowed_gpu_devices` for another card's identity, one card counted as several, and, with `gpu_ocsp` on, `gpu:ocsp:good` on a status that the card's own key had signed | yes, for an attacker who has extracted a device key that NVIDIA has not revoked. The measurements still had to match the reference values | A chain may run through a certificate that names a device (a subject serial number) directly above the leaf only; the device identity is held to letters, digits, `.`, `_`, `-`, at most 64 characters (`pkg/nvgpu`, `pkg/gpuattest`) |
| V3 (Medium) | `snp-crl fetch` did not write a list that named the ASK: a valid, current list from AMD was dropped at the moment it mattered, and a server restarted by the same job went on with the older list | no: new tool | The list is written, the line printed says REFUSED, and the exit code is 1; the server refuses to start with that list (`cmd/snp-crl`) |
| V4 (Low) | The OCSP certificate status, a choice of one element, was read as three optional fields, and "revoked" was taken to mean a revocation time other than the zero time. A response with both a good and a revoked status at the year 1 counted as good. Only a responder key can sign such a response | no: new code | The status is one element read by its tag; a status tagged revoked is a revocation whatever its content (`pkg/nvocsp`) |
| V5 (Low) | For a list past its `nextUpdate` that names the ASK, `snp-crl check` printed "is not listed" and the server started with a warning about the date only | no: new code | Whether a list names the ASK is decided apart from its window: the tool reports both, and the server refuses to start (`pkg/snp`, `cmd/snp-crl`, `internal/server`) |
| V6 (Low) | CRL extensions were not looked at: a delta list, a list for one distribution point, an indirect list or a list with an unknown critical extension loaded as a complete list. Each needs the ARK's signature | no: new code | Refused at load (RFC 5280 §5.2), with trailing bytes after a DER list (V9) (`pkg/snp`) |
| V7 (Low) | DESIGN §14.2 said that nothing but the signed content travels in an accepted OCSP response. The certificate list, which the signature does not cover, was read as up to four elements of any type and those that were no certificate were skipped; the signature algorithm's parameters were free | no: new code. No effect on a decision | The list holds certificates that the issuing CA signed, or its own, and nothing else; the algorithm has no parameters. NVIDIA's recorded responses pass unchanged. The statement in DESIGN is now exact (`pkg/nvocsp`) |
| V8, V9 (Info) | A test of a repeated `amd_crl` setting accepted any error that named the setting; bytes after a DER list were ignored, where DESIGN said refused; two documents named the earlier Go patch release | no | Test asserts the reason; trailing bytes refused; documents corrected |

Changed on a note of the review that was not a finding: the agent followed an OCSP redirect to any HTTPS host and
sent the request again there. The request names the device (certificate serial) and carries the nonce, so redirects
are now followed on the configured responder's host only.

What held (tried in this review):
- Response to certificate matching: the CertID's issuer name hash, issuer key hash and serial, per certificate and in
  chain order; a good answer for the same serial under another NVIDIA CA is refused.
- Who may sign a status: the issuing CA or a responder it issued directly for OCSP signing; a card's own key, a
  responder of another level and a responder issued by a responder are refused.
- The nonce: derived from the challenge and the trust domain, required once; responses of another attestation, of
  another trust domain and of another attestor are refused.
- Time: every decision uses the clock given to the verifier. The suite was run with the process clock moved by three
  days and by three years, with the same results.
- All-or-none: an attestation in which one GPU has responses and another has none is refused in every mode.
- Parsing: 21.5 million fuzz executions over the response and evidence parsers without a finding; evidence field
  bounds; no data race under `-race`.
- The AMD check with the right files: signature, issuer, window, the revoked serial on AMD's real Genoa list.
- The audit fixes A1-A7.

Stated as limits, not changed: a device key that NVIDIA has not revoked still speaks for its own card (the
measurements it signs are what the card's firmware reports, DESIGN §1); the leaf certificate has no revocation
status; the responder's own certificate is not checked for revocation (DESIGN §14.2).
