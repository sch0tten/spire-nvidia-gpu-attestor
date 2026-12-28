# Testing (v0.3.0)

What the test suite checks, how it is built, and how to extend it. "Tested" in this project means this suite;
"validated" means a live run on real hardware ([VALIDATION.md](VALIDATION.md)).

At v0.3.0: 355 test functions and 28 fuzz targets in 37 packages; `go test -race ./...` runs 1216 tests and subtests.
Two tests are skipped by default, both opt-in tests that download NVIDIA's RIMs. Statement coverage of the verifying
code (the `pkg/` packages without the hardware collector, the three servers, the three agents and what they share)
is 93%.

## Running it

| command | what runs | needs |
|---|---|---|
| `go test -race ./...` | every test, with the race detector | Go 1.27.5; no network, no GPU, no TEE |
| `make ci` | the CI script in a `golang:1.27.5` container: gofmt, `go mod tidy` check, vet (cgo and no cgo), golangci-lint, tests with the race detector, the coverage floor, a fuzz smoke run, govulncheck, the Linux builds | podman or docker |
| `scripts/fuzz.sh [pattern]` | every fuzz target for `FUZZTIME` (default 30 s) | |
| `NVGPU_FETCH_RIMS=1 go test -run NVIDIA ./pkg/refvals` | conversion of NVIDIA's real RIMs, fetched for the run | network to NVIDIA's RIM service |
| `tools/attest-probe` | a live attestation against a running SPIRE server, as an agent | a confidential VM with GPUs ([VALIDATION.md](VALIDATION.md)) |

`make ci` runs the tests on the architecture of the machine it is on; on a machine that is not amd64 only the cgo
build runs in an amd64 container, because the race detector does not start under emulation. The public CI is the
amd64 run. When a test fails there, the CI script prints what the test printed. Outside a container, the script
(`make ci-native`) needs the Go 1.27.5 toolchain itself first on `PATH`: with an older `go` command that switches
toolchains, govulncheck fails to load the packages (seen with Go 1.22.2).

The suite makes no network call: every vendor service is replaced by a recording or by a local server on a loopback
socket. It reads no clock where a certificate or a response has a validity period: those tests run at the time
recorded with the fixture (below).

## Layers

Each layer answers a different question. A change to verification code usually needs a test in more than one.

| layer | question | where | inputs |
|---|---|---|---|
| 1. Parsers and rules | Does one function accept exactly what it should? | `pkg/nvgpu`, `pkg/refvals`, `pkg/nvocsp`, `pkg/snp`, `pkg/tdx`, `pkg/evidence`, `internal/jsonstrict`, `internal/pluginconf` | tables of cases; real captures |
| 2. Signed but hostile | Does the verifier refuse evidence whose signatures are valid and whose content is wrong? | the same packages, `internal/server` | a synthetic device PKI that signs anything (`internal/bttest`): GPU reports, certificate chains, OCSP responses; synthetic Intel collateral (`internal/tdxtest`) |
| 3. Real evidence | Does the verifier accept what the hardware and the vendors really produce? | every `pkg/` package | `testdata/fixtures`: GPU captures, SNP reports, TDX quotes, AMD's CRLs, NVIDIA's OCSP responses |
| 4. Recorded attestations | Does a complete exchange recorded live still verify, with the same selectors, and fail when anything in it changes? | `internal/server`, `internal/tdxserver`, `internal/gpuserver` | `testdata/fixtures/e2e*`: challenge, evidence and expected selectors of live runs |
| 5. The plugins | Do the production plugins behave the same through SPIRE's plugin API: Configure, Validate, the challenge stream, status codes, log lines? | `internal/server`, `internal/agent` and the TDX and GPU-only pairs | the plugin loaded in process with the SDK's `plugintest` |
| 6. Across attestors | Is a rule that all three attestors share enforced by all three, and do the documents match the code? | `internal/crosscheck` | the three server plugins and the three agent plugins side by side; README and docs |
| 7. Shared agent suite | Do the three agents treat their settings and the OCSP exchange identically? | `internal/agenttest`, run by each agent package | a replaying collector and a local OCSP responder |
| 8. Command-line tools | Do the CLIs print, write and exit as documented? | `cmd/*` | fixtures; local HTTPS servers standing in for AMD, Intel and NVIDIA |
| 9. Fuzzing | Does any input crash a parser or make a verifier accept what it must not? | 28 targets (list below) | seeds from the fixtures and the synthetic PKI |
| 10. Live | Does it work on the hardware? | `tools/attest-probe`, real `spire-agent` | a confidential VM; results in [VALIDATION.md](VALIDATION.md) |

Layers 2 and 3 are deliberate opposites. Real evidence shows that genuine devices pass and that nothing in the
verifier depends on a detail only the synthetic PKI has; the synthetic PKI makes every refusal reachable, because the
test holds the signing keys. A verification rule is complete when it has both: a real input that passes and a signed
synthetic input that is refused for that rule and no other.

## Conventions

- **Fail, never skip.** A test that needs a fixture fails when the fixture is missing or its SHA-256 differs from
  `testdata/fixtures/manifest.json`. A file under `testdata/fixtures` that the manifest does not list also fails the
  loader. The only skips are the two opt-in tests that need NVIDIA's RIM service.
- **Pinned clocks.** Certificates, CRLs, OCSP responses and Intel collateral expire. Every test that verifies one
  takes its time from the fixture's entry in the manifest (`verify_time`, else the capture time), never from the wall
  clock, and the production code
  takes its clock from a field the test sets (`Verifier.Clock`, the plugins' replay hooks, `agentkit.Hooks`). A test that passes
  only until a recording expires is a defect: the suite has separate cases that move the clock past each validity
  period and expect the refusal.
- **The reason is part of the result.** A refusal test asserts the text of the error, not only that there is one, so
  that a case cannot pass because an earlier, unrelated check refused the input first.
- **A send that finds the stream ended is not a failure.** A server may refuse before it reads the client's first
  message (a plugin that is not configured does). gRPC then returns `io.EOF` from the client's send and the server's
  status from the next receive. The stream harnesses of the server tests read that status. A harness that fails on
  the `io.EOF` passes on an idle machine and fails now and then on a busy one, which is how v0.3.0 met it on the
  public CI.
- **Names say what kind of statement a test makes.**

  | name contains | statement |
  |---|---|
  | `HOLDS` | a defence: an attack that must fail |
  | `INFO` | a documented limit ([DESIGN.md](DESIGN.md) §1, §14): behaviour that is not a defence and is written down. It changes only together with the document |
  | `BT`, `RC`, `REVIEW`, `Audit`, `REVIEW030` | the regression test of a finding of the battle test, the re-check, the v0.2.0 review, the v0.3.0 audit or the v0.3.0 pre-release review ([REVIEWS.md](REVIEWS.md)) |
  | `Real`, `G4`, `H100`, `GCP`, `E2E`, `V030` | runs on recorded real evidence of that source (`V030`: the live run of this release, [VALIDATION.md](VALIDATION.md) row 5, replayed under the live servers' own policies) |
- **Vendor material.** NVIDIA's RIM content is never in the repository: reference values in tests are synthetic
  (`internal/testrefs`). Device evidence, certificates, CRLs and OCSP responses are committed unmasked, because a
  masked serial would break the vendor's signature; `testdata/fixtures/README.md` gives the provenance of every set.
  No private key and no secret is ever a fixture: the synthetic PKI generates its keys at test time.
- **Documents are tested.** `internal/crosscheck` parses every configuration example of the operator's guide and the
  design document, server and agent, with the plugins' own strict decoders, and checks that the settings tables of the
  operator's guide name exactly the keys the plugins accept.

## Revocation (v0.3.0): where each rule is tested

NVIDIA OCSP (`gpu_ocsp`), by rule of [DESIGN.md](DESIGN.md) §14.2:

| rule | synthetic PKI | NVIDIA's real responses |
|---|---|---|
| a successful basic response, within the size bound, in canonical DER | `pkg/nvocsp` `TestSingleResponse` (response statuses, response type), `TestChainOfResponses` (size, trailing bytes), `TestHOLDS_TheUnsignedEnvelopeIsHeldToItsDER` (validly signed responses with bytes added in each unsigned place), `TestREVIEW030_V7_TheUnsignedPartHoldsOnlyTheIssuersCertificates` (other elements and other issuers' certificates in the certificate list, algorithm parameters) | `TestReal_EnvelopeIsCanonical`; `TestReal_Refused`: every single-bit change of a real response is refused |
| one status, about this certificate under this issuer | `TestSingleResponse`, `TestHOLDS_GoodForTheSameSerialUnderAnotherCA`, `TestChainOfResponses` (responses swapped, missing, one too many) | `TestReal_Refused` (a response of another card, of another chain position) |
| status good; revoked (any reason, `certificateHold` included) and unknown refused; the status is one element | `TestSingleResponse`, `TestRevokedIntermediate`, `TestREVIEW030_V4_TheStatusIsOneElementReadByItsTag`; `pkg/gpuattest` `TestOCSP_RevokedCardRefused` | none: NVIDIA's responder has stated `good` for every certificate asked about |
| the nonce of this attestation, exactly once | `TestSingleResponse` (absent, other, twice, wrong length); `pkg/gpuattest` `TestOCSPNonce` | `TestReal_Refused` (another nonce); `internal/crosscheck` `TestOCSP_Refusals` (responses of another attestation); `internal/tdxserver`, `internal/gpuserver` `TestV030LiveRefusalsReplay` (evidence a live server refused for it, replayed to the same words) |
| validity window and clock skew | `TestSingleResponse` (expired, from the future, at the boundaries) | `TestReal_ResponsesVerify` at the recorded time; expired a day later; `TestV030StapledRecordingRefusals` (responses stapled live: good after 23 hours, refused after 25 and an hour before they were produced) |
| signature by the issuer, or by a responder the issuer authorised directly | `TestSingleResponse` (20 signer cases: no OCSP-signing usage, expired, a responder of the CA above, issued by the device, the device's own key, another curve, another hash) |
| the chain the responses are checked against names one device, directly above the leaf | `pkg/nvgpu` `TestREVIEW030_V2_ChainShape`; `pkg/gpuattest` `TestREVIEW030_V2_*` (a CA inserted under the device certificate: a chosen identity, one card as two, a status signed by the card) | `pkg/nvgpu` `TestREVIEW030_V2_RealChainsNameOneDeviceDirectlyAboveTheLeaf` (every recorded chain) | `TestReal_ResponderCertificates`, `TestReal_UnderTheEmbeddedRootOnly` |
| all GPUs or none; count per chain | `pkg/gpuattest` `TestOCSP_AllOrNone`, `TestOCSP_Missing` | `internal/crosscheck` `TestOCSP_WireBounds` |
| off, accept, require | `pkg/gpuattest` `TestOCSP_Synthetic`, `TestOCSP_INFO_OffLooksAtNothing` | `internal/crosscheck` `TestOCSP_SettingMatrix` on the three production servers; `internal/tdxserver`, `internal/gpuserver` `TestV030RecordingsAttestWithTheLiveSelectors` and `TestV030ModesOnTheLiveRecordings` (the live run's recordings under the live servers' policies: the live selectors, and the same six cases) |
| the field on the wire: optional, bounded, strict, outside the binding | `pkg/evidence` `TestOCSPField*`, `TestINFO_BindingDoesNotCoverOCSP`, the three `FuzzDecode*` targets | |
| the agent: what is asked, cached, refused by the transport | `pkg/nvocsp` `TestFetch_*`; `pkg/gpuattest` `TestStapler*`; `internal/agenttest` (all three agents) | `internal/crosscheck` `TestOCSP_AgentToServer`: each real agent plugin, a responder replaying NVIDIA's responses, each real server plugin |
| settings and their errors | `internal/agenttest`, `internal/agentkit`, `internal/crosscheck` `TestOCSP_Configuration` | |
| the CLI | `cmd/nvgpu-ocsp` (`TestCheck*`, `TestUsage`) | `TestVerify_RealResponses`, `TestVerify_StapledEvidence`, `TestVerify_LiveStapledEvidence` |

AMD CRL (`amd_crl`), by rule of §14.1:

| rule | test |
|---|---|
| AMD's real lists load under the built-in ARK of their product line only | `pkg/snp` `TestCRL_RealListsVerify`, `TestCRL_OnlyTheARKsSignatureCounts` |
| a revoked ASK is refused, with AMD's date | `TestCRL_RealRevokedASKRefused` (the serial AMD revoked in 2022) |
| the validity window, to the second | `TestCRL_Window`, `TestVerifierWithCRL` |
| a list covers only certificates of its issuer | `TestCRL_CertificateOfAnotherIssuerIsNotCovered` |
| encodings and bounds | `TestCRL_Encodings`, `FuzzParseCRL` |
| only a complete list loads: no delta list, no list for one distribution point, no indirect entry, no unknown critical extension, nothing after the list | `TestREVIEW030_V6_OnlyACompleteListLoads` |
| the list is tied to the chain a report is verified against (the path go-sev-guest takes for Milan, Genoa and Turin, with that library's recorded Milan attestation) | `TestREVIEW030_V1_*`: the right chain and list pass; another product line's files and list, a self-made ARK and list, another certificate in the ASK file are refused; `internal/server` `TestREVIEW030_V1_*` (the same at Configure) |
| a list that names the ASK is refused whether or not it is current | `TestREVIEW030_V5_*` (`pkg/snp`, `cmd/snp-crl`) |
| the server: recorded attestations pass, an expired list refuses all, warnings, configuration errors, unchanged when unset | `internal/server` `TestCRL*` |
| the CLI: fetch writes nothing it cannot verify, and writes a list that names the ASK; exit codes | `cmd/snp-crl` (`TestCLI`, `TestFetchWritesNothingItCannotVerify`, `TestREVIEW030_V3_FetchKeepsTheListThatNamesTheASK`) |

## Fixtures

`testdata/fixtures/manifest.json` lists 43 groups and 163 files with their source, the date and the SHA-256 of every
file; `scripts/fixtures-rehash.py` recomputes the hashes after a deliberate change. Groups:

| kind | content |
|---|---|
| GPU captures (`gpu/`) | nonce, signed SPDM report and certificate chain of real cards: RTX PRO 6000 Blackwell Server Edition and Max-Q, H100, under several drivers |
| SNP (`snp/`) | a real report with its VCEK, ASK and ARK |
| recorded attestations (`e2e/`, `e2e-v2/`, `e2e-gcp/`) | challenge, evidence and selectors of live runs: SEV-SNP in the lab, TDX and GPU-only on Google Cloud. `e2e-gcp/c595-*` (the run of this release): evidence with NVIDIA's responses stapled at attestation time, the same without, and evidence the live server refused, with its refusal |
| CC mode (`cc-mode/`) | captures with confidential-computing mode on and in devtools mode |
| Intel collateral (`intel/`, `intel-2026-12-28/`) | TCB info, QE identity, CRLs for the recorded TDX quotes, as fetched for each run |
| AMD CRLs (`amd-crl/`) | AMD's lists for Milan, Genoa and Turin |
| NVIDIA OCSP (`ocsp/`) | NVIDIA's responses for five captures and three recorded attestations, each asked with the nonce that attestation derives |
| reference values (`refvals/`) | owner-enrolled values; no NVIDIA RIM content |

## Fuzz targets

`scripts/fuzz.sh` runs all of them and fails when fewer than 28 are found. A crash leaves its input under the
package's `testdata/fuzz/<Target>/`; it is committed as a regression seed with the fix.

| package | targets |
|---|---|
| `pkg/nvgpu` | `FuzzSignedReport`, `FuzzSignedNVDAOD`, `FuzzParseOpaque`, `FuzzParseReport`, `FuzzVerify`, `FuzzParseChain`, `FuzzFwid`, `FuzzVbiosVersion` |
| `pkg/refvals` | `FuzzAppraiseModel`, `FuzzConvertRIM`, `FuzzParseRefs`, `FuzzFromRIM`, `FuzzParse` |
| `pkg/nvocsp` | `FuzzVerify` |
| `pkg/evidence` | `FuzzDecode`, `FuzzDecodeHello`, `FuzzDecodeGPUOnly`, `FuzzDecodeTDX`, `FuzzBindingSplits` |
| `pkg/snp` | `FuzzVerify`, `FuzzParseCRL` |
| `pkg/collector/tdxcollector` | `FuzzTrimQuote` |
| `internal/server` | `FuzzAppraise`, `FuzzAppraiseV2`, `FuzzConfigure` |
| `internal/tdxserver` | `FuzzAppraise` |
| `internal/pluginconf` | `FuzzDecode` |
| `internal/jsonstrict` | `FuzzCheckKeys` |

The targets that fuzz a verifier assert more than "no crash". `pkg/nvocsp` `FuzzVerify`, for example, starts from
validly signed responses and fails when an accepted input carries other signed data than the genuine response, and
the `FuzzDecode*` targets fail when a decoded message exceeds a wire bound.

## Adding a test

- **A new refusal rule:** add the case to the package's table with the exact error text; build the input with
  `internal/bttest` so that every other check passes; add a real fixture that the rule accepts.
- **A new setting:** add it to the Config, to the settings table of the operator's guide (the suite fails until both
  agree), to the plugin's configuration-error table, and, when all attestors have it, to `internal/crosscheck`.
- **A new fixture:** put the files under `testdata/fixtures/<group>`, add the group to `manifest.json` with its
  source, date and `verify_time`, run `scripts/fixtures-rehash.py`, and describe it in `testdata/fixtures/README.md`.
  Record the fixture with the project's own tools (`nvgpu-inspect`, `attest-probe -out`, `snp-crl fetch`,
  `nvgpu-ocsp check -o`), so that the bytes are the ones the code under test produces or consumes.
- **A documented limit:** an `INFO` test that shows the behaviour, and the sentence in DESIGN §1 or §14.
- **A finding of a review:** a regression test named after the finding, and its row in [REVIEWS.md](REVIEWS.md).

## What the suite does not cover

- **The hardware collector** (`pkg/collector`: NVML, `/dev/sev-guest`, the TDX quote interface). It needs the
  devices and runs only live; the agents are tested with a collector that replays recorded evidence.
- **Vendor services as they behave today.** The suite replays what AMD, Intel and NVIDIA answered on the day of the
  recording. A change of NVIDIA's responder (another signature algorithm, another responder hierarchy, a shorter
  validity) shows in a live run or in `nvgpu-ocsp check`, not in `go test`.
- **A real revoked NVIDIA certificate** and **a real list in which AMD revokes a current ASK.** Neither exists in a
  form the project could record; both refusals are tested on the synthetic PKI and, for AMD, on the one serial AMD
  did revoke.
- **SPIRE itself.** The plugins are tested through the plugin SDK, not inside a running server and agent; that is
  the live run.
- **Timing and load.** Latency is measured live ([VALIDATION.md](VALIDATION.md)); there is no benchmark suite.
