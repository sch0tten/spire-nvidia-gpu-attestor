# Reviews before the first release

Test names and comments refer to these labels.

- **M2** (2026-11-30): the first live run against a SPIRE 1.16.0 server, wire format 1, on SNP guests booted from disk.
  Its recordings are kept in `testdata/fixtures/e2e/`.
- **Battle test** (2026-11-30, findings F1-F8): an adversarial review of the M2 code, done separately from the build.
  It found no way past the signature, certificate chain, nonce or binding checks.
- **Re-check** (2026-12-01, findings R1-R7): a second independent review of the fixes, before publication.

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
