# Fixtures

Real evidence from the author's lab boards: NVIDIA RTX PRO 6000 Blackwell (Server Edition and Max-Q) attestation
reports and certificate chains, AMD SEV-SNP reports from an EPYC 8124P (Siena) host with their VCEK/ASK/ARK, and the
reference values used to appraise them.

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

`manifest.json` gives each capture's provenance (board, firmware, host, date,
how it was captured) and the SHA-256 of every file; the tests verify the whole set against it before using any of it.

Evidence is signed public data: device certificates carry serial numbers, and they are kept as captured because any
change would break the vendors' signatures. There are no private keys here.

No NVIDIA RIM content is included, by design: NVIDIA's reference integrity manifests are NVIDIA's to distribute.
Vendor reference values come from NVIDIA's RIM service, fetched by the operator (`cmd/nvgpu-refvals fetch`) or by the
opt-in test `NVGPU_FETCH_RIMS=1 go test ./pkg/refvals` (cached in the gitignored `testdata/rim-cache/`). Offline
tests use synthetic vendor values built from the captures here (`internal/testrefs`). `refvals/rvps-owner-maxq.json`
is the operator's own measurement of the author's Max-Q card.
