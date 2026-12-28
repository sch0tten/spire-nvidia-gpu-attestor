package gpuattest

// Battle-test cases (independent review, 2026-11-30; findings F1-F8 in docs/REVIEWS.md).
// "Regression" tests pin a finding that was fixed; "INFO" tests assert a documented limit (docs/DESIGN.md §1) and
// should change only together with it; "HOLDS" tests assert a defence that held.

import (
	"bytes"
	"crypto/elliptic"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/bttest"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/testrefs"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/refvals"
)

const opFwid = 20

var btClock = func() time.Time { return time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC) }

var btNonce = bytes.Repeat([]byte{0x42}, 32)

// synthetic returns an appraiser that trusts ONLY the synthetic root, with the same reference values as the lab
// (synthetic vendor values for the SE + driver, the real owner enrolment for the Max-Q).
func synthetic(t *testing.T) (*Appraiser, *bttest.CA) {
	t.Helper()
	a := appraiser(t, true)
	ca := bttest.NewCA(t)
	a.Verifier = &nvgpu.Verifier{Roots: ca.Pool(), Clock: a.Verifier.Clock}
	return a, ca
}

// clone re-signs a real capture's report (optionally edited) with a synthetic device.
func clone(t *testing.T, d *bttest.Device, capture string, edit func(r *bttest.Report)) nvgpu.Evidence {
	t.Helper()
	raw, _, _ := fixtures.GPU(t, capture)
	r := bttest.ParseReport(t, raw)
	if !bytes.Equal(r.Unsigned(), raw[:len(raw)-96]) {
		t.Fatal("report editor does not round-trip the capture")
	}
	r.SetNonce(btNonce)
	if edit != nil {
		edit(r)
	}
	return nvgpu.Evidence{Report: d.Sign(t, r.Unsigned()), CertChain: d.Chain(t, r.OpaqueField(opFwid))}
}

func nonce(int) []byte { return btNonce }

// HOLDS: the synthetic PKI is not trusted by the production verifier.
func TestBT_SyntheticDeviceRefusedByProductionRoot(t *testing.T) {
	_, ca := synthetic(t)
	ev := clone(t, ca.NewDevice(t, "BT01"), "maxq-c01", nil)
	if _, err := appraiser(t, true).Appraise([]nvgpu.Evidence{ev}, nonce); err == nil || !strings.Contains(err.Error(), "NVIDIA root") {
		t.Fatalf("want a chain refusal, got %v", err)
	}
}

// Regression (battle-test F2): measured non-zero blocks that no reference value covers used to be accepted with any
// value and surfaced nowhere. Now: refused by default; accepted only with AllowUncovered (uncovered_blocks =
// "report"), and then visible (Appraisal.Uncovered, gpu:coverage:partial); with a full enrolment they are enforced.
func TestBT_UncoveredBlocks(t *testing.T) {
	_, ca := synthetic(t)
	d := ca.NewDevice(t, "BT01")
	// the 2026-11-09 enrolment: 19 VBIOS blocks, not 16 and 44
	partialStore := testrefs.Vendor(t)
	o, err := refvals.Load(fixtures.Refvals(t, testrefs.Owner)...)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range o {
		partialStore[k] = v
	}
	a := &Appraiser{Verifier: &nvgpu.Verifier{Roots: ca.Pool(), Clock: btClock}, Store: partialStore}
	if _, err := a.Appraise([]nvgpu.Evidence{clone(t, d, "maxq-c01", nil)}, nonce); err == nil || !strings.Contains(err.Error(), "[16 44] are covered by no reference value") {
		t.Fatalf("default must refuse uncovered blocks: %v", err)
	}
	a.AllowUncovered = true
	base, err := a.Appraise([]nvgpu.Evidence{clone(t, d, "maxq-c01", nil)}, nonce)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(base.GPUs[0].Appraisal.Uncovered, []int{16, 44}) || !contains(base.Selectors, "gpu:coverage:partial") {
		t.Fatalf("report mode: uncovered %v selectors %v", base.GPUs[0].Appraisal.Uncovered, base.Selectors)
	}
	changed := clone(t, d, "maxq-c01", func(r *bttest.Report) {
		r.SetBlock(t, 16, bytes.Repeat([]byte{0xEE}, 48))
		r.SetBlock(t, 44, bytes.Repeat([]byte{0xDD}, 48))
		r.SetBlock(t, 40, bytes.Repeat([]byte{0xCC}, 48)) // zero on the real card, covered by nothing either
	})
	got, err := a.Appraise([]nvgpu.Evidence{changed}, nonce)
	if err != nil || !reflect.DeepEqual(got.GPUs[0].Appraisal.Uncovered, []int{16, 40, 44}) {
		t.Fatalf("report mode accepts and lists them: %v %v", got, err)
	}
	// full enrolment (testrefs.OwnerFull) and the default: 16 and 44 are enforced, a non-zero 40 is uncovered
	full, _ := synthetic(t)
	full.Verifier.Roots = ca.Pool()
	r, err := full.Appraise([]nvgpu.Evidence{clone(t, d, "maxq-c01", nil)}, nonce)
	if err != nil || !contains(r.Selectors, "gpu:coverage:full") {
		t.Fatalf("full enrolment: %v %v", r, err)
	}
	for blk, want := range map[int]string{16: "mismatch in blocks [16]", 44: "mismatch in blocks [44]", 40: "[40] are covered by no"} {
		ev := clone(t, d, "maxq-c01", func(r *bttest.Report) { r.SetBlock(t, blk, bytes.Repeat([]byte{0xEE}, 48)) })
		if _, err := full.Appraise([]nvgpu.Evidence{ev}, nonce); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("block %d: %v (want %q)", blk, err, want)
		}
	}
}

// HOLDS: a covered block that differs is refused, also when the report is validly signed.
func TestBT_CoveredBlockChangeRefused(t *testing.T) {
	a, ca := synthetic(t)
	for _, blk := range []int{1, 2, 14, 21, 15, 41, 64} {
		ev := clone(t, ca.NewDevice(t, "BT01"), "maxq-c01", func(r *bttest.Report) { r.SetBlock(t, blk, bytes.Repeat([]byte{0xEE}, 48)) })
		if _, err := a.Appraise([]nvgpu.Evidence{ev}, nonce); err == nil || !strings.Contains(err.Error(), "mismatch") {
			t.Fatalf("block %d: %v", blk, err)
		}
	}
}

// HOLDS: a validly signed report that carries only some blocks (an SPDM request for one index, or a device that
// omits blocks) cannot pass: every block of the chosen values must be present.
func TestBT_PartialMeasurementSetRefused(t *testing.T) {
	a, ca := synthetic(t)
	for name, keep := range map[string]func(b bttest.Block) bool{
		"only block 2":        func(b bttest.Block) bool { return b.Index == 2 },
		"vbios blocks only":   func(b bttest.Block) bool { return b.Index <= 21 },
		"all but block 64":    func(b bttest.Block) bool { return b.Index != 64 },
		"all but block 1 (0)": func(b bttest.Block) bool { return b.Index != 1 },
		"none":                func(bttest.Block) bool { return false },
	} {
		ev := clone(t, ca.NewDevice(t, "BT01"), "maxq-c01", func(r *bttest.Report) {
			var kept []bttest.Block
			for _, b := range r.Blocks {
				if keep(b) {
					kept = append(kept, b)
				}
			}
			r.Blocks = kept
		})
		if _, err := a.Appraise([]nvgpu.Evidence{ev}, nonce); err == nil || !strings.Contains(err.Error(), "mismatch") {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// HOLDS: empty or truncated digests in a covered block never match (also not the all-zero reference of block 1).
func TestBT_EmptyAndShortDigestsRefused(t *testing.T) {
	a, ca := synthetic(t)
	for name, v := range map[string][]byte{"empty": {}, "one zero byte": {0}, "47 zero bytes": make([]byte, 47), "49 zero bytes": make([]byte, 49)} {
		ev := clone(t, ca.NewDevice(t, "BT01"), "maxq-c01", func(r *bttest.Report) { r.SetBlock(t, 1, v) })
		if _, err := a.Appraise([]nvgpu.Evidence{ev}, nonce); err == nil {
			t.Fatalf("%s digest in block 1 passed", name)
		}
	}
}

// HOLDS: one card counted once, whatever leaf (firmware) it presents; cards without a device serial are refused.
func TestBT_DeviceIdentityRules(t *testing.T) {
	a, ca := synthetic(t)
	d := ca.NewDevice(t, "BT01")
	e1 := clone(t, d, "maxq-c01", nil)
	e2 := clone(t, d, "maxq-c01", func(r *bttest.Report) { r.SetOpaque(opFwid, bytes.Repeat([]byte{7}, 48)) }) // other FWID, other leaf
	if _, err := a.Appraise([]nvgpu.Evidence{e1, e2}, nonce); err == nil || !strings.Contains(err.Error(), "same device") {
		t.Fatalf("same card, two leaves: %v", err)
	}
	if _, err := a.Appraise([]nvgpu.Evidence{clone(t, ca.NewDevice(t, ""), "maxq-c01", nil)}, nonce); err == nil || !strings.Contains(err.Error(), "device identity") {
		t.Fatalf("device identity without a serial: %v", err)
	}
	r, err := a.Appraise([]nvgpu.Evidence{e1, clone(t, ca.NewDevice(t, "BT02"), "maxq-c01", nil)}, nonce)
	if err != nil || !contains(r.Selectors, "gpu:count:2") {
		t.Fatalf("two cards: %v %v", r, err)
	}
}

// INFO: the device identity is a bare subject serialNumber string, not (issuer, serial) or the certificate key.
// Two cards with the same serial under different issuers collide: refused (fail-closed).
func TestBT_INFO_DeviceIdentityIsABareSubjectSerial(t *testing.T) {
	a, ca := synthetic(t)
	ca2 := bttest.NewCA(t)
	pool := ca.Pool()
	pool.AddCert(ca2.Root)
	a.Verifier.Roots = pool
	e1 := clone(t, ca.NewDevice(t, "SAME"), "maxq-c01", nil)
	e2 := clone(t, ca2.NewDevice(t, "SAME"), "maxq-c01", nil)
	if _, err := a.Appraise([]nvgpu.Evidence{e1, e2}, nonce); err == nil || !strings.Contains(err.Error(), "same device") {
		t.Fatalf("want fail-closed duplicate refusal, got %v", err)
	}
}

// HOLDS: the chain may carry junk (extra certificates, other PEM blocks, text): facts do not change, and a non-CA
// certificate above the leaf is refused.
func TestBT_ChainJunkDoesNotChangeFacts(t *testing.T) {
	a := appraiser(t, true)
	rep, chain, n := fixtures.GPU(t, "se-c01")
	nf := func(int) []byte { return n }
	base, err := a.Appraise([]nvgpu.Evidence{{Report: rep, CertChain: chain}}, nf)
	if err != nil {
		t.Fatal(err)
	}
	ca := bttest.NewCA(t)
	junk := append([]byte("# comment\n-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----\n"), chain...)
	junk = append(junk, bttest.PEM(ca.Root, ca.Identity)...)
	got, err := a.Appraise([]nvgpu.Evidence{{Report: rep, CertChain: junk}}, nf)
	if err != nil {
		t.Fatalf("junk in the chain: %v", err)
	}
	if !reflect.DeepEqual(got.Selectors, base.Selectors) || got.GPUs[0].Facts.DeviceID != base.GPUs[0].Facts.DeviceID {
		t.Fatal("facts changed with chain junk")
	}
	_, mq, _ := fixtures.GPU(t, "maxq-c01")
	end := []byte("-----END CERTIFICATE-----\n")
	leafOnly := mq[:bytes.Index(mq, end)+len(end)]
	withLeaf := append(append([]byte(nil), chain...), leafOnly...)
	if _, err := a.Appraise([]nvgpu.Evidence{{Report: rep, CertChain: withLeaf}}, nf); err == nil {
		t.Fatal("non-CA certificate above the leaf accepted")
	}
}

// INFO: ECDSA signatures are malleable ((r, s) and (r, n-s) both verify), so a real capture has a second byte
// encoding that verifies under NVIDIA's real chain without any key. The builder's FuzzVerify invariant ("a report
// that is not the capture never verifies") is therefore not true as written; the security claims still hold because
// nothing uses report bytes as an identity (duplicates are found by device serial) and the SNP report_data commits
// to the bytes actually presented.
func TestBT_INFO_SignatureMalleability(t *testing.T) {
	a := appraiser(t, true)
	rep, chain, n := fixtures.GPU(t, "maxq-c01")
	mal := append([]byte(nil), rep...)
	s := new(big.Int).SetBytes(mal[len(mal)-48:])
	s.Sub(elliptic.P384().Params().N, s)
	s.FillBytes(mal[len(mal)-48:])
	if bytes.Equal(mal, rep) {
		t.Fatal("not changed")
	}
	nf := func(int) []byte { return n }
	if _, err := a.Appraise([]nvgpu.Evidence{{Report: mal, CertChain: chain}}, nf); err != nil {
		t.Fatalf("second signature encoding refused (low-S enforced?): %v", err)
	}
	// HOLDS: the two encodings of one card's report are still one card.
	if _, err := a.Appraise([]nvgpu.Evidence{{Report: rep, CertChain: chain}, {Report: mal, CertChain: chain}}, nf); err == nil || !strings.Contains(err.Error(), "same device") {
		t.Fatalf("duplicate with the second encoding: %v", err)
	}
}

// Regression (an INFO case until the v0.3.0 audit, finding A3): identity strings from the signed opaque data went into
// the arch, RIM ids and selectors unvalidated, so a chip name with NULs, colons, spaces and newlines passed straight
// into the driver RIM id and the selector value. Such a report is refused now. (Only genuine firmware can sign these
// fields; a chip name that merely starts with "GB" still reads as "blackwell", which decides nothing by itself.)
func TestBT_IdentityStringsValidated(t *testing.T) {
	a, ca := synthetic(t)
	const opChipInfo = 35
	ev := clone(t, ca.NewDevice(t, "BT01"), "maxq-c01", func(r *bttest.Report) { r.SetOpaque(opChipInfo, []byte("GBogus\x00:x y\n")) })
	v := &nvgpu.Verifier{Roots: ca.Pool(), Clock: a.Verifier.Clock}
	if f, err := v.Verify(ev, btNonce); err == nil || !strings.Contains(err.Error(), "identity field chip") {
		t.Fatalf("chip info with separators and control characters: %v (facts %+v)", err, f)
	}
	ev = clone(t, ca.NewDevice(t, "BT02"), "maxq-c01", func(r *bttest.Report) { r.SetOpaque(opChipInfo, []byte("GBogus")) })
	f, err := v.Verify(ev, btNonce)
	if err != nil {
		t.Fatal(err)
	}
	if f.Arch != "blackwell" || f.DriverRimID != "NV_GPU_CC_DRIVER_GBogus_"+f.DriverVersion {
		t.Fatalf("arch %q driver rim %q", f.Arch, f.DriverRimID)
	}
}

// HOLDS: an unknown architecture does not bypass appraisal (no reference values for its ids: refused), and the
// Hopper-layout FWID extension works only with a matching FWID.
func TestBT_UnknownArchAndHopperLayout(t *testing.T) {
	a, ca := synthetic(t)
	ev := clone(t, ca.NewDevice(t, "BT01"), "maxq-c01", func(r *bttest.Report) { r.SetOpaque(35, []byte("AD102")) })
	if _, err := a.Appraise([]nvgpu.Evidence{ev}, nonce); err == nil || !strings.Contains(err.Error(), "driver reference value") {
		t.Fatalf("unknown arch: %v", err)
	}
	d := ca.NewDevice(t, "BT02")
	raw, _, _ := fixtures.GPU(t, "maxq-c01")
	r := bttest.ParseReport(t, raw).SetNonce(btNonce)
	fwid := r.OpaqueField(opFwid)
	for name, tc := range map[string]struct {
		ext  []byte
		pass bool
	}{
		"matching":        {append([]byte("any prefix"), fwid...), true},
		"other FWID":      {bytes.Repeat([]byte{9}, 48), false},
		"FWID not last":   {append(append([]byte(nil), fwid...), 0), false},
		"shorter than 48": {fwid[:47], false},
	} {
		leaf := d.Leaf(t, "L", pkix.Extension{Id: bttest.OIDHopper, Value: tc.ext})
		_, err := a.Appraise([]nvgpu.Evidence{{Report: d.Sign(t, r.Unsigned()), CertChain: bttest.PEM(leaf, d.Brom, ca.Prov, ca.Identity)}}, nonce)
		if (err == nil) != tc.pass {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// HOLDS: a leaf whose issuer is itself the trust anchor has no device-identity level and is refused.
func TestBT_LeafDirectlyUnderAnchorRefused(t *testing.T) {
	a, ca := synthetic(t)
	d := ca.NewDevice(t, "BT09")
	pool := x509.NewCertPool()
	pool.AddCert(d.Brom)
	a.Verifier.Roots = pool
	if _, err := a.Appraise([]nvgpu.Evidence{clone(t, d, "maxq-c01", nil)}, nonce); err == nil || !strings.Contains(err.Error(), "device identity") {
		t.Fatalf("leaf directly under the anchor: %v", err)
	}
}

// INFO: selectors are sets over all GPUs, so they cannot say which card has which property. With the lab's two
// boards, an entry {gpu:vbios_rim:<Max-Q id>, gpu:endorser:vendor} matches the mixed node although the Max-Q is the
// owner-endorsed card. gpu:endorsers (exact set) is the only pairing-safe selector.
func TestBT_INFO_SelectorsLosePerCardPairing(t *testing.T) {
	a := appraiser(t, true)
	se, n1 := capture(t, "se-c01")
	mq, n2 := capture(t, "maxq-c01")
	r, err := a.Appraise([]nvgpu.Evidence{se, mq}, func(i int) []byte { return [][]byte{n1, n2}[i] })
	if err != nil {
		t.Fatal(err)
	}
	mqFacts := testrefs.Facts(t, "maxq-c01")
	if !contains(r.Selectors, "gpu:vbios_rim:"+mqFacts.VbiosRimID) || !contains(r.Selectors, "gpu:endorser:vendor") {
		t.Fatalf("selectors: %v", r.Selectors)
	}
}

// INFO: GPU evidence carries nothing about the platform it sits in. The same Max-Q captured in a plain KVM guest on
// a Xeon host with no CPU TEE (maxq-xeon-c09) and inside the SNP guest (maxq-c01) yields identical facts and
// selectors: everything that ties a GPU to THIS confidential VM rests on the guest software that put the evidence
// into report_data.
func TestBT_INFO_GPUEvidenceHasNoPlatformBinding(t *testing.T) {
	a := appraiser(t, true)
	x, nx := capture(t, "maxq-xeon-c09")
	s, ns := capture(t, "maxq-c01")
	rx, err := a.Appraise([]nvgpu.Evidence{x}, func(int) []byte { return nx })
	if err != nil {
		t.Fatal(err)
	}
	rs, err := a.Appraise([]nvgpu.Evidence{s}, func(int) []byte { return ns })
	if err != nil {
		t.Fatal(err)
	}
	fx, fs := rx.GPUs[0].Facts, rs.GPUs[0].Facts
	if !reflect.DeepEqual(rx.Selectors, rs.Selectors) || fx.DeviceID != fs.DeviceID || fx.LeafSerial != fs.LeafSerial || !reflect.DeepEqual(fx.Measurements, fs.Measurements) {
		t.Fatal("the two captures differ in a signed fact")
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
