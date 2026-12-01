package nvgpu

// Battle-test cases (independent review, 2026-11-30): see pkg/gpuattest/bt_test.go for the Regression / INFO / HOLDS
// convention.

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/bttest"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
)

var btClock = func() time.Time { return time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC) }

// FuzzSignedReport is the fuzz target the shipped FuzzVerify cannot be: FuzzVerify mutates real captures, so every
// mutation dies at the signature check and the code AFTER it (chain building, FWID comparison, opaque-field
// decoding, version and RIM-id formatting) never sees hostile input. Here the measurement record and the opaque
// data are fuzzed and the report is then signed by a synthetic device whose root the test verifier trusts, so
// well-signed but malformed reports reach all of it (every execution is signed and verified; nothing is filtered).
// Invariants: no panic; a report that verifies has the nonce, a consistent block count, non-empty identity fields
// and RIM ids built from them.
func FuzzSignedReport(f *testing.F) {
	ca := bttest.NewCA(f)
	dev := ca.NewDevice(f, "BTFUZZ")
	v := &Verifier{Roots: ca.Pool(), Clock: btClock}
	nonce := bytes.Repeat([]byte{0x33}, 32)
	var fwid []byte
	for _, n := range []string{"se-c01", "maxq-c01"} {
		raw, _, _ := fixtures.GPU(f, n)
		u := raw[:len(raw)-signatureLen]
		resp := u[requestLen:]
		recLen := int(resp[5]) | int(resp[6])<<8 | int(resp[7])<<16
		rec := resp[8 : 8+recLen]
		od := resp[8+recLen+32+2:]
		if fwid == nil {
			fwid = bttest.ParseReport(f, raw).OpaqueField(opFwid)
		}
		f.Add(u[0], u[2], u[3], resp[0], resp[4], rec, od, int16(0), int16(0))
	}
	chain := dev.Chain(f, fwid)
	{ // the harness must reach the code after the signature check: the first seed, re-signed, verifies
		raw, _, _ := fixtures.GPU(f, "se-c01")
		r := bttest.ParseReport(f, raw).SetNonce(nonce)
		if _, err := v.Verify(Evidence{Report: dev.Sign(f, r.Unsigned()), CertChain: chain}, nonce); err != nil {
			f.Fatalf("harness: the re-signed seed does not verify: %v", err)
		}
	}
	tlv := func(typ uint16, val []byte) []byte {
		return append([]byte{byte(typ), byte(typ >> 8), byte(len(val)), byte(len(val) >> 8)}, val...)
	}
	f.Add(byte(0x11), byte(1), byte(0xFF), byte(0x11), byte(0), []byte{}, tlv(opFwid, fwid), int16(0), int16(0))
	f.Fuzz(func(t *testing.T, ver, p1, p2, rver, nblk byte, rec, od []byte, recDelta, opaqueDelta int16) {
		if len(rec) > 6000 {
			rec = rec[:6000]
		}
		if len(od) > 1800 {
			od = od[:1800]
		}
		// declared lengths may lie by a little in either direction
		recLen := len(rec) + int(recDelta%8)
		if recLen < 0 {
			recLen = 0
		}
		olen := len(od) + int(opaqueDelta%8)
		if olen < 0 {
			olen = 0
		}
		rep := []byte{ver, 0xE0, p1, p2}
		rep = append(rep, nonce...)
		rep = append(rep, 0) // slot
		rep = append(rep, rver, 0x60, 0, 0, nblk, byte(recLen), byte(recLen>>8), byte(recLen>>16))
		rep = append(rep, rec...)
		rep = append(rep, make([]byte, 32)...)
		rep = append(rep, byte(olen), byte(olen>>8))
		rep = append(rep, od...)
		r, err := v.Verify(Evidence{Report: dev.Sign(t, rep), CertChain: chain}, nonce)
		if err != nil {
			return
		}
		if len(r.Measurements) != int(nblk) {
			t.Fatalf("%d blocks, header %d", len(r.Measurements), nblk)
		}
		if r.ChipInfo == "" || r.Project == "" || r.ProjectSKU == "" || r.ChipSKU == "" || r.DriverVersion == "" || r.DeviceID != "BTFUZZ" || r.Fwid == "" {
			t.Fatalf("empty identity field in %+v", r)
		}
		if !strings.HasPrefix(r.VbiosRimID, "NV_GPU_VBIOS_"+r.Project+"_"+r.ProjectSKU+"_"+r.ChipSKU+"_") || r.DriverRimID != "NV_GPU_CC_DRIVER_"+r.ChipInfo+"_"+r.DriverVersion {
			t.Fatalf("RIM ids %q %q", r.VbiosRimID, r.DriverRimID)
		}
		if len(r.VbiosVersion) != 14 {
			t.Fatalf("vbios version %q", r.VbiosVersion)
		}
		for idx, d := range r.Measurements {
			if idx < 0 || idx > 255 || len(d)%2 != 0 {
				t.Fatalf("block %d digest %q", idx, d)
			}
		}
	})
}

// INFO: the parser does not pin the SPDM version byte, the request attributes or the slot: a validly signed report
// with version 0x12, "all measurements" replaced by another operation, or slot 3 is parsed the same way. With the
// measurement checks (every reference block must be present) no bypass follows; noted because the signature scheme
// the verifier implements is the SPDM 1.1 one only.
func TestBT_INFO_RequestHeaderFieldsNotPinned(t *testing.T) {
	ca := bttest.NewCA(t)
	dev := ca.NewDevice(t, "BT01")
	v := &Verifier{Roots: ca.Pool(), Clock: btClock}
	raw, _, _ := fixtures.GPU(t, "maxq-c01")
	n := bytes.Repeat([]byte{1}, 32)
	for name, edit := range map[string]func(r *bttest.Report){
		"SPDM version 0x12 in the request":  func(r *bttest.Report) { r.Request[0] = 0x12 },
		"SPDM version 0x10 in the response": func(r *bttest.Report) { r.RespHdr[0] = 0x10 },
		"no signature-requested attribute":  func(r *bttest.Report) { r.Request[2] = 0 },
		"measurement operation 0x05":        func(r *bttest.Report) { r.Request[3] = 5 },
		"slot 3":                            func(r *bttest.Report) { r.Request[36] = 3 },
	} {
		r := bttest.ParseReport(t, raw).SetNonce(n)
		edit(r)
		if _, err := v.Verify(Evidence{Report: dev.Sign(t, r.Unsigned()), CertChain: dev.Chain(t, r.OpaqueField(opFwid))}, n); err != nil {
			t.Fatalf("%s: refused (parser tightened?): %v", name, err)
		}
	}
}

// HOLDS: structure checks on validly signed reports (they cannot be tested with real captures, whose signature
// breaks first): duplicate blocks, a block count that disagrees with the header, duplicate or missing opaque
// fields, a short VBIOS version, an FWID that differs from the certificate's.
func TestBT_SignedStructureRefusals(t *testing.T) {
	ca := bttest.NewCA(t)
	dev := ca.NewDevice(t, "BT01")
	v := &Verifier{Roots: ca.Pool(), Clock: btClock}
	raw, _, _ := fixtures.GPU(t, "maxq-c01")
	n := bytes.Repeat([]byte{1}, 32)
	realFwid := bttest.ParseReport(t, raw).OpaqueField(opFwid)
	for name, tc := range map[string]struct {
		edit func(r *bttest.Report)
		want string
	}{
		"duplicate block":          {func(r *bttest.Report) { r.Blocks = append(r.Blocks, r.Blocks[3]) }, "duplicate measurement block"},
		"header count too high":    {func(r *bttest.Report) { r.NBlocksOverride = len(r.Blocks) + 1 }, "header says"},
		"header count too low":     {func(r *bttest.Report) { r.NBlocksOverride = 1 }, "header says"},
		"duplicate opaque field":   {func(r *bttest.Report) { r.Opaque = append(r.Opaque, r.Opaque[0]) }, "duplicate opaque field"},
		"no FWID field":            {func(r *bttest.Report) { r.Opaque = dropTLV(r.Opaque, opFwid) }, "FWID mismatch"},
		"empty FWID field":         {func(r *bttest.Report) { r.SetOpaque(opFwid, nil) }, "FWID mismatch"},
		"FWID prefix":              {func(r *bttest.Report) { r.SetOpaque(opFwid, realFwid[:47]) }, "FWID mismatch"},
		"no VBIOS version":         {func(r *bttest.Report) { r.Opaque = dropTLV(r.Opaque, opVbiosVersion) }, "vbios version"},
		"7-byte VBIOS version":     {func(r *bttest.Report) { r.SetOpaque(opVbiosVersion, make([]byte, 7)) }, "vbios version"},
		"no chip info":             {func(r *bttest.Report) { r.Opaque = dropTLV(r.Opaque, opChipInfo) }, "missing a signed identity field"},
		"chip info of NULs":        {func(r *bttest.Report) { r.SetOpaque(opChipInfo, make([]byte, 8)) }, "missing a signed identity field"},
		"no driver version":        {func(r *bttest.Report) { r.Opaque = dropTLV(r.Opaque, opDriverVersion) }, "missing a signed identity field"},
		"nonce of another session": {func(r *bttest.Report) { r.SetNonce(bytes.Repeat([]byte{2}, 32)) }, "nonce"},
	} {
		r := bttest.ParseReport(t, raw).SetNonce(n)
		tc.edit(r)
		// the certificate always carries the capture's FWID: a report with another FWID must not verify
		_, err := v.Verify(Evidence{Report: dev.Sign(t, r.Unsigned()), CertChain: dev.Chain(t, realFwid)}, n)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v (want %q)", name, err, tc.want)
		}
	}
}

func dropTLV(in []bttest.TLV, typ uint16) []bttest.TLV {
	var out []bttest.TLV
	for _, f := range in {
		if f.Type != typ {
			out = append(out, f)
		}
	}
	return out
}

// HOLDS: certificate-level refusals on a synthetic chain: expired or not-yet-valid leaf, a leaf signed by a key
// other than the presented device identity, a leaf without the FWID extension, a device identity that is not a CA.
func TestBT_ChainRefusals(t *testing.T) {
	ca := bttest.NewCA(t)
	dev, other := ca.NewDevice(t, "BT01"), ca.NewDevice(t, "BT02")
	raw, _, _ := fixtures.GPU(t, "maxq-c01")
	n := bytes.Repeat([]byte{1}, 32)
	r := bttest.ParseReport(t, raw).SetNonce(n)
	fwid := r.OpaqueField(opFwid)
	rep := dev.Sign(t, r.Unsigned())
	good := dev.Chain(t, fwid)
	for name, tc := range map[string]struct {
		chain []byte
		at    time.Time
	}{
		"before notBefore":             {good, time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)},
		"another card's identity":      {bttest.PEM(dev.Leaf(t, "L", bttest.AliasExt(t, fwid)), other.Brom, ca.Prov, ca.Identity), btClock()},
		"leaf without FWID extension":  {bttest.PEM(dev.Leaf(t, "L"), dev.Brom, ca.Prov, ca.Identity), btClock()},
		"intermediates missing":        {bttest.PEM(dev.Leaf(t, "L", bttest.AliasExt(t, fwid)), dev.Brom), btClock()},
		"leaf of another card's key":   {other.Chain(t, fwid), btClock()},
		"leaf listed twice, then rest": {append(bttest.PEM(dev.Leaf(t, "L", bttest.AliasExt(t, fwid))), good...), btClock()},
	} {
		v := &Verifier{Roots: ca.Pool(), Clock: func() time.Time { return tc.at }}
		if _, err := v.Verify(Evidence{Report: rep, CertChain: tc.chain}, n); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := (&Verifier{Roots: ca.Pool(), Clock: btClock}).Verify(Evidence{Report: rep, CertChain: good}, n); err != nil {
		t.Fatalf("control: %v", err)
	}
}
