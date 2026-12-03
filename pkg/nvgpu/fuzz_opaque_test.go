package nvgpu

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/bttest"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
)

// opaqueSeeds: the real captures' opaque data in both layouts, and the shapes of NVIDIA's SDK fuzz corpus
// (fuzz-tests/generate_corpus.py: a min-SVN field, one with the wrong value type, a header-only area).
func opaqueSeeds(f *testing.F) [][]byte {
	f.Helper()
	var out [][]byte
	for _, n := range append([]string{"g4-se-c01", "h100-595-c01"}, fuzzCaptures...) {
		raw, _, _ := fixtures.GPU(f, n)
		r := bttest.ParseReport(f, raw)
		out = append(out, r.OpaqueBytes(), r.ToNVDAOD(1, 0).SetTyped(37, MinSVNValueType, bttest.SVN(5)).OpaqueBytes())
	}
	hdr := []byte("NVDAOD\x00\x00\x01\x00\x00\x00")
	entry := func(t, vt uint16, v []byte) []byte {
		b := binary.LittleEndian.AppendUint16(nil, t)
		b = binary.LittleEndian.AppendUint16(b, vt)
		b = binary.LittleEndian.AppendUint16(b, uint16(len(v)))
		return append(b, v...)
	}
	out = append(out, hdr, append(bytes.Clone(hdr), entry(0x1000, MinSVNValueType, bttest.SVN(5))...),
		append(bytes.Clone(hdr), entry(0x1000, 0, bttest.SVN(5))...), []byte("NVDAOD"), nil)
	return out
}

// FuzzParseOpaque: the opaque-data parser on arbitrary bytes. What it accepts must account for every byte: the
// fields, re-encoded in report order in the detected layout, give back the input exactly; the version is at most 2
// and comes from the header (NVDAOD) or field 34 (legacy); value types exist only in NVDAOD.
func FuzzParseOpaque(f *testing.F) {
	for _, s := range opaqueSeeds(f) {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, od []byte) {
		if len(od) > 0xFFFF {
			od = od[:0xFFFF]
		}
		d, err := parseOpaque(od)
		if err != nil {
			return
		}
		if d.version > MaxOpaqueVersion || len(d.order) != len(d.fields) {
			t.Fatalf("version %d, %d fields in order, %d in map", d.version, len(d.order), len(d.fields))
		}
		var re []byte
		if d.format.NVDAOD {
			if !bytes.HasPrefix(od, nvdaodMagic) || binary.LittleEndian.Uint16(od[6:]) != 0 || uint64(d.format.Major) != d.version {
				t.Fatalf("NVDAOD accepted with header %x, version %d", od[:12], d.version)
			}
			re = append(re, od[:nvdaodHeaderLen]...)
		}
		for _, typ := range d.order {
			re = binary.LittleEndian.AppendUint16(re, typ)
			if d.format.NVDAOD {
				re = binary.LittleEndian.AppendUint16(re, d.valueType[typ])
			} else if d.valueType[typ] != 0 {
				t.Fatalf("value type %#x in the legacy layout", d.valueType[typ])
			}
			re = binary.LittleEndian.AppendUint16(re, uint16(len(d.fields[typ])))
			re = append(re, d.fields[typ]...)
		}
		if !bytes.Equal(re, od) {
			t.Fatalf("re-encoding differs:\n in  %x\n out %x", od, re)
		}
	})
}

// FuzzSignedNVDAOD: NVDAOD reports signed by a synthetic device (as FuzzSignedReport), so the code after the
// signature check sees hostile NVDAOD headers and entries: the header fields and extra entries are fuzzed and
// appended to a real capture's fields. Invariants: no panic; a report that verifies is NVDAOD with profile 0, its
// version is the header major and at most 2, its identity fields are set and its FWID is the certificate's.
func FuzzSignedNVDAOD(f *testing.F) {
	ca := bttest.NewCA(f)
	dev := ca.NewDevice(f, "BTFUZZ")
	v := &Verifier{Roots: ca.Pool(), Clock: btClock}
	nonce := bytes.Repeat([]byte{0x44}, 32)
	raw, _, _ := fixtures.GPU(f, "se-c01")
	fwid := bttest.ParseReport(f, raw).OpaqueField(opFwid)
	chain := dev.Chain(f, fwid)
	{ // the harness must reach the code after the signature check
		r := bttest.ParseReport(f, raw).SetNonce(nonce).ToNVDAOD(1, 0)
		if _, err := v.Verify(Evidence{Report: dev.Sign(f, r.Unsigned()), CertChain: chain}, nonce); err != nil {
			f.Fatalf("harness: the NVDAOD seed does not verify: %v", err)
		}
	}
	f.Add(uint16(0), byte(1), byte(0), []byte{}, uint16(37), uint16(MinSVNValueType), bttest.SVN(5), false)
	f.Add(uint16(0), byte(2), byte(1), []byte{0x22, 0, 0, 0, 1, 0, 3}, uint16(34), uint16(0), []byte{3, 0}, false)
	f.Add(uint16(1), byte(3), byte(0), []byte{0xFF}, uint16(20), uint16(0), fwid, true)
	f.Fuzz(func(t *testing.T, profile uint16, major, minor byte, tail []byte, typ, vt uint16, val []byte, replace bool) {
		if len(tail) > 1024 {
			tail = tail[:1024]
		}
		if len(val) > 512 {
			val = val[:512]
		}
		r := bttest.ParseReport(t, raw).SetNonce(nonce).ToNVDAOD(major, minor)
		r.NVDAOD.Profile = profile
		if replace {
			r.SetTyped(typ, vt, val)
		} else {
			r.Opaque = append(r.Opaque, bttest.TLV{Type: typ, ValueType: vt, Value: val})
		}
		r.OpaqueRaw = append(r.OpaqueBytes(), tail...)
		res, err := v.Verify(Evidence{Report: dev.Sign(t, r.Unsigned()), CertChain: chain}, nonce)
		if err != nil {
			return
		}
		if !res.OpaqueFormat.NVDAOD || profile != 0 || res.OpaqueVersion != uint64(major) || major > MaxOpaqueVersion {
			t.Fatalf("accepted: profile %d, header %d.%d, format %s, version %d", profile, major, minor, res.OpaqueFormat, res.OpaqueVersion)
		}
		if res.ChipInfo == "" || res.DriverVersion == "" || res.DeviceID != "BTFUZZ" || !bytes.Equal(res.Opaque[opFwid].Value, fwid) {
			t.Fatalf("identity or FWID wrong in %+v", res)
		}
	})
}
