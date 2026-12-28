package nvgpu

// The NVDAOD opaque-data layout (opaque.go). The lab boards have not produced an NVDAOD report (two cloud captures
// have: g4_driver_test.go, hopper_nvdaod_test.go), and no real report shows a refusal, so these cases take a real
// capture, rewrite its opaque data and sign it with the synthetic device PKI of internal/bttest, which only the test
// verifier trusts.

import (
	"bytes"
	"encoding/binary"
	"maps"
	"reflect"
	"strings"
	"testing"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/bttest"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
)

const opMinSVN37 = 37 // the field NVIDIA's SDK tests use for FSP_UCODE_MIN_SVN

type synth struct {
	ca  *bttest.CA
	dev *bttest.Device
	v   *Verifier
	n   []byte
}

func newSynth(t *testing.T, cn string) *synth {
	t.Helper()
	ca := bttest.NewCA(t)
	return &synth{ca, ca.NewDeviceCN(t, "BTNVDAOD", cn), &Verifier{Roots: ca.Pool(), Clock: btClock}, bytes.Repeat([]byte{7}, 32)}
}

// sign re-signs a capture's report after edit; the certificate carries the capture's FWID.
func (s *synth) sign(t *testing.T, capture string, edit func(r *bttest.Report)) Evidence {
	t.Helper()
	raw, _, _ := fixtures.GPU(t, capture)
	r := bttest.ParseReport(t, raw).SetNonce(s.n)
	fwid := r.OpaqueField(opFwid)
	if edit != nil {
		edit(r)
	}
	return Evidence{Report: s.dev.Sign(t, r.Unsigned()), CertChain: s.dev.Chain(t, fwid)}
}

func (s *synth) verify(t *testing.T, capture string, edit func(r *bttest.Report)) (*Result, error) {
	t.Helper()
	return s.v.Verify(s.sign(t, capture, edit), s.n)
}

func toNVDAOD(r *bttest.Report) { r.ToNVDAOD(1, 0) }

// TestNVDAOD_SameFactsAsLegacy: the same signed fields in the NVDAOD layout give the same facts as in the legacy
// layout (identity, versions, RIM ids, FWID, measurements, every opaque value), on Blackwell and on the Hopper path
// (no chip-info field, chip from the device identity certificate); only the format and the value types differ.
func TestNVDAOD_SameFactsAsLegacy(t *testing.T) {
	for _, tc := range []struct{ capture, cn, driverRim string }{
		{"maxq-c01", "BT GSP BROM", "NV_GPU_CC_DRIVER_GB202_615.71.09"},
		{"g4-se-c01", "BT GSP BROM", "NV_GPU_CC_DRIVER_GB202_595.91.07"},
		{"h100-595-c01", "GH100 A01 GSP BROM", "NV_GPU_DRIVER_GH100_595.91.07"},
	} {
		t.Run(tc.capture, func(t *testing.T) {
			s := newSynth(t, tc.cn)
			leg, err := s.verify(t, tc.capture, nil)
			if err != nil {
				t.Fatalf("legacy: %v", err)
			}
			nv, err := s.verify(t, tc.capture, toNVDAOD)
			if err != nil {
				t.Fatalf("NVDAOD: %v", err)
			}
			if leg.OpaqueFormat.String() != "legacy" || nv.OpaqueFormat.String() != "NVDAOD 1.0" || leg.OpaqueVersion != 1 || nv.OpaqueVersion != 1 {
				t.Fatalf("formats %s v%d / %s v%d", leg.OpaqueFormat, leg.OpaqueVersion, nv.OpaqueFormat, nv.OpaqueVersion)
			}
			if nv.DriverRimID != tc.driverRim {
				t.Errorf("driver RIM id %q, want %q", nv.DriverRimID, tc.driverRim)
			}
			if !maps.EqualFunc(leg.Opaque, nv.Opaque, func(a, b OpaqueField) bool {
				return bytes.Equal(a.Value, b.Value) && a.ValueType == 0 && b.ValueType == 0
			}) {
				t.Error("opaque fields differ")
			}
			if !maps.Equal(leg.Measurements, nv.Measurements) {
				t.Error("measurements differ")
			}
			l, n := *leg, *nv
			l.Opaque, n.Opaque, l.Measurements, n.Measurements = nil, nil, nil, nil
			l.OpaqueFormat, n.OpaqueFormat = OpaqueFormat{}, OpaqueFormat{}
			// the chain is the same from the device identity certificate up; each signing issues a new leaf
			if len(l.Chain) != len(n.Chain) || len(l.Chain) < 3 {
				t.Fatalf("chains of %d and %d certificates", len(l.Chain), len(n.Chain))
			}
			for i := 1; i < len(l.Chain); i++ {
				if !l.Chain[i].Equal(n.Chain[i]) {
					t.Errorf("chain certificate %d differs", i)
				}
			}
			l.Chain, n.Chain = nil, nil
			if !reflect.DeepEqual(l, n) {
				t.Errorf("facts differ:\nlegacy %+v\nNVDAOD %+v", l, n)
			}
		})
	}
}

// TestNVDAOD_FieldsKeepTheirValueType: a min-SVN field and a field of a type the verifier does not know reach the
// facts with their value type and bytes (as the SDK keeps unknown types as raw bytes).
func TestNVDAOD_FieldsKeepTheirValueType(t *testing.T) {
	s := newSynth(t, "BT GSP BROM")
	r, err := s.verify(t, "maxq-c01", func(r *bttest.Report) {
		r.ToNVDAOD(2, 7).SetTyped(opMinSVN37, bttest.MinSVNValueType, bttest.SVN(0x0105)).SetTyped(0x1234, 0x55, []byte{1, 2, 3})
	})
	if err != nil {
		t.Fatal(err)
	}
	if f := r.Opaque[opMinSVN37]; f.ValueType != MinSVNValueType || !bytes.Equal(f.Value, []byte{0x05, 0x01}) {
		t.Errorf("field 37 = %+v", f)
	}
	if f := r.Opaque[0x1234]; f.ValueType != 0x55 || !bytes.Equal(f.Value, []byte{1, 2, 3}) {
		t.Errorf("field 0x1234 = %+v", f)
	}
	if r.OpaqueFormat != (OpaqueFormat{NVDAOD: true, Major: 2, Minor: 7}) || r.OpaqueVersion != 2 {
		t.Errorf("format %+v version %d", r.OpaqueFormat, r.OpaqueVersion)
	}
}

// TestNVDAOD_HeaderBounds: profile other than 0, a version above 2, a header cut short (also just the magic), entries
// cut short and trailing bytes are refused; minor versions are not gated; the header's last two bytes are not read.
func TestNVDAOD_HeaderBounds(t *testing.T) {
	s := newSynth(t, "BT GSP BROM")
	raw := func(b []byte) func(r *bttest.Report) { return func(r *bttest.Report) { r.OpaqueRaw = b } }
	nvdaod := func(edit func(r *bttest.Report)) []byte {
		raw, _, _ := fixtures.GPU(t, "maxq-c01")
		r := bttest.ParseReport(t, raw).ToNVDAOD(1, 0)
		if edit != nil {
			edit(r)
		}
		return r.OpaqueBytes()
	}
	good := nvdaod(nil)
	for name, tc := range map[string]struct {
		edit func(r *bttest.Report)
		want string
	}{
		"profile 1":            {func(r *bttest.Report) { r.ToNVDAOD(1, 0).NVDAOD.Profile = 1 }, "profile 1 is not supported"},
		"profile 0x100":        {func(r *bttest.Report) { r.ToNVDAOD(1, 0).NVDAOD.Profile = 0x100 }, "profile 256 is not supported"},
		"version 3":            {func(r *bttest.Report) { r.ToNVDAOD(3, 0) }, "version 3 is not supported"},
		"version 255":          {func(r *bttest.Report) { r.ToNVDAOD(255, 0) }, "version 255 is not supported"},
		"magic only":           {raw([]byte("NVDAOD")), "truncated NVDAOD opaque-data header"},
		"11-byte header":       {raw(good[:11]), "truncated NVDAOD opaque-data header"},
		"entry header cut":     {raw(good[:12+5]), "truncated opaque field header"},
		"entry data cut":       {raw(good[:len(good)-1]), "truncated opaque field"},
		"one trailing byte":    {raw(append(bytes.Clone(good), 0)), "truncated opaque field header"},
		"five trailing bytes":  {raw(append(bytes.Clone(good), 0, 0, 0, 0, 0)), "truncated opaque field header"},
		"entry size too large": {raw(binary.LittleEndian.AppendUint16(append(bytes.Clone(good), 0x99, 0, 0, 0), 1)), "truncated opaque field"},
		"duplicate field":      {func(r *bttest.Report) { r.ToNVDAOD(1, 0); r.Opaque = append(r.Opaque, r.Opaque[0]) }, "duplicate opaque field type"},
	} {
		if _, err := s.verify(t, "maxq-c01", tc.edit); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v (want %q)", name, err, tc.want)
		}
	}
	for name, edit := range map[string]func(r *bttest.Report){
		"version 0":      func(r *bttest.Report) { r.ToNVDAOD(0, 0) },
		"version 2.255":  func(r *bttest.Report) { r.ToNVDAOD(2, 255) },
		"reserved bytes": func(r *bttest.Report) { r.ToNVDAOD(1, 0).NVDAOD.Reserved = [2]byte{0xAA, 0xBB} },
		"as raw bytes":   func(r *bttest.Report) { r.OpaqueRaw = good }, // control: the serialised NVDAOD form verifies
	} {
		if _, err := s.verify(t, "maxq-c01", edit); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestOpaqueVersionSource: in NVDAOD the header major is the version and a type-34 field is ignored for it (as in
// the SDK); in the legacy layout field 34 is the version (little-endian, at most 8 bytes, 0 when absent).
func TestOpaqueVersionSource(t *testing.T) {
	s := newSynth(t, "BT GSP BROM")
	v3 := []byte{3, 0}
	for name, tc := range map[string]struct {
		edit    func(r *bttest.Report)
		version uint64
		want    string // error substring, "" = verifies
	}{
		"NVDAOD 1.0, field 34 = 3": {func(r *bttest.Report) { r.ToNVDAOD(1, 0).SetOpaque(opVersion, v3) }, 1, ""},
		"NVDAOD 2.0, no field 34":  {func(r *bttest.Report) { r.ToNVDAOD(2, 0).DropOpaque(opVersion) }, 2, ""},
		"NVDAOD 3.0, field 34 = 1": {func(r *bttest.Report) { r.ToNVDAOD(3, 0).SetOpaque(opVersion, []byte{1, 0}) }, 0, "version 3"},
		"legacy, field 34 = 3":     {func(r *bttest.Report) { r.SetOpaque(opVersion, v3) }, 0, "version 3"},
		"legacy, field 34 = 2":     {func(r *bttest.Report) { r.SetOpaque(opVersion, []byte{2}) }, 2, ""},
		"legacy, no field 34":      {func(r *bttest.Report) { r.DropOpaque(opVersion) }, 0, ""},
		"legacy, empty field 34":   {func(r *bttest.Report) { r.SetOpaque(opVersion, nil) }, 0, ""},
		"legacy, 8-byte field 34":  {func(r *bttest.Report) { r.SetOpaque(opVersion, []byte{1, 0, 0, 0, 0, 0, 0, 0}) }, 1, ""},
		"legacy, 9-byte field 34":  {func(r *bttest.Report) { r.SetOpaque(opVersion, make([]byte, 9)) }, 0, "at most 8"},
		"legacy, high byte set":    {func(r *bttest.Report) { r.SetOpaque(opVersion, []byte{1, 0, 0, 0, 0, 0, 0, 1}) }, 0, "not supported"},
	} {
		r, err := s.verify(t, "maxq-c01", tc.edit)
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case tc.want == "" && r.OpaqueVersion != tc.version:
			t.Errorf("%s: version %d, want %d", name, r.OpaqueVersion, tc.version)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: %v (want %q)", name, err, tc.want)
		}
	}
}

// TestOpaqueArrayFieldSizes: the measurement-count field (12) must hold whole 4-byte counts and the switch PDI field
// (22) whole 8-byte PDIs, in both layouts (SDK gpu_opaque_data_parser.cpp).
func TestOpaqueArrayFieldSizes(t *testing.T) {
	s := newSynth(t, "BT GSP BROM")
	for _, layout := range []func(r *bttest.Report){func(*bttest.Report) {}, toNVDAOD} {
		for name, tc := range map[string]struct {
			typ  uint16
			size int
			want string
		}{
			"msrscnt 255": {opMsrsCount, 255, "measurement-count field is 255 bytes"},
			"msrscnt 4":   {opMsrsCount, 4, ""},
			"pdi 9":       {opSwitchPDI, 9, "switch PDI field is 9 bytes"},
			"pdi 16":      {opSwitchPDI, 16, ""},
		} {
			_, err := s.verify(t, "maxq-c01", func(r *bttest.Report) { layout(r); r.SetOpaque(tc.typ, make([]byte, tc.size)) })
			if (tc.want == "" && err != nil) || (tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want))) {
				t.Errorf("%s: %v (want %q)", name, err, tc.want)
			}
		}
	}
}

// TestNVDAOD_SignedStructureRefusals: the identity and FWID checks of TestBT_SignedStructureRefusals hold in the
// NVDAOD layout too.
func TestNVDAOD_SignedStructureRefusals(t *testing.T) {
	s := newSynth(t, "BT GSP BROM")
	raw, _, _ := fixtures.GPU(t, "maxq-c01")
	realFwid := bttest.ParseReport(t, raw).OpaqueField(opFwid)
	for name, tc := range map[string]struct {
		edit func(r *bttest.Report)
		want string
	}{
		"no FWID field":         {func(r *bttest.Report) { r.DropOpaque(opFwid) }, "FWID mismatch"},
		"FWID prefix":           {func(r *bttest.Report) { r.SetOpaque(opFwid, realFwid[:47]) }, "FWID mismatch"},
		"FWID with value type":  {func(r *bttest.Report) { r.SetTyped(opFwid, 1, append(bytes.Clone(realFwid), 0)) }, "FWID mismatch"},
		"no VBIOS version":      {func(r *bttest.Report) { r.DropOpaque(opVbiosVersion) }, "vbios version"},
		"no chip info":          {func(r *bttest.Report) { r.DropOpaque(opChipInfo) }, "missing a signed identity field"},
		"no driver version":     {func(r *bttest.Report) { r.DropOpaque(opDriverVersion) }, "missing a signed identity field"},
		"no project":            {func(r *bttest.Report) { r.DropOpaque(opProject) }, "missing a signed identity field"},
		"duplicate min-SVN 37":  {func(r *bttest.Report) { r.Opaque = append(r.Opaque, bttest.TLV{Type: 37}, bttest.TLV{Type: 37}) }, "duplicate opaque field type 37"},
		"nonce of another call": {func(r *bttest.Report) { r.SetNonce(bytes.Repeat([]byte{2}, 32)) }, "nonce"},
	} {
		_, err := s.verify(t, "maxq-c01", func(r *bttest.Report) { toNVDAOD(r); tc.edit(r) })
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v (want %q)", name, err, tc.want)
		}
	}
	// a value type on a field the verifier reads does not change what it reads (the SDK ignores it there too)
	r, err := s.verify(t, "maxq-c01", func(r *bttest.Report) { toNVDAOD(r); r.SetTyped(opFwid, 0x99, realFwid) })
	if err != nil || r.Opaque[opFwid].ValueType != 0x99 {
		t.Fatalf("FWID with a value type: %v", err)
	}
}
