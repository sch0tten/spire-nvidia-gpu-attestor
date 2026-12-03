package nvgpu

// The report's opaque data, in both of NVIDIA's layouts. Semantics follow NVIDIA's attestation SDK
// (github.com/NVIDIA/attestation-sdk, Apache-2.0, read at commit 14ac893, 2026-12-01), reimplemented here:
//
//   - nv-attestation-sdk-cpp/include/nv_attestation/spdm/spdm_opaque_data_parser.hpp and
//     src/spdm/spdm_opaque_data_parser.cpp: the layouts. NVDAOD = the 6-byte magic "NVDAOD", profile u16 LE at
//     offset 6 (must be 0), major u8 at 8, minor u8 at 9, a 12-byte header; then entries of type u16, value type u16,
//     size u16 and data (all LE). Without the magic: the legacy layout, entries of type u16, size u16 and data.
//     Truncated entries and trailing bytes are errors.
//   - src/gpu/spdm/gpu_opaque_data_parser.cpp: the opaque-data version is the NVDAOD header's major version (a type-34
//     entry is then ignored for it), or in the legacy layout field 34 (at most 8 bytes, little-endian; 0 when absent);
//     above MAX_OPAQUE_DATA_VERSION = 2 the report is refused. The measurement-count field (12) must be a whole number
//     of 4-byte counts and the switch PDI field (22) of 8-byte PDIs. Fields of unknown type are kept as raw bytes with
//     their value type.
//
// Where this parser is stricter than the SDK, it says so: a repeated field type is refused (the SDK keeps the last
// one), and an opaque area that starts with the magic but is shorter than the header is refused as a truncated
// header (the SDK parses it as legacy data, which then fails on the first entry's size, so the outcome is the same).
// The header's two bytes after the minor version are not interpreted, as in the SDK.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

// MaxOpaqueVersion is the highest opaque-data version accepted (the SDK's MAX_OPAQUE_DATA_VERSION).
const MaxOpaqueVersion = 2

// MinSVNValueType is the NVDAOD value type of a min-SVN field (the SDK's MIN_SVN_OPAQUE_VALUE_TYPE, src/gpu/verify.cpp):
// a 2-byte little-endian security version number.
const MinSVNValueType = 0x87

const (
	nvdaodHeaderLen = 12
	msrCountSize    = 4
	switchPDISize   = 8
)

var nvdaodMagic = []byte("NVDAOD")

// OpaqueFormat is the layout of a report's opaque data.
type OpaqueFormat struct {
	NVDAOD bool  // false: legacy layout (no header, no value types)
	Major  uint8 // NVDAOD header version (zero in the legacy layout)
	Minor  uint8
}

// String is "legacy" or the NVDAOD version, for logs and nvgpu-inspect.
func (f OpaqueFormat) String() string {
	if !f.NVDAOD {
		return "legacy"
	}
	return fmt.Sprintf("NVDAOD %d.%d", f.Major, f.Minor)
}

// OpaqueField is one signed opaque-data field.
type OpaqueField struct {
	ValueType uint16 // NVDAOD value type; 0 in the legacy layout, which has none
	Value     []byte
}

type opaqueData struct {
	fields    map[uint16][]byte
	valueType map[uint16]uint16
	format    OpaqueFormat
	version   uint64
	order     []uint16 // field types in report order
}

// parseOpaque decodes the opaque data of a MEASUREMENTS response (od is at most 65,535 bytes: its length is a u16).
func parseOpaque(od []byte) (*opaqueData, error) {
	d := &opaqueData{fields: map[uint16][]byte{}, valueType: map[uint16]uint16{}}
	start, hdr := 0, 4
	if bytes.HasPrefix(od, nvdaodMagic) {
		if len(od) < nvdaodHeaderLen {
			return nil, fmt.Errorf("truncated NVDAOD opaque-data header (%d bytes, want %d)", len(od), nvdaodHeaderLen)
		}
		if profile := binary.LittleEndian.Uint16(od[6:]); profile != 0 {
			return nil, fmt.Errorf("NVDAOD opaque-data profile %d is not supported (only 0)", profile)
		}
		d.format = OpaqueFormat{NVDAOD: true, Major: od[8], Minor: od[9]}
		start, hdr = nvdaodHeaderLen, 6
	}
	for i := start; i < len(od); {
		if i+hdr > len(od) {
			return nil, errors.New("truncated opaque field header")
		}
		t := binary.LittleEndian.Uint16(od[i:])
		var vt uint16
		if d.format.NVDAOD {
			vt = binary.LittleEndian.Uint16(od[i+2:])
		}
		l := int(binary.LittleEndian.Uint16(od[i+hdr-2:]))
		if i+hdr+l > len(od) {
			return nil, errors.New("truncated opaque field")
		}
		if _, dup := d.fields[t]; dup {
			return nil, fmt.Errorf("duplicate opaque field type %d", t)
		}
		d.fields[t] = od[i+hdr : i+hdr+l]
		d.valueType[t] = vt
		d.order = append(d.order, t)
		i += hdr + l
	}
	if d.format.NVDAOD {
		d.version = uint64(d.format.Major) // a type-34 field, if any, does not count (SDK)
	} else if v, ok := d.fields[opVersion]; ok {
		if len(v) > 8 {
			return nil, fmt.Errorf("opaque-data version field is %d bytes (at most 8)", len(v))
		}
		for i := len(v) - 1; i >= 0; i-- {
			d.version = d.version<<8 | uint64(v[i])
		}
	}
	if d.version > MaxOpaqueVersion {
		return nil, fmt.Errorf("opaque-data version %d is not supported (at most %d, as NVIDIA's SDK)", d.version, MaxOpaqueVersion)
	}
	if v, ok := d.fields[opMsrsCount]; ok && len(v)%msrCountSize != 0 {
		return nil, fmt.Errorf("measurement-count field is %d bytes, not a multiple of %d", len(v), msrCountSize)
	}
	if v, ok := d.fields[opSwitchPDI]; ok && len(v)%switchPDISize != 0 {
		return nil, fmt.Errorf("switch PDI field is %d bytes, not a multiple of %d", len(v), switchPDISize)
	}
	return d, nil
}
