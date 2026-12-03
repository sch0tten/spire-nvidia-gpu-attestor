package refvals

// Min-SVN (rollback-protection) records: NVIDIA RIM resources with index >= 0x1000 that set a minimum security
// version for one of the report's opaque-data fields. Semantics follow NVIDIA's attestation SDK
// (github.com/NVIDIA/attestation-sdk, Apache-2.0, read at commit 14ac893, 2026-12-01), reimplemented here:
//
//   - nv-attestation-sdk-cpp/src/rim.cpp RimDocument::get_opaque_records and include/nv_attestation/rim.h
//     (OPAQUE_DATA_RIM_INDEX_BASE, NS3_OPAQUE_DATA_URI): a Resource with index >= 0x1000 is an opaque-data record for
//     field (index - 0x1000); an index above 0x1000 + 0xFFFF is an error; only active="True" records count; the
//     record needs ns3:minSvn (decimal u64; a Hash0 is not valid there) and a name; ns3:includeInResult="True" is
//     optional. Measurement parsing skips these indexes.
//   - src/gpu/verify.cpp check_opaque_records_conflict: the same field type or name in both the driver and the VBIOS
//     values is an error. compare_opaque_data and read_opaque_u16: for each record the report's field must exist, be
//     exactly 2 bytes and have value type 0x87 (MIN_SVN_OPAQUE_VALUE_TYPE), and its u16 LE value must be >= the
//     minimum; anything else is a mismatch, which fails the measurement result. With includeInResult the runtime
//     value becomes a claim (here: a selector, gpu:svn:<name>:<value>).

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
)

// MinSVNKey is the key, next to the block indexes of one value, under which a reference-value file lists the value's
// min-SVN records: {"<id>": {"<block>": [...], "min_svn": [{"type_id": 37, "name": "...", "min_svn": 5,
// "include_in_result": true}]}}. Files without it load as before; a reader that predates it refuses the file (the
// key is not a block index), so a floor is never dropped silently.
const MinSVNKey = "min_svn"

// OpaqueRIMIndexBase is the first RIM resource index of an opaque-data record (the SDK's OPAQUE_DATA_RIM_INDEX_BASE).
const OpaqueRIMIndexBase = 0x1000

// MinSVNRecord is one min-SVN record: the report's opaque field TypeID must be a min-SVN field (value type 0x87,
// 2 bytes) whose value is at least MinSVN.
type MinSVNRecord struct {
	TypeID          uint16 // opaque-data field type (RIM index - 0x1000)
	Name            string // NVIDIA's name for it, e.g. FSP_UCODE_MIN_SVN
	MinSVN          uint64
	IncludeInResult bool // the runtime value becomes a selector, gpu:svn:<Name>:<value>
}

// MinSVNs holds min-SVN records by full reference-value id (with namespace prefix), like Store holds the digests.
type MinSVNs map[string][]MinSVNRecord

// Refs is a set of reference values: the digests (Values) and the min-SVN records of the same ids (MinSVN).
type Refs struct {
	Values Store
	MinSVN MinSVNs
}

// The name becomes part of a selector, so it is restricted to what cannot be confused with the separator.
var recordName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

// decimal is a JSON or XML unsigned decimal: digits only, no sign, no leading zero, no exponent.
var decimal = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)

func checkRecords(recs []MinSVNRecord) error {
	types, names := map[uint16]bool{}, map[string]bool{}
	for _, r := range recs {
		if !recordName.MatchString(r.Name) {
			return fmt.Errorf("min-SVN record name %q (want 1-64 of A-Z a-z 0-9 _ . -)", r.Name)
		}
		if types[r.TypeID] || names[r.Name] {
			return fmt.Errorf("min-SVN record type %d or name %q given twice", r.TypeID, r.Name)
		}
		types[r.TypeID], names[r.Name] = true, true
	}
	return nil
}

func parseRecordsJSON(raw json.RawMessage) ([]MinSVNRecord, error) {
	var list []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, errors.New("an empty or null list (leave the key out instead)")
	}
	var out []MinSVNRecord
	for i, m := range list {
		if m == nil {
			return nil, fmt.Errorf("record %d is not an object", i)
		}
		for k := range m {
			switch k {
			case "type_id", "name", "min_svn", "include_in_result":
			default:
				return nil, fmt.Errorf("record %d: unexpected key %q", i, k)
			}
		}
		num := func(k string, limit uint64) (uint64, error) {
			v, ok := m[k]
			if !ok {
				return 0, fmt.Errorf("record %d: %s is missing", i, k)
			}
			n, err := strconv.ParseUint(string(v), 10, 64)
			if !decimal.Match(v) || err != nil || n > limit {
				return 0, fmt.Errorf("record %d: %s %s is not a decimal integer in 0-%d", i, k, v, limit)
			}
			return n, nil
		}
		var r MinSVNRecord
		t, err := num("type_id", 0xFFFF)
		if err != nil {
			return nil, err
		}
		r.TypeID = uint16(t) //nolint:gosec // num bounded it to 0-0xFFFF
		if r.MinSVN, err = num("min_svn", ^uint64(0)); err != nil {
			return nil, err
		}
		name, ok := m["name"]
		if !ok {
			return nil, fmt.Errorf("record %d: name is missing", i)
		}
		if err := json.Unmarshal(name, &r.Name); err != nil || string(name) == "null" {
			return nil, fmt.Errorf("record %d: name is not a string", i)
		}
		if inc, ok := m["include_in_result"]; ok {
			switch string(inc) {
			case "true":
				r.IncludeInResult = true
			case "false":
			default:
				return nil, fmt.Errorf("record %d: include_in_result %s is not true or false", i, inc)
			}
		}
		out = append(out, r)
	}
	if err := checkRecords(out); err != nil {
		return nil, err
	}
	sortRecords(out)
	return out, nil
}

func sortRecords(r []MinSVNRecord) {
	sort.Slice(r, func(i, j int) bool { return r[i].TypeID < r[j].TypeID })
}

// Marshal encodes the set in the JSON layout LoadRefs reads (min-SVN records under MinSVNKey next to the blocks).
func (r Refs) Marshal() ([]byte, error) {
	type rec struct {
		TypeID          uint16 `json:"type_id"`
		Name            string `json:"name"`
		MinSVN          uint64 `json:"min_svn"`
		IncludeInResult bool   `json:"include_in_result"`
	}
	m := map[string]map[string]any{}
	for id, v := range r.Values {
		m[id] = map[string]any{}
		for idx, ds := range v {
			m[id][strconv.Itoa(idx)] = ds
		}
	}
	for id, recs := range r.MinSVN {
		if len(recs) == 0 {
			continue
		}
		if _, ok := m[id]; !ok {
			return nil, fmt.Errorf("min-SVN records for %s, which has no value", id)
		}
		out := make([]rec, 0, len(recs))
		for _, x := range recs {
			out = append(out, rec(x))
		}
		m[id][MinSVNKey] = out
	}
	return json.MarshalIndent(m, "", " ")
}

// MinSVNCheck is the outcome of one min-SVN record against one GPU's report.
type MinSVNCheck struct {
	MinSVNRecord
	From      string // the reference-value id that carries the record
	Present   bool   // the report has the field
	ValueType uint16 // the field's value type (0 in the legacy layout)
	Size      int    // the field's size in bytes
	SVN       uint64 // the field's value, when it is a 2-byte min-SVN field
	Pass      bool
	Problem   string // why it failed ("" when it passed)
}

// conflict is the SDK's check_opaque_records_conflict: no field type or name in both the driver and the VBIOS records.
func conflict(driver, vbios []MinSVNRecord, driverID, vbiosID string) string {
	for _, v := range vbios {
		for _, d := range driver {
			if v.TypeID == d.TypeID || v.Name == d.Name {
				return fmt.Sprintf("min-SVN records conflict: field %d / %s in the VBIOS value %s and field %d / %s in the "+
					"driver value %s (a field or name may be set by one of them only)", v.TypeID, v.Name, vbiosID, d.TypeID, d.Name, driverID)
			}
		}
	}
	return ""
}

// supplementConflict refuses an owner-supplement record that reuses the name of one of NVIDIA's records for another
// field (review L1): the selector gpu:svn:<name>:<value> is keyed by name, so it would name a field the owner chose as
// if it were NVIDIA's. The same name on the same field is allowed: it only raises NVIDIA's floor.
func supplementConflict(supp []MinSVNRecord, suppID string, vendor ...[]MinSVNRecord) string {
	for _, s := range supp {
		for _, recs := range vendor {
			for _, v := range recs {
				if s.Name == v.Name && s.TypeID != v.TypeID {
					return fmt.Sprintf("min-SVN records conflict: the owner supplement %s names field %d %s, which NVIDIA's "+
						"values use for field %d", suppID, s.TypeID, s.Name, v.TypeID)
				}
			}
		}
	}
	return ""
}

// checkMinSVN is the SDK's compare_opaque_data for one record. g may be nil (no facts: every field is missing).
func checkMinSVN(rec MinSVNRecord, from string, g *nvgpu.Result) MinSVNCheck {
	c := MinSVNCheck{MinSVNRecord: rec, From: from}
	var f nvgpu.OpaqueField
	if g != nil {
		f, c.Present = g.Opaque[rec.TypeID]
	}
	legacy := g == nil || !g.OpaqueFormat.NVDAOD
	switch {
	case !c.Present && legacy:
		who, driver := "the owner value", "the driver"
		if strings.HasPrefix(from, VendorPrefix) {
			who = "NVIDIA's RIM"
		}
		if g != nil {
			driver = "driver " + g.DriverVersion
		}
		c.Problem = fmt.Sprintf("the report has no field %d because it uses the legacy opaque-data layout (no NVDAOD "+
			"header, no value types), which cannot carry a min-SVN field: %s requires the field, and %s does not emit it",
			rec.TypeID, who, driver)
	case !c.Present:
		c.Problem = fmt.Sprintf("the report (%s) has no field %d", g.OpaqueFormat, rec.TypeID)
	case len(f.Value) != 2:
		c.ValueType, c.Size = f.ValueType, len(f.Value)
		c.Problem = fmt.Sprintf("field %d is %d bytes, not 2", rec.TypeID, len(f.Value))
	case f.ValueType != nvgpu.MinSVNValueType && legacy:
		c.Size = 2
		c.Problem = fmt.Sprintf("field %d has no value type (legacy opaque-data layout); a min-SVN field needs value type "+
			"%#x, which only the NVDAOD layout carries", rec.TypeID, nvgpu.MinSVNValueType)
	case f.ValueType != nvgpu.MinSVNValueType:
		c.ValueType, c.Size = f.ValueType, 2
		c.Problem = fmt.Sprintf("field %d has value type %#x, not %#x (min-SVN)", rec.TypeID, f.ValueType, nvgpu.MinSVNValueType)
	default:
		c.ValueType, c.Size = f.ValueType, 2
		c.SVN = uint64(f.Value[0]) | uint64(f.Value[1])<<8
		if c.SVN < rec.MinSVN {
			c.Problem = fmt.Sprintf("field %d = %d, below the minimum %d", rec.TypeID, c.SVN, rec.MinSVN)
		}
	}
	c.Pass = c.Problem == ""
	return c
}

// String describes the check and its problem, as refusal reasons show it.
func (c MinSVNCheck) String() string {
	return fmt.Sprintf("min-SVN %s (opaque field %d, from %s) requires SVN >= %d: %s", c.Name, c.TypeID, c.From, c.MinSVN, c.Problem)
}
