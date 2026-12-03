package refvals_test

// Min-SVN records (minsvn.go): conversion from SYNTHETIC RIMs (our own XML in NVIDIA's shape, made-up floors; no
// NVIDIA RIM content), the reference-value file format, and the appraisal against facts. The signed end-to-end cases,
// on the real G4 capture and on synthetic NVDAOD reports, are in pkg/gpuattest.

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/testrefs"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/refvals"
)

var (
	d48 = strings.Repeat("ab", 48)
	one = refvals.Value{1: {d48}}
)

func res(attrs string) string { return `<ns0:Resource type="Measurement" ` + attrs + `/>` }

// TestConvertRIM_MinSVNRecords: the SDK's get_opaque_records rules on synthetic RIMs: index 0x1000 + type, only
// active records, ns3:minSvn required (decimal u64), a name required, ns3:includeInResult optional, an index above
// 0x1000 + 0xFFFF refused even when inactive; plus this converter's stricter rules (a Hash on an opaque record, a
// field or name twice, a non-selector-safe name, a non-ns3 or non-True/False includeInResult).
func TestConvertRIM_MinSVNRecords(t *testing.T) {
	r, err := refvals.ConvertRIM(testrefs.RIMDoc(t, "NV_SYNTH", one,
		testrefs.MinSVNResource(37, "FSP_UCODE_MIN_SVN", "5", "True"),
		testrefs.MinSVNResource(0, "TYPE_ID_ZERO_MIN_SVN", "0", ""),
		testrefs.MinSVNResource(0xFFFF, "TOP_MIN_SVN", "18446744073709551615", "False"),
		res(`index="4134" active="False" name="INACTIVE_NO_MINSVN"`),
		res(`index="4135" active="False" name="INACTIVE_WITH_HASH" ns2:Hash0="`+d48+`"`),
	))
	if err != nil {
		t.Fatal(err)
	}
	want := []refvals.MinSVNRecord{
		{TypeID: 0, Name: "TYPE_ID_ZERO_MIN_SVN", MinSVN: 0},
		{TypeID: 37, Name: "FSP_UCODE_MIN_SVN", MinSVN: 5, IncludeInResult: true},
		{TypeID: 0xFFFF, Name: "TOP_MIN_SVN", MinSVN: ^uint64(0)},
	}
	if r.ID != "NV_SYNTH" || !reflect.DeepEqual(r.MinSVN, want) || !reflect.DeepEqual(r.Value, one) {
		t.Fatalf("got %+v", r)
	}
	leading, err := refvals.ConvertRIM(testrefs.RIMDoc(t, "NV_SYNTH", one, testrefs.MinSVNResource(37, "A", "05", "")))
	if err != nil || leading.MinSVN[0].MinSVN != 5 {
		t.Fatalf("minSvn with a leading zero (strtoull reads 5): %+v %v", leading, err)
	}

	const ns3 = `xmlns:x="https://docs.nvidia.com/attestation/specs/latest/opaque-data.html" `
	for name, tc := range map[string]struct{ extra, want string }{
		"index above 0x1000+0xFFFF":   {testrefs.MinSVNResource(0, "X", "1", "") + strings.Replace(testrefs.MinSVNResource(0, "Y", "1", ""), `index="4096"`, `index="69632"`, 1), "above 69631"},
		"inactive index above range":  {res(`index="69632" active="False" name="X"`), "above 69631"},
		"no minSvn":                   {res(`index="4133" active="True" name="X"`), "lacks ns3:minSvn"},
		"Hash0 instead of minSvn":     {res(`index="4133" active="True" name="X" ns2:Hash0="` + d48 + `"`), "Hash attribute"},
		"Hash0 next to minSvn":        {res(`index="4133" active="True" name="X" ns3:minSvn="1" ns2:Hash0="` + d48 + `"`), "Hash attribute"},
		"minSvn not numeric":          {testrefs.MinSVNResource(37, "X", "5garbage", ""), "not a decimal integer"},
		"minSvn negative":             {testrefs.MinSVNResource(37, "X", "-1", ""), "not a decimal integer"},
		"minSvn with a plus":          {testrefs.MinSVNResource(37, "X", "+5", ""), "not a decimal integer"},
		"minSvn with a blank":         {testrefs.MinSVNResource(37, "X", " 5", ""), "not a decimal integer"},
		"minSvn empty":                {testrefs.MinSVNResource(37, "X", "", ""), "not a decimal integer"},
		"minSvn hex":                  {testrefs.MinSVNResource(37, "X", "0x5", ""), "not a decimal integer"},
		"minSvn above u64":            {testrefs.MinSVNResource(37, "X", "18446744073709551616", ""), "out of range"},
		"minSvn without namespace":    {res(`index="4133" active="True" name="X" minSvn="5"`), "not https://docs.nvidia.com"},
		"minSvn in another namespace": {res(`xmlns:o="urn:other" index="4133" active="True" name="X" o:minSvn="5"`), "urn:other"},
		"no name":                     {res(`index="4133" active="True" ns3:minSvn="5"`), "lacks a name"},
		"empty name":                  {testrefs.MinSVNResource(37, "", "5", ""), "record name"},
		"name with a colon":           {testrefs.MinSVNResource(37, "A:B", "5", ""), "record name"},
		"includeInResult=true":        {testrefs.MinSVNResource(37, "X", "5", "true"), "want ns3 True or False"},
		"includeInResult no ns":       {res(`index="4133" active="True" name="X" ns3:minSvn="5" includeInResult="True"`), "want ns3 True or False"},
		"active=true":                 {res(`index="4133" active="true" name="X" ns3:minSvn="5"`), "active="},
		"same field twice":            {testrefs.MinSVNResource(37, "A", "5", "") + testrefs.MinSVNResource(37, "B", "6", ""), "given twice"},
		"same name twice":             {testrefs.MinSVNResource(37, "A", "5", "") + testrefs.MinSVNResource(38, "A", "6", ""), "given twice"},
		"minSvn twice (two prefixes)": {res(ns3 + `index="4133" active="True" name="X" ns3:minSvn="5" x:minSvn="1"`), "given twice"},
		"index 254 (below 0x1000)":    {res(`index="254" active="True" name="X" ns2:Hash0="` + d48 + `"`), "resource index"},
	} {
		if _, err := refvals.ConvertRIM(testrefs.RIMDoc(t, "NV_SYNTH", one, tc.extra)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v (want %q)", name, err, tc.want)
		}
	}
	// only opaque records, no measurement: refused as before (no active measurement)
	if _, err := refvals.ConvertRIM(testrefs.RIMDoc(t, "NV_SYNTH", nil, testrefs.MinSVNResource(37, "A", "5", ""))); err == nil ||
		!strings.Contains(err.Error(), "no active measurement") {
		t.Errorf("records only: %v", err)
	}
}

// TestFromRIMRefusesMinSVNRecords: the digests-only converter does not drop a floor silently; a RIM whose only
// opaque record is inactive has no records and converts as before.
func TestFromRIMRefusesMinSVNRecords(t *testing.T) {
	if _, _, err := refvals.FromRIM(testrefs.RIMDoc(t, "NV_SYNTH", one, testrefs.MinSVNResource(37, "A", "5", ""))); err == nil ||
		!strings.Contains(err.Error(), "ConvertRIM") {
		t.Fatalf("got %v", err)
	}
	id, v, err := refvals.FromRIM(testrefs.RIMDoc(t, "NV_SYNTH", one, res(`index="4133" active="False" name="X"`)))
	if err != nil || id != "NV_SYNTH" || !reflect.DeepEqual(v, one) {
		t.Fatalf("inactive record: %v %v %v", id, v, err)
	}
}

const rec37 = `{"type_id": 37, "name": "FSP_UCODE_MIN_SVN", "min_svn": 5, "include_in_result": true}`

func doc(records string) string {
	return `{"nvidia/rim/V": {"1": ["` + d48 + `"], "min_svn": ` + records + `}}`
}

// TestParseRefs_MinSVN: the file format: records round-trip through Marshal; old files (no min_svn) load unchanged
// with Load and LoadRefs; Parse and Load refuse a file with records (a Store cannot hold them); records are strict.
func TestParseRefs_MinSVN(t *testing.T) {
	r, err := refvals.ParseRefs([]byte(doc(`[` + rec37 + `, {"type_id": 0, "name": "B", "min_svn": 18446744073709551615}]`)))
	if err != nil {
		t.Fatal(err)
	}
	want := []refvals.MinSVNRecord{{TypeID: 0, Name: "B", MinSVN: ^uint64(0)}, {TypeID: 37, Name: "FSP_UCODE_MIN_SVN", MinSVN: 5, IncludeInResult: true}}
	if !reflect.DeepEqual(r.MinSVN["nvidia/rim/V"], want) || !reflect.DeepEqual(r.Values["nvidia/rim/V"], one) {
		t.Fatalf("got %+v", r)
	}
	raw, err := r.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := refvals.ParseRefs(raw)
	if err != nil || !reflect.DeepEqual(back, r) {
		t.Fatalf("round trip: %v\n%s", err, raw)
	}
	if _, err := refvals.Parse([]byte(doc(`[` + rec37 + `]`))); err == nil || !strings.Contains(err.Error(), "LoadRefs") {
		t.Errorf("Parse with records: %v", err)
	}
	p := filepath.Join(t.TempDir(), "r.json")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := refvals.Load(p); err == nil || !strings.Contains(err.Error(), "LoadRefs") {
		t.Errorf("Load with records: %v", err)
	}
	// an old file: identical through Load and LoadRefs, no records
	owner := fixtures.Refvals(t, testrefs.Owner)
	old, err := refvals.Load(owner...)
	if err != nil {
		t.Fatal(err)
	}
	oldRefs, err := refvals.LoadRefs(owner...)
	if err != nil || !reflect.DeepEqual(oldRefs.Values, old) || len(oldRefs.MinSVN) != 0 {
		t.Fatalf("old file through LoadRefs: %v", err)
	}
	if both, err := refvals.LoadRefs(append(owner, p)...); err != nil || len(both.Values) != 2 || len(both.MinSVN) != 1 {
		t.Fatalf("merge: %+v %v", both, err)
	}
	if def, err := refvals.ParseRefs([]byte(doc(`[{"type_id": 1, "name": "X", "min_svn": 2}]`))); err != nil || def.MinSVN["nvidia/rim/V"][0].IncludeInResult {
		t.Errorf("include_in_result defaults to false: %+v %v", def, err)
	}

	for name, tc := range map[string]struct{ doc, want string }{
		"empty list":             {doc(`[]`), "empty or null list"},
		"null":                   {doc(`null`), "empty or null list"},
		"not a list":             {doc(rec37), "cannot unmarshal"},
		"null record":            {doc(`[null]`), "not an object"},
		"unknown key":            {doc(`[{"type_id": 37, "name": "A", "min_svn": 5, "floor": 1}]`), `unexpected key "floor"`},
		"case variant key":       {doc(`[{"Type_ID": 37, "name": "A", "min_svn": 5}]`), `unexpected key "Type_ID"`},
		"key twice":              {doc(`[{"type_id": 37, "type_id": 38, "name": "A", "min_svn": 5}]`), "more than once"},
		"no type_id":             {doc(`[{"name": "A", "min_svn": 5}]`), "type_id is missing"},
		"no name":                {doc(`[{"type_id": 37, "min_svn": 5}]`), "name is missing"},
		"no min_svn":             {doc(`[{"type_id": 37, "name": "A"}]`), "min_svn is missing"},
		"type_id 65536":          {doc(`[{"type_id": 65536, "name": "A", "min_svn": 5}]`), "type_id 65536"},
		"type_id -1":             {doc(`[{"type_id": -1, "name": "A", "min_svn": 5}]`), "type_id -1"},
		"type_id string":         {doc(`[{"type_id": "37", "name": "A", "min_svn": 5}]`), `type_id "37"`},
		"type_id 037":            {doc(`[{"type_id": 037, "name": "A", "min_svn": 5}]`), "invalid character"},
		"min_svn 1.0":            {doc(`[{"type_id": 37, "name": "A", "min_svn": 1.0}]`), "min_svn 1.0"},
		"min_svn 1e1":            {doc(`[{"type_id": 37, "name": "A", "min_svn": 1e1}]`), "min_svn 1e1"},
		"min_svn above u64":      {doc(`[{"type_id": 37, "name": "A", "min_svn": 18446744073709551616}]`), "min_svn 18446744073709551616"},
		"min_svn null":           {doc(`[{"type_id": 37, "name": "A", "min_svn": null}]`), "min_svn null"},
		"name null":              {doc(`[{"type_id": 37, "name": null, "min_svn": 5}]`), "name is not a string"},
		"name number":            {doc(`[{"type_id": 37, "name": 5, "min_svn": 5}]`), "name is not a string"},
		"name empty":             {doc(`[{"type_id": 37, "name": "", "min_svn": 5}]`), "record name"},
		"name with a colon":      {doc(`[{"type_id": 37, "name": "A:5", "min_svn": 5}]`), "record name"},
		"include string":         {doc(`[{"type_id": 37, "name": "A", "min_svn": 5, "include_in_result": "true"}]`), "not true or false"},
		"include null":           {doc(`[{"type_id": 37, "name": "A", "min_svn": 5, "include_in_result": null}]`), "not true or false"},
		"same type twice":        {doc(`[` + rec37 + `, {"type_id": 37, "name": "B", "min_svn": 1}]`), "given twice"},
		"same name twice":        {doc(`[` + rec37 + `, {"type_id": 38, "name": "FSP_UCODE_MIN_SVN", "min_svn": 1}]`), "given twice"},
		"key in another case":    {`{"nvidia/rim/V": {"1": ["` + d48 + `"], "MIN_SVN": [` + rec37 + `]}}`, "not an SPDM measurement index"},
		"key twice in one value": {`{"nvidia/rim/V": {"min_svn": [` + rec37 + `], "min_svn": [` + rec37 + `]}}`, "more than once"},
	} {
		if _, err := refvals.ParseRefs([]byte(tc.doc)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v (want %q)", name, err, tc.want)
		}
	}
}

// facts is a verified GPU as appraisal sees it, for the logic cases (signed reports are exercised in pkg/gpuattest).
func facts(format nvgpu.OpaqueFormat, fields map[uint16]nvgpu.OpaqueField) *nvgpu.Result {
	return &nvgpu.Result{Measurements: map[int]string{1: d48, 2: d48}, VbiosRimID: "V", DriverRimID: "D",
		DriverVersion: "595.91.07", OpaqueFormat: format, Opaque: fields}
}

var nvdaod = nvgpu.OpaqueFormat{NVDAOD: true, Major: 1}

func svn(vt uint16, b ...byte) map[uint16]nvgpu.OpaqueField {
	return map[uint16]nvgpu.OpaqueField{37: {ValueType: vt, Value: b}}
}

// TestAppraiseGPU_MinSVN: compare_opaque_data's semantics: field present, 2 bytes, value type 0x87, value >= floor;
// a missing field is a mismatch. The reason names the record, the floor and the runtime value or what is missing.
func TestAppraiseGPU_MinSVN(t *testing.T) {
	refs := func(recs ...refvals.MinSVNRecord) refvals.Refs {
		return refvals.Refs{Values: refvals.Store{"nvidia/rim/V": {1: {d48}}, "nvidia/rim/D": {2: {d48}}},
			MinSVN: refvals.MinSVNs{"nvidia/rim/V": recs}}
	}
	floor5 := refvals.MinSVNRecord{TypeID: 37, Name: "FSP_UCODE_MIN_SVN", MinSVN: 5, IncludeInResult: true}
	for name, tc := range map[string]struct {
		g    *nvgpu.Result
		svn  uint64
		want string // "" = pass
	}{
		"at the floor":             {facts(nvdaod, svn(0x87, 5, 0)), 5, ""},
		"above the floor":          {facts(nvdaod, svn(0x87, 0, 1)), 256, ""},
		"below the floor":          {facts(nvdaod, svn(0x87, 4, 0)), 4, "min-SVN FSP_UCODE_MIN_SVN (opaque field 37, from nvidia/rim/V) requires SVN >= 5: field 37 = 4, below the minimum 5"},
		"wrong value type":         {facts(nvdaod, svn(0x86, 5, 0)), 0, "field 37 has value type 0x86, not 0x87"},
		"value type 0 in NVDAOD":   {facts(nvdaod, svn(0, 5, 0)), 0, "field 37 has value type 0x0, not 0x87"},
		"one byte":                 {facts(nvdaod, svn(0x87, 5)), 0, "field 37 is 1 bytes, not 2"},
		"three bytes":              {facts(nvdaod, svn(0x87, 5, 0, 0)), 0, "field 37 is 3 bytes, not 2"},
		"empty":                    {facts(nvdaod, svn(0x87)), 0, "field 37 is 0 bytes, not 2"},
		"missing (NVDAOD)":         {facts(nvdaod, nil), 0, "the report (NVDAOD 1.0) has no field 37"},
		"legacy, field 37 present": {facts(nvgpu.OpaqueFormat{}, svn(0, 5, 0)), 0, "field 37 has no value type (legacy opaque-data layout)"},
		"legacy, missing (G4)": {facts(nvgpu.OpaqueFormat{}, nil), 0, "requires SVN >= 5: the report has no field 37 because it uses the legacy " +
			"opaque-data layout (no NVDAOD header, no value types), which cannot carry a min-SVN field: NVIDIA's RIM requires the field, " +
			"and driver 595.91.07 does not emit it"},
	} {
		a := refs(floor5).AppraiseGPU(tc.g)
		if tc.want == "" {
			if !a.Pass || len(a.MinSVN) != 1 || !a.MinSVN[0].Pass || a.MinSVN[0].SVN != tc.svn {
				t.Errorf("%s: %+v", name, a)
			}
			continue
		}
		if a.Pass || !strings.Contains(a.Reason, tc.want) || len(a.MinSVN) != 1 || a.MinSVN[0].Pass || a.MinSVN[0].SVN != tc.svn {
			t.Errorf("%s: pass %v, reason %q, checks %+v (want %q)", name, a.Pass, a.Reason, a.MinSVN, tc.want)
		}
	}
	// a floor above any u16 can never be met
	if a := refs(refvals.MinSVNRecord{TypeID: 37, Name: "X", MinSVN: 1 << 16}).AppraiseGPU(facts(nvdaod, svn(0x87, 0xff, 0xff))); a.Pass {
		t.Error("floor 65536 met")
	}
	// no records: the facts' opaque data does not matter, as before
	if a := refs().AppraiseGPU(facts(nvgpu.OpaqueFormat{}, nil)); !a.Pass || a.MinSVN != nil {
		t.Errorf("no records: %+v", a)
	}
	// a measurement mismatch and a min-SVN failure are both reported
	g := facts(nvgpu.OpaqueFormat{}, nil)
	g.Measurements[1] = strings.Repeat("cd", 48)
	if a := refs(floor5).AppraiseGPU(g); a.Pass || !strings.HasPrefix(a.Reason, "measurement mismatch in blocks [1]; min-SVN FSP_UCODE_MIN_SVN") {
		t.Errorf("both: %q", a.Reason)
	}
}

// TestAppraiseGPU_MinSVNValuesInUse: the records of the driver value and of the VBIOS value in use are enforced
// (driver first); owner VBIOS values may carry records and they are enforced when that value is used; records of a
// value not in use (an owner driver value) are not; a field type or name in both the driver and the VBIOS records is
// refused (check_opaque_records_conflict).
func TestAppraiseGPU_MinSVNValuesInUse(t *testing.T) {
	ok := facts(nvdaod, map[uint16]nvgpu.OpaqueField{37: {ValueType: 0x87, Value: []byte{5, 0}}, 38: {ValueType: 0x87, Value: []byte{1, 0}}})
	r37 := refvals.MinSVNRecord{TypeID: 37, Name: "A", MinSVN: 5}
	r38 := refvals.MinSVNRecord{TypeID: 38, Name: "B", MinSVN: 2}
	for name, tc := range map[string]struct {
		values refvals.Store
		recs   refvals.MinSVNs
		want   string // "" = pass
		checks int
	}{
		"driver and vendor VBIOS records": {nil, refvals.MinSVNs{"nvidia/rim/D": {r37}, "nvidia/rim/V": {{TypeID: 38, Name: "B", MinSVN: 1}}}, "", 2},
		"driver record fails":             {nil, refvals.MinSVNs{"nvidia/rim/D": {r38}}, "from nvidia/rim/D) requires SVN >= 2: field 38 = 1", 1},
		"owner VBIOS record enforced": {refvals.Store{"owner/nvidia/rim/V": {1: {d48}}, "nvidia/rim/D": {2: {d48}}},
			refvals.MinSVNs{"owner/nvidia/rim/V": {r38}}, "from owner/nvidia/rim/V) requires SVN >= 2", 1},
		"owner driver record unused": {nil, refvals.MinSVNs{"owner/nvidia/rim/D": {r38}}, "", 0},
		"owner VBIOS record unused when vendor wins": {refvals.Store{"nvidia/rim/V": {1: {d48}}, "owner/nvidia/rim/V": {1: {d48}}, "nvidia/rim/D": {2: {d48}}},
			refvals.MinSVNs{"owner/nvidia/rim/V": {r38}}, "", 0},
		"same field in driver and VBIOS": {nil, refvals.MinSVNs{"nvidia/rim/D": {r37}, "nvidia/rim/V": {{TypeID: 37, Name: "OTHER", MinSVN: 1}}}, "min-SVN records conflict: field 37 / OTHER", 0},
		"same name in driver and VBIOS":  {nil, refvals.MinSVNs{"nvidia/rim/D": {r37}, "nvidia/rim/V": {{TypeID: 38, Name: "A", MinSVN: 1}}}, "min-SVN records conflict", 0},
	} {
		values := tc.values
		if values == nil {
			values = refvals.Store{"nvidia/rim/V": {1: {d48}}, "nvidia/rim/D": {2: {d48}}}
		}
		a := refvals.Refs{Values: values, MinSVN: tc.recs}.AppraiseGPU(ok)
		if (tc.want == "") != a.Pass || !strings.Contains(a.Reason, tc.want) || len(a.MinSVN) != tc.checks {
			t.Errorf("%s: pass %v reason %q checks %+v (want %q)", name, a.Pass, a.Reason, a.MinSVN, tc.want)
		}
	}
	a := refvals.Refs{Values: refvals.Store{"nvidia/rim/V": {1: {d48}}, "nvidia/rim/D": {2: {d48}}},
		MinSVN: refvals.MinSVNs{"nvidia/rim/D": {r38}, "nvidia/rim/V": {r37}}}.AppraiseGPU(ok)
	if len(a.MinSVN) != 2 || a.MinSVN[0].From != "nvidia/rim/D" || a.MinSVN[1].From != "nvidia/rim/V" {
		t.Errorf("order: %+v", a.MinSVN)
	}
}
