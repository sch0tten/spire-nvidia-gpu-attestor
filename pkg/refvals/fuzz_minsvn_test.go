package refvals

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"reflect"
	"strings"
	"testing"
)

// syntheticMinSVNRIM is a made-up RIM-service document with opaque-data records in NVIDIA's shape (ns3 attributes).
// No NVIDIA content.
func syntheticMinSVNRIM(resources string) []byte {
	x := `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" ` +
		`xmlns:ns2="http://www.w3.org/2001/04/xmlenc#sha384" xmlns:ns3="` + NS3OpaqueDataURI + `"><Payload>` +
		`<Resource type="Measurement" index="0" active="True" ns2:Hash0="` + strings.Repeat("ab", 48) + `"/>` +
		resources + `</Payload></SoftwareIdentity>`
	sum := sha256.Sum256([]byte(x))
	return []byte(`{"id":"NV_TEST_SYNTHETIC","rim":"` + base64.StdEncoding.EncodeToString([]byte(x)) + `","sha256":"` + hex.EncodeToString(sum[:]) + `"}`)
}

// FuzzConvertRIM: the RIM conversion with opaque-data records. What it accepts is usable, its records have
// selector-safe, distinct names and distinct field types in field order, and FromRIM refuses exactly the RIMs that
// have records.
func FuzzConvertRIM(f *testing.F) {
	f.Add(syntheticRIM())
	f.Add(syntheticMinSVNRIM(`<Resource type="Measurement" index="4133" active="True" ns3:minSvn="5" ns3:includeInResult="True" name="FSP_UCODE_MIN_SVN"/>`))
	f.Add(syntheticMinSVNRIM(`<Resource type="Measurement" index="4096" active="True" ns3:minSvn="0" name="A"/>` +
		`<Resource type="Measurement" index="69631" active="False" name="B"/>`))
	f.Fuzz(func(t *testing.T, doc []byte) {
		r, err := ConvertRIM(doc)
		if err != nil {
			return
		}
		if !usable(r.Value) {
			t.Fatalf("unusable value %v", r.Value)
		}
		if err := checkRecords(r.MinSVN); err != nil {
			t.Fatal(err)
		}
		for i := 1; i < len(r.MinSVN); i++ {
			if r.MinSVN[i-1].TypeID >= r.MinSVN[i].TypeID {
				t.Fatalf("records out of order: %+v", r.MinSVN)
			}
		}
		if _, _, err := FromRIM(doc); (err == nil) != (len(r.MinSVN) == 0) {
			t.Fatalf("FromRIM: %v with %d records", err, len(r.MinSVN))
		}
	})
}

// FuzzParseRefs: the reference-value file format with min-SVN records. What it accepts survives Marshal and
// ParseRefs unchanged, its records are valid, and Parse (digests only) accepts it exactly when it has no records.
// Appraising arbitrary facts against it must not panic.
func FuzzParseRefs(f *testing.F) {
	f.Add([]byte(`{"nvidia/rim/V": {"1": ["` + strings.Repeat("ab", 48) + `"], "min_svn": [{"type_id": 37, "name": "FSP_UCODE_MIN_SVN", "min_svn": 5, "include_in_result": true}]}}`))
	f.Add([]byte(`{"owner/nvidia/rim/V": {"3": [], "min_svn": [{"type_id": 0, "name": "A", "min_svn": 18446744073709551615}, {"type_id": 65535, "name": "B", "min_svn": 0, "include_in_result": false}]}}`))
	f.Add([]byte(`{"nvidia/rim/D": {"2": ["` + strings.Repeat("0", 64) + `"]}}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		r, err := ParseRefs(raw)
		if err != nil {
			return
		}
		for id, recs := range r.MinSVN {
			if _, ok := r.Values[id]; !ok || len(recs) == 0 {
				t.Fatalf("records for %q: value present %v, %d records", id, ok, len(recs))
			}
			if err := checkRecords(recs); err != nil {
				t.Fatal(err)
			}
		}
		out, err := r.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		back, err := ParseRefs(out)
		if err != nil || !reflect.DeepEqual(back, r) {
			t.Fatalf("round trip: %v\n%s", err, out)
		}
		if _, err := Parse(raw); (err == nil) != (len(r.MinSVN) == 0) {
			t.Fatalf("Parse: %v with records %v", err, r.MinSVN)
		}
		for id := range r.Values {
			rim := strings.TrimPrefix(strings.TrimPrefix(id, OwnerPrefix), VendorPrefix)
			_ = r.appraise(map[int]string{1: strings.Repeat("ab", 48)}, nil, rim, rim)
		}
	})
}
