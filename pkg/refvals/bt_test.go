package refvals

// Battle-test cases (independent review, 2026-11-30): see pkg/gpuattest/bt_test.go for the Regression / INFO / HOLDS
// convention.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var (
	dA = strings.Repeat("aa", 48)
	dB = strings.Repeat("bb", 48)
)

// Regression (battle-test F5): the same id, or the same block index, twice inside ONE file used to be accepted with
// the last definition silently winning (encoding/json), so a line appended to a reference-value file replaced a value
// without an error. Now refused, also when the two spellings differ only in case.
func TestBT_DuplicateIDOrBlockInOneFileRefused(t *testing.T) {
	for name, doc := range map[string]string{
		"id twice":        `{"owner/nvidia/rim/X": {"3": ["` + dA + `"]}, "owner/nvidia/rim/X": {"3": ["` + dB + `"]}}`,
		"block twice":     `{"owner/nvidia/rim/X": {"3": ["` + dA + `"], "3": ["` + dB + `"]}}`,
		"id in two cases": `{"owner/nvidia/rim/X": {"3": ["` + dA + `"]}, "OWNER/nvidia/rim/X": {"3": ["` + dB + `"]}}`,
	} {
		p := filepath.Join(t.TempDir(), "refs.json")
		if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "more than once") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func rimDoc(xmlBody, extra string) []byte {
	x := `<SoftwareIdentity xmlns:SHA384="http://www.w3.org/2001/04/xmldsig-more#sha384">` + xmlBody + `</SoftwareIdentity>`
	return []byte(`{"id":"NV_BT_SYNTHETIC","rim":"` + base64.StdEncoding.EncodeToString([]byte(x)) + `"` + extra + `}`)
}

func rimSum(xmlBody string) string {
	x := `<SoftwareIdentity xmlns:SHA384="http://www.w3.org/2001/04/xmldsig-more#sha384">` + xmlBody + `</SoftwareIdentity>`
	sum := sha256.Sum256([]byte(x))
	return `,"sha256":"` + hex.EncodeToString(sum[:]) + `"`
}

// Regression (battle-test F5): FromRIM used to keep a Resource only when active was exactly "True", drop every other
// spelling without an error and take Resources of any type, so an unexpected document could yield fewer enforced
// blocks silently. It now fails closed: active must be True or False, type must be Measurement.
func TestBT_FromRIMFailsClosed(t *testing.T) {
	ok := `<Resource type="Measurement" index="0" active="True" SHA384:Hash0="` + dA + `"/>` +
		`<Resource type="Measurement" index="1" active="False" SHA384:Hash0="` + dB + `"/>`
	for name, extra := range map[string]string{
		"active=true":  `<Resource type="Measurement" index="2" active="true" SHA384:Hash0="` + dB + `"/>`,
		"active=TRUE":  `<Resource type="Measurement" index="2" active="TRUE" SHA384:Hash0="` + dB + `"/>`,
		"active=1":     `<Resource type="Measurement" index="2" active="1" SHA384:Hash0="` + dB + `"/>`,
		"no active":    `<Resource type="Measurement" index="2" SHA384:Hash0="` + dB + `"/>`,
		"another type": `<Resource type="SomethingElse" index="2" active="True" SHA384:Hash0="` + dB + `"/>`,
		"no type":      `<Resource index="2" active="True" SHA384:Hash0="` + dB + `"/>`,
	} {
		body := `<Payload>` + ok + extra + `</Payload>`
		if _, _, err := FromRIM(rimDoc(body, rimSum(body))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	body := `<Payload>` + ok + `</Payload>`
	if _, v, err := FromRIM(rimDoc(body, rimSum(body))); err != nil || len(v) != 1 || v[1] == nil {
		t.Fatalf("control: %v %v", v, err)
	}
}

// INFO (limit, DESIGN §1): the JSON id is not checked against anything inside the XML and the XML signature is not
// verified, so `nvgpu-refvals convert` files any SWID payload under any id as a VENDOR value; gpu:endorser:vendor
// means "a file under nvidia/rim/ said so". Since F5 the sha256 field is required and must match.
func TestBT_INFO_VendorLabelIsNotAuthenticated(t *testing.T) {
	body := `<Payload><Resource type="Measurement" index="2" active="True" SHA384:Hash0="` + dA + `"/></Payload>`
	if _, _, err := FromRIM(rimDoc(body, "")); err == nil {
		t.Fatal("document without sha256 accepted")
	}
	if _, _, err := FromRIM(rimDoc(body, `,"sha256":"`+strings.Repeat("00", 32)+`"`)); err == nil {
		t.Fatal("wrong sha256 accepted")
	}
	if _, _, err := FromRIM(rimDoc(body, rimSum(body)+`,"sha256":"x"`)); err == nil {
		t.Fatal("repeated sha256 key accepted")
	}
	id, v, err := FromRIM(rimDoc(body, rimSum(body)))
	if err != nil || id != "NV_BT_SYNTHETIC" || len(v) != 1 {
		t.Fatalf("%v %v %v", id, v, err)
	}
	// hand-written vendor values need no RIM at all
	s, err := Parse([]byte(`{"nvidia/rim/V": {"1": ["` + dA + `"]}, "nvidia/rim/D": {"2": ["` + dA + `"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if a := s.Appraise(map[int]string{1: dA, 2: dA}, "V", "D"); !a.Pass || a.Endorser != "vendor" {
		t.Fatalf("%+v", a)
	}
}

// HOLDS: precedence and emptiness rules, exhaustively over small stores.
func TestBT_PrecedenceTable(t *testing.T) {
	m := map[int]string{1: dA, 2: dA}
	drv := Value{2: {dA}}
	for name, tc := range map[string]struct {
		vendor, owner Value
		pass          bool
		endorser      string
	}{
		"vendor match":                        {Value{1: {dA}}, nil, true, "vendor"},
		"vendor mismatch, owner match":        {Value{1: {dB}}, Value{1: {dA}}, false, "vendor"},
		"vendor match, owner mismatch":        {Value{1: {dA}}, Value{1: {dB}}, true, "vendor"},
		"vendor unusable (empty), owner ok":   {Value{1: nil}, Value{1: {dA}}, true, "owner"},
		"vendor has no blocks, owner ok":      {Value{}, Value{1: {dA}}, true, "owner"},
		"owner only, mismatch":                {nil, Value{1: {dB}}, false, "owner"},
		"owner covers a block not measured":   {nil, Value{1: {dA}, 7: {dA}}, false, "owner"},
		"owner one empty block":               {nil, Value{1: {dA}, 3: nil}, false, "none"},
		"none":                                {nil, nil, false, "none"},
		"owner value conflicts with driver's": {nil, Value{1: {dA}, 2: {dB}}, false, "owner"},
	} {
		s := Store{VendorPrefix + "D": drv}
		if tc.vendor != nil {
			s[VendorPrefix+"V"] = tc.vendor
		}
		if tc.owner != nil {
			s[OwnerPrefix+"V"] = tc.owner
		}
		a := s.Appraise(m, "V", "D")
		if a.Pass != tc.pass || a.Endorser != tc.endorser {
			t.Errorf("%s: pass=%v endorser=%s (%s)", name, a.Pass, a.Endorser, a.Reason)
		}
	}
	// the driver is never taken from the owner namespace, also when the ids are equal
	s := Store{OwnerPrefix + "V": Value{1: {dA}}, OwnerPrefix + "D": drv}
	if a := s.Appraise(m, "V", "D"); a.Pass {
		t.Fatal("owner driver value used")
	}
	// one id for both roles: the vendor value must then satisfy both
	s = Store{VendorPrefix + "S": Value{1: {dA}, 2: {dA}}}
	if a := s.Appraise(m, "S", "S"); !a.Pass {
		t.Fatalf("%+v", a)
	}
}

// FuzzAppraiseModel checks Appraise against an independent restatement of the rules on arbitrary stores and
// measurements: it may only pass when every block of the chosen VBIOS value and of the vendor driver value is
// measured with an allowed digest, the owner value is used only without a usable vendor value, and unusable or
// absent values never pass.
func FuzzAppraiseModel(f *testing.F) {
	f.Add([]byte(`{"nvidia/rim/V": {"1": ["`+dA+`"]}, "nvidia/rim/D": {"2": ["`+dA+`"]}}`), []byte{1, 0xaa, 2, 0xaa})
	f.Add([]byte(`{"owner/nvidia/rim/V": {"1": ["`+dA+`"]}, "nvidia/rim/D": {"2": ["`+dA+`","`+dB+`"]}}`), []byte{1, 0xaa, 2, 0xbb})
	f.Add([]byte(`{"nvidia/rim/V": {"1": []}, "owner/nvidia/rim/V": {"1": ["`+dA+`"]}, "nvidia/rim/D": {"2": ["`+dA+`"]}}`), []byte{1, 0xaa, 2, 0xaa, 3, 0})
	f.Fuzz(func(t *testing.T, raw []byte, meas []byte) {
		s, err := Parse(raw)
		if err != nil {
			return
		}
		m := map[int]string{}
		for i := 0; i+1 < len(meas); i += 2 {
			idx := int(meas[i])
			switch meas[i+1] {
			case 0xff:
				m[idx] = "" // empty digest
			case 0xfe:
				m[idx] = strings.ToUpper(strings.Repeat("ab", 48))
			default:
				m[idx] = strings.Repeat(string("0123456789abcdef"[meas[i+1]>>4])+string("0123456789abcdef"[meas[i+1]&15]), 48)
			}
		}
		a := s.Appraise(m, "V", "D")
		ok := func(v Value) bool {
			if len(v) == 0 {
				return false
			}
			for idx, allowed := range v {
				if len(allowed) == 0 {
					return false
				}
				got, present := m[idx]
				hit := false
				for _, d := range allowed {
					if present && d == strings.ToLower(got) {
						hit = true
					}
				}
				if !hit {
					return false
				}
			}
			return true
		}
		us := func(v Value) bool {
			if len(v) == 0 {
				return false
			}
			for _, d := range v {
				if len(d) == 0 {
					return false
				}
			}
			return true
		}
		vendor, owner, driver := s[VendorPrefix+"V"], s[OwnerPrefix+"V"], s[VendorPrefix+"D"]
		wantEnd, chosen := "none", Value(nil)
		switch {
		case us(vendor):
			wantEnd, chosen = "vendor", vendor
		case us(owner):
			wantEnd, chosen = "owner", owner
		}
		want := chosen != nil && us(driver) && ok(chosen) && ok(driver)
		if a.Pass != want || a.Endorser != wantEnd {
			t.Fatalf("pass=%v endorser=%s, model says pass=%v endorser=%s\nstore %v\nmeasurements %v", a.Pass, a.Endorser, want, wantEnd, s, m)
		}
		if a.Pass && a.Reason != "" || !a.Pass && a.Reason == "" {
			t.Fatalf("reason %q with pass=%v", a.Reason, a.Pass)
		}
	})
}
