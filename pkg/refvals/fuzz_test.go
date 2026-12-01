package refvals

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

// syntheticRIM is a made-up RIM-service document in NVIDIA's layout (SWID tag, Payload Resources with Hash
// attributes). It contains no NVIDIA content; it only seeds the parser's structure.
func syntheticRIM() []byte {
	x := `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" ` +
		`xmlns:SHA384="http://www.w3.org/2001/04/xmldsig-more#sha384"><Payload>` +
		`<Resource type="Measurement" index="0" active="True" SHA384:Hash0="` + strings.Repeat("ab", 48) + `"/>` +
		`<Resource type="Measurement" index="1" active="False" SHA384:Hash0="` + strings.Repeat("cd", 48) + `"/>` +
		`<Resource type="Measurement" index="2" active="True" SHA384:Hash0="` + strings.Repeat("01", 48) +
		`" SHA384:Hash1="` + strings.Repeat("02", 48) + `"/></Payload></SoftwareIdentity>`
	sum := sha256.Sum256([]byte(x))
	return []byte(`{"id":"NV_TEST_SYNTHETIC","rim":"` + base64.StdEncoding.EncodeToString([]byte(x)) + `","sha256":"` + hex.EncodeToString(sum[:]) + `"}`)
}

func TestSyntheticRIM(t *testing.T) {
	id, v, err := FromRIM(syntheticRIM())
	if err != nil || id != "NV_TEST_SYNTHETIC" || len(v) != 2 || len(v[1]) != 1 || len(v[3]) != 2 {
		t.Fatalf("id %q value %v err %v", id, v, err)
	}
	if _, inactive := v[2]; inactive {
		t.Fatal("an inactive resource was used")
	}
}

func FuzzFromRIM(f *testing.F) {
	f.Add(syntheticRIM())
	f.Add([]byte(`{"id":"x","rim":"PFNvZnR3YXJlSWRlbnRpdHkvPg==","sha256":"00"}`))
	f.Fuzz(func(t *testing.T, doc []byte) {
		_, v, err := FromRIM(doc)
		if err != nil {
			return
		}
		if !usable(v) {
			t.Fatalf("FromRIM returned an unusable value: %v", v)
		}
		for idx, ds := range v {
			if idx < 1 || idx > 254 {
				t.Fatalf("block %d", idx)
			}
			for _, d := range ds {
				if !isDigestHex(d) || strings.ToLower(d) != d {
					t.Fatalf("digest %q", d)
				}
			}
		}
	})
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(`{"owner/nvidia/rim/X": {"3": ["` + strings.Repeat("ab", 48) + `"]}}`))
	f.Add([]byte(`{"nvidia/rim/Y": {"1": [], "2": ["` + strings.Repeat("0", 64) + `"]}}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		s, err := Parse(raw)
		if err != nil {
			return
		}
		for id, v := range s {
			if !strings.HasPrefix(id, VendorPrefix) && !strings.HasPrefix(id, OwnerPrefix) {
				t.Fatalf("id %q", id)
			}
			for idx, ds := range v {
				if idx < 1 || idx > 254 {
					t.Fatalf("block %d", idx)
				}
				for _, d := range ds {
					if !isDigestHex(d) || strings.ToLower(d) != d {
						t.Fatalf("digest %q", d)
					}
				}
			}
		}
		// Appraisal against arbitrary measurements must not panic and must not pass on an empty store entry.
		a := s.Appraise(map[int]string{1: strings.Repeat("ab", 48)}, "X", "Y")
		if a.Pass && (len(s[VendorPrefix+"Y"]) == 0) {
			t.Fatal("passed without a driver value")
		}
	})
}
