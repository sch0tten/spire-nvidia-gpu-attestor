package refvals

// Independent re-check before publication (2026-12-01): variants of battle-test F5. Convention as in
// internal/server/recheck_test.go.

import (
	"strings"
	"testing"
)

// Regression gap closed (F5): FromRIM checks the RIM-service JSON for repeated keys, and no test noticed when that
// check was removed (mutation check, 2026-12-01). A second "rim" or "id" (also in another case) is refused, so a
// document cannot show one RIM to a reader and convert another.
func TestRC_RIMDocumentRepeatedKeysRefused(t *testing.T) {
	body := `<Payload><Resource type="Measurement" index="0" active="True" SHA384:Hash0="` + dA + `"/></Payload>`
	for name, extra := range map[string]string{
		"rim twice":       `,"rim":"AAAA"`,
		"id twice":        `,"id":"NV_OTHER"`,
		"id in two cases": `,"ID":"NV_OTHER"`,
		"sha256 twice":    `,"sha256":"00"`,
	} {
		if _, _, err := FromRIM(rimDoc(body, rimSum(body)+extra)); err == nil || !strings.Contains(err.Error(), "more than once") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, _, err := FromRIM(append(rimDoc(body, rimSum(body)), []byte(`{}`)...)); err == nil {
		t.Error("trailing data after the document accepted")
	}
	if _, v, err := FromRIM(rimDoc(body, rimSum(body))); err != nil || len(v) != 1 {
		t.Fatalf("control: %v %v", v, err)
	}
}

// Regression (recheck R6): FromRIM used to drop, without an error, a Resource nested in another element or outside
// Payload, ignore other elements in Payload, and let the last of a repeated (or namespace-prefixed) attribute win.
// Each of these now fails the conversion: fewer enforced blocks is the unsafe direction.
func TestRC_FromRIMRefusesWhatItDoesNotUnderstand(t *testing.T) {
	ok := `<Resource type="Measurement" index="0" active="True" SHA384:Hash0="` + dA + `"/>`
	res1 := `<Resource type="Measurement" index="1" active="True" SHA384:Hash0="` + dB + `"/>`
	for name, body := range map[string]string{
		"Resource nested in another element":  `<Payload>` + ok + `<Directory>` + res1 + `</Directory></Payload>`,
		"Resource outside Payload":            `<Payload>` + ok + `</Payload>` + res1,
		"unknown element in Payload":          `<Payload>` + ok + `<File name="x" SHA384:hash="` + dB + `"/></Payload>`,
		"active given twice, False then True": `<Payload>` + ok + `<Resource type="Measurement" index="1" active="False" active="True" SHA384:Hash0="` + dB + `"/></Payload>`,
		"x:active False, active True":         `<Payload>` + ok + `<Resource xmlns:x="urn:x" type="Measurement" index="1" x:active="False" active="True" SHA384:Hash0="` + dB + `"/></Payload>`,
		"two Payloads":                        `<Payload>` + ok + `</Payload><Payload>` + res1 + `</Payload>`,
	} {
		if _, _, err := FromRIM(rimDoc(body, rimSum(body))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	body := `<Payload>` + ok + res1 + `</Payload>`
	if _, v, err := FromRIM(rimDoc(body, rimSum(body))); err != nil || len(v) != 2 {
		t.Fatalf("control: %v %v", v, err)
	}
}

// The reference-value file format holds against other spellings of a repeated id or block, and values that cannot
// be used never become usable.
func TestRC_ParseVariants(t *testing.T) {
	for name, doc := range map[string]string{
		"id repeated with an escape":    `{"owner/nvidia/rim/X": {"3": ["` + dA + `"]}, "owner/nvidia/rim/X": {"3": ["` + dB + `"]}}`,
		"block repeated with an escape": `{"owner/nvidia/rim/X": {"3": ["` + dA + `"], "3": ["` + dB + `"]}}`,
		"block 03 next to 3":            `{"owner/nvidia/rim/X": {"3": ["` + dA + `"], "03": ["` + dB + `"]}}`,
		"block ' 3' next to 3":          `{"owner/nvidia/rim/X": {"3": ["` + dA + `"], " 3": ["` + dB + `"]}}`,
		"block +3":                      `{"owner/nvidia/rim/X": {"+3": ["` + dB + `"]}}`,
		"block 3.0":                     `{"owner/nvidia/rim/X": {"3.0": ["` + dB + `"]}}`,
		"block 0":                       `{"owner/nvidia/rim/X": {"0": ["` + dB + `"]}}`,
		"block 255":                     `{"owner/nvidia/rim/X": {"255": ["` + dB + `"]}}`,
		"null digest":                   `{"owner/nvidia/rim/X": {"3": [null]}}`,
		"wildcard digest":               `{"owner/nvidia/rim/X": {"3": ["*"]}}`,
		"digest with a space":           `{"owner/nvidia/rim/X": {"3": [" ` + dA[1:] + `"]}}`,
		"prefix only":                   `{"owner/nvidia/rim/": {"3": ["` + dA + `"]}}`,
		"another namespace":             `{"vendor/nvidia/rim/X": {"3": ["` + dA + `"]}}`,
		"byte order mark":               "\xef\xbb\xbf" + `{"owner/nvidia/rim/X": {"3": ["` + dA + `"]}}`,
		"trailing document":             `{"owner/nvidia/rim/X": {"3": ["` + dA + `"]}} {}`,
		"array":                         `[]`,
	} {
		if s, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted as %v", name, s)
		}
	}
	m := map[int]string{3: dA}
	for name, doc := range map[string]string{
		"null value":               `{"nvidia/rim/D": {"3": ["` + dA + `"]}, "owner/nvidia/rim/X": null}`,
		"null digest list":         `{"nvidia/rim/D": {"3": ["` + dA + `"]}, "owner/nvidia/rim/X": {"3": null}}`,
		"empty value":              `{"nvidia/rim/D": {"3": ["` + dA + `"]}, "owner/nvidia/rim/X": {}}`,
		"one empty block":          `{"nvidia/rim/D": {"3": ["` + dA + `"]}, "owner/nvidia/rim/X": {"3": ["` + dA + `"], "4": []}}`,
		"id with a trailing space": `{"nvidia/rim/D": {"3": ["` + dA + `"]}, "owner/nvidia/rim/X ": {"3": ["` + dA + `"]}}`,
		"null document":            `null`,
	} {
		s, err := Parse([]byte(doc))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if a := s.Appraise(m, "X", "D"); a.Pass {
			t.Errorf("%s: an unusable value passed: %+v", name, a)
		}
	}
}
