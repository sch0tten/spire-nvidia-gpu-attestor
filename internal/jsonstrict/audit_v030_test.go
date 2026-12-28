package jsonstrict

// v0.3.0 audit (docs/REVIEWS.md), finding A4: CheckKeys compared keys after strings.ToLower, but encoding/json matches
// a key to a struct field by Unicode simple case folding, under which U+017F (LATIN SMALL LETTER LONG S) is a spelling
// of "s" and U+212A (KELVIN SIGN) one of "k". ToLower leaves the long s alone, so {"sha256": …, "ſha256": …} passed as
// two different keys, and encoding/json then let the second one fill the field.

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAudit_A4_FoldsKeysAsEncodingJSONDoes(t *testing.T) {
	type doc struct {
		SHA256 string `json:"sha256"`
		Key    string `json:"key"`
	}
	for name, raw := range map[string]string{
		"long s":      "{\"sha256\":\"signed\",\"\u017fha256\":\"smuggled\"}",
		"kelvin sign": "{\"key\":\"signed\",\"\u212aey\":\"smuggled\"}",
		"nested":      "{\"a\":[{\"sha256\":\"signed\",\"\u017fHA256\":\"smuggled\"}]}",
	} {
		t.Run(name, func(t *testing.T) {
			// what makes it matter: encoding/json takes the variant for the field, and the last one wins
			var d doc
			if name != "nested" {
				if err := json.Unmarshal([]byte(raw), &d); err != nil {
					t.Fatal(err)
				}
				if d.SHA256 != "smuggled" && d.Key != "smuggled" {
					t.Fatalf("encoding/json no longer folds this spelling (%+v): the case can go", d)
				}
			}
			err := CheckKeys([]byte(raw), nil)
			if err == nil || !strings.Contains(err.Error(), "more than once") {
				t.Fatalf("a folded spelling of a key passed as another key: %v", err)
			}
		})
	}
}

// fold agrees with strings.EqualFold, which is the relation encoding/json uses.
func TestAudit_A4_FoldMatchesEqualFold(t *testing.T) {
	words := []string{"sha256", "SHA256", "\u017fha256", "key", "KEY", "\u212aey", "signature", "\u017fignature",
		"tcbInfo", "TCBINFO", "ǆ", "ǅ", "Ǆ", "σ", "ς", "Σ", "i", "I", "ı", "İ", "", "a_b", "é", "É"}
	for _, a := range words {
		for _, b := range words {
			if (fold(a) == fold(b)) != strings.EqualFold(a, b) {
				t.Errorf("fold(%q) == fold(%q) is %v, EqualFold says %v", a, b, fold(a) == fold(b), strings.EqualFold(a, b))
			}
		}
	}
}
