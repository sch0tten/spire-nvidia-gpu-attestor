package pluginconf

// Independent re-check before publication (2026-12-01). Convention as in internal/server/recheck_test.go.

import (
	"strings"
	"testing"
)

// The repeated-key check (battle-test F4) holds for the spellings hashicorp/hcl folds into one key: a quoted key, a
// key written with an escape, JSON syntax. A key in another case is not a second spelling here (hcl's own decoder
// would match it case-insensitively): it is an unknown key.
func TestRC_RepeatedKeySpellings(t *testing.T) {
	for text, want := range map[string]string{
		"amd_product = \"a\"\n\"amd_product\" = \"b\"":                            "set more than once",
		"amd_product = \"a\"\n\"amd\\u005fproduct\" = \"b\"":                      "set more than once",
		"\"amd_product\" = \"a\"\n\"amd_product\" = \"b\"":                        "set more than once",
		`{"amd_product": "a", "amd_product": "b"}`:                                "set more than once",
		`{"allow_any_snp_measurement": false, "allow_any_snp_measurement": true}`: "set more than once",
		"amd_product = \"a\"\nAMD_PRODUCT = \"b\"":                                "unknown configuration key",
		"Amd_Product = \"b\"":                                                     "unknown configuration key",
		`{"AMD_PRODUCT": "b"}`:                                                    "unknown configuration key",
		"amd_product = \"a\"\namd_product \"x\" { y = 1 }":                        "block",
		"min_gpus = 0x10\nmin_gpus = 1":                                           "set more than once",
		"min_gpus = 1.0":                                                          "want a whole number",
		"allow_any_snp_measurement = [true]":                                      "want true or false",
		"allow_any_snp_measurement = 1":                                           "want true or false",
		"amd_product = true":                                                      "want a string",
		"amd_product = [\"siena\"]":                                               "want a string",
	} {
		if err := Decode(text, new(btConfig)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v (want %q)", text, err, want)
		}
	}
}

// Regression (recheck R7): recover() turns hcl's panics into errors but cannot catch a stack overflow, which Go treats
// as fatal; about 4 MB of nested blocks (or ~5 M nested brackets) killed the process in hcl's recursive parser. Text
// over MaxSize (64 KiB) is now refused before parsing; the deepest nesting that fits returns normally.
func TestRC_DeeplyNestedConfigRefusedBeforeParsing(t *testing.T) {
	for name, text := range map[string]string{
		"1,000,000 nested blocks":   strings.Repeat("a {\n", 1_000_000) + strings.Repeat("}\n", 1_000_000),
		"5,000,000 nested brackets": "a = " + strings.Repeat("[", 5_000_000) + strings.Repeat("]", 5_000_000),
	} {
		if err := Decode(text, new(btConfig)); err == nil || !strings.Contains(err.Error(), "limit") {
			t.Errorf("%s: %v", name, err)
		}
	}
	n := (MaxSize - 1) / 6 // "a {\n" + "}\n"
	if err := Decode(strings.Repeat("a {\n", n)+strings.Repeat("}\n", n), new(btConfig)); err == nil {
		t.Fatal("deep nesting within the limit accepted")
	}
}
