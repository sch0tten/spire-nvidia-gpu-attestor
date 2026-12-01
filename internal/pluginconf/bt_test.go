package pluginconf

// Battle-test cases (independent review, 2026-11-30): see pkg/gpuattest/bt_test.go for the Regression / INFO / HOLDS
// convention.

import (
	"strings"
	"testing"
)

type btConfig struct {
	Refs  []string `hcl:"reference_values"`
	Min   int      `hcl:"min_gpus"`
	Allow []string `hcl:"allowed_snp_measurements"`
	Any   bool     `hcl:"allow_any_snp_measurement"`
	Prod  string   `hcl:"amd_product"`
}

// FuzzDecode: arbitrary plugin_data must never panic the strict decoder (it runs inside the plugin process at
// Configure and Validate). Since the battle-test fix (F6) Decode recovers panics raised inside hashicorp/hcl, so any
// panic at all fails.
func FuzzDecode(f *testing.F) {
	for _, s := range []string{
		`reference_values = ["a"]` + "\n" + `allow_any_snp_measurement = true`,
		`{"min_gpus": 2, "amd_product": "siena"}`,
		`allowed_snp_measurements "x" { y = 1 }`,
		`min_gpus = "2"`, `a { b { c = 1 } }`, ``, `=`, `{"a":{"b":[1,{"c":null}]}}`,
		"{\"\\0", "{\"amd_product\":{", "min_gpus=\"\\700\"", "amd_product=\"\\700\"",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) {
		c := new(btConfig)
		_ = Decode(text, c)
	})
}

// Regression (battle-test F6): plugin_data that hashicorp/hcl v1.0.0 mishandles used to PANIC the plugin. The three
// inputs FuzzDecode found (an octal escape cut off by the end of JSON input; a known key with an unterminated JSON
// object; an out-of-range octal escape in a native string) and a string-typed variant of the last now return errors.
func TestBT_ConfigParserPanicsBecomeErrors(t *testing.T) {
	for _, text := range []string{"{\"\\0", "{\"amd_product\":{", "min_gpus=\"\\700\"", "amd_product=\"\\700\""} {
		if err := Decode(text, new(btConfig)); err == nil {
			t.Errorf("%q: accepted", text)
		}
	}
}

// Regression (battle-test F4): repeated keys and weak types are refused; HCL would merge lists, let the last scalar
// win and convert a quoted number.
func TestBT_RepeatedKeysAndWeakTypesRefused(t *testing.T) {
	for text, want := range map[string]string{
		"allow_any_snp_measurement = false\nallow_any_snp_measurement = true":    "set more than once",
		"allowed_snp_measurements = [\"a\"]\nallowed_snp_measurements = [\"b\"]": "set more than once",
		"amd_product = \"a\"\namd_product = \"b\"":                               "set more than once",
		"min_gpus = \"2\"":                     "want a whole number",
		"allow_any_snp_measurement = \"true\"": "want true or false",
		"amd_product = 1":                      "want a string",
		"allowed_snp_measurements = \"a\"":     "want a list",
		"allowed_snp_measurements = [1]":       "list element",
		"reference_values { a = 1 }":           "want a list",
		"min_gpus { a = 1 }":                   "want a whole number",
		"x y { z = 1 }":                        "block",
	} {
		if err := Decode(text, new(btConfig)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v (want %q)", text, err, want)
		}
	}
	c := new(btConfig)
	if err := Decode("allowed_snp_measurements = [\"a\", \"b\"]\nmin_gpus = 2\nallow_any_snp_measurement = false\namd_product = \"siena\"", c); err != nil || len(c.Allow) != 2 || c.Min != 2 {
		t.Fatalf("valid configuration: %+v %v", c, err)
	}
	if err := Decode(`{"min_gpus": 2, "amd_product": "siena", "reference_values": ["a"]}`, new(btConfig)); err != nil {
		t.Fatalf("JSON syntax: %v", err)
	}
}
