package jsonstrict

import (
	"strings"
	"testing"
)

func TestCheckKeys(t *testing.T) {
	exact := map[string]bool{"a": true, "b": true}
	for doc, want := range map[string]string{
		`{"a":1,"a":2}`:                   "more than once",
		`{"a":1,"A":2}`:                   "more than once",
		`{"a":{"b":1,"b":2}}`:             "more than once",
		`[{"a":1},{"b":[{"a":1,"a":1}]}]`: "more than once",
		`{"A":1}`:                         "unexpected key",
		`{"a":1}{}`:                       "trailing",
		`{"a":`:                           "EOF",
		strings.Repeat("[", 40) + strings.Repeat("]", 40): "deeper",
	} {
		if err := CheckKeys([]byte(doc), exact); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v (want %q)", doc, err, want)
		}
	}
	for _, doc := range []string{`{"a":1,"b":[{"a":2},{"a":3}]}`, `[]`, `null`, `{"a":{"b":{}}}`} {
		if err := CheckKeys([]byte(doc), exact); err != nil {
			t.Errorf("%s: %v", doc, err)
		}
	}
	if err := CheckKeys([]byte(`{"anything":1,"Other":2}`), nil); err != nil {
		t.Errorf("no exact set: %v", err)
	}
}

func FuzzCheckKeys(f *testing.F) {
	f.Add([]byte(`{"a":[1,{"b":null}],"c":"d"}`))
	f.Fuzz(func(t *testing.T, raw []byte) { _ = CheckKeys(raw, nil) })
}
