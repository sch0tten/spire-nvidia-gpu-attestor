// Package jsonstrict closes two gaps of encoding/json for documents that carry security decisions: a key repeated in
// one object (encoding/json lets the last one win silently) and, optionally, a key whose spelling differs from the
// field's (encoding/json matches field names by Unicode case folding, so "GPUS" fills Gpus, and so does a spelling
// with U+017F for "s").
package jsonstrict

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
)

// MaxDepth bounds nesting; the documents checked here are at most four levels deep.
const MaxDepth = 32

// fold maps a key to one representative of every spelling encoding/json takes for the same struct field. That
// relation is Unicode simple case folding (strings.EqualFold), not lower-casing: U+017F (long s) is a spelling of
// "s" and U+212A (Kelvin sign) one of "k", and strings.ToLower leaves the first of them as it is. Each rune is
// replaced by the smallest rune of its folding orbit, as encoding/json itself does.
func fold(s string) string {
	return strings.Map(func(r rune) rune {
		for {
			next := unicode.SimpleFold(r)
			if next <= r {
				return next
			}
			r = next
		}
	}, s)
}

// CheckKeys walks raw and fails on a key repeated in one object (also when the two spellings are equal under the case
// folding encoding/json applies)
// and, when exact is not nil, on any object key that is not in exact.
func CheckKeys(raw []byte, exact map[string]bool) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := walk(d, exact, 0); err != nil {
		return err
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after the JSON value")
	}
	return nil
}

func walk(d *json.Decoder, exact map[string]bool, depth int) error {
	if depth > MaxDepth {
		return fmt.Errorf("JSON nested deeper than %d", MaxDepth)
	}
	tok, err := d.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil // scalar
	}
	switch delim {
	case '{':
		seen := map[string]string{}
		for d.More() {
			kt, err := d.Token()
			if err != nil {
				return err
			}
			k, _ := kt.(string)
			fk := fold(k)
			if prev, dup := seen[fk]; dup {
				return fmt.Errorf("key %q appears more than once in one object (also as %q)", k, prev)
			}
			seen[fk] = k
			if exact != nil && !exact[k] {
				return fmt.Errorf("unexpected key %q", k)
			}
			if err := walk(d, exact, depth+1); err != nil {
				return err
			}
		}
		_, err = d.Token() // '}'
		return err
	case '[':
		for d.More() {
			if err := walk(d, exact, depth+1); err != nil {
				return err
			}
		}
		_, err = d.Token() // ']'
		return err
	}
	return fmt.Errorf("unexpected %v", delim)
}
