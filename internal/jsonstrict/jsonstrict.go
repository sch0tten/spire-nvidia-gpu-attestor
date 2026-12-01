// Package jsonstrict closes two gaps of encoding/json for documents that carry security decisions: a key repeated in
// one object (encoding/json lets the last one win silently) and, optionally, a key whose spelling differs from the
// field's (encoding/json matches field names case-insensitively, so "GPUS" fills Gpus).
package jsonstrict

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// MaxDepth bounds nesting; the documents checked here are at most four levels deep.
const MaxDepth = 32

// CheckKeys walks raw and fails on a key repeated in one object (also when the two spellings differ only in case)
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
			if prev, dup := seen[strings.ToLower(k)]; dup {
				return fmt.Errorf("key %q appears more than once in one object (also as %q)", k, prev)
			}
			seen[strings.ToLower(k)] = k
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
