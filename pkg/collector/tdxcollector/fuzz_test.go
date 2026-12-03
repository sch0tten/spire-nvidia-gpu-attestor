package tdxcollector

import (
	"bytes"
	"testing"
)

// FuzzTrimQuote: whatever the quote device returns, TrimQuote never panics, returns a prefix of its input, removes
// only zero bytes, and only when the quote's own fields end exactly where it cut.
func FuzzTrimQuote(f *testing.F) {
	for _, q := range realQuotes(f) {
		f.Add(q)
		n, _ := QuoteLength(q)
		f.Add(q[:n])
	}
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, q []byte) {
		got, cut := TrimQuote(q)
		if len(got)+cut != len(q) || !bytes.Equal(got, q[:len(got)]) {
			t.Fatalf("not a prefix: %d + %d != %d", len(got), cut, len(q))
		}
		if cut == 0 {
			return
		}
		if bytes.ContainsFunc(q[len(got):], func(r rune) bool { return r != 0 }) {
			t.Fatal("non-zero bytes removed")
		}
		if n, err := QuoteLength(q); err != nil || n != len(got) {
			t.Fatalf("cut at %d, quote length %d (%v)", len(got), n, err)
		}
	})
}
