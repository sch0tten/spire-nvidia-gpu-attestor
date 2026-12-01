package nvgpu

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

// Structural corruptions of a real report: each must fail in parse with its own reason (before any crypto).
func TestParseRejectsStructure(t *testing.T) {
	c := load(t, "se-c01")
	rep := c.ev.Report
	r := requestLen // response offset
	recLen := int(rep[r+5]) | int(rep[r+6])<<8 | int(rep[r+7])<<16
	opq := r + 8 + recLen + nonceLen // opaque length offset
	set := func(f func(b []byte) []byte) []byte { return f(bytes.Clone(rep)) }
	for name, tc := range map[string]struct {
		rep  []byte
		want string
	}{
		"too short":        {rep[:100], "too short"},
		"oversized":        {append(bytes.Clone(rep), make([]byte, MaxReportSize)...), "limit"},
		"request code":     {set(func(b []byte) []byte { b[1] = 0x81; return b }), "not GET_MEASUREMENTS"},
		"response code":    {set(func(b []byte) []byte { b[r+1] = 0x61; return b }), "not MEASUREMENTS"},
		"record overflow":  {set(func(b []byte) []byte { b[r+5], b[r+6], b[r+7] = 0xff, 0xff, 0x0f; return b }), "overflows"},
		"block count":      {set(func(b []byte) []byte { b[r+4]--; return b }), "header says"},
		"block size":       {set(func(b []byte) []byte { binary.LittleEndian.PutUint16(b[r+8+2:], 0xffff); return b }), "truncated measurement block"},
		"block value size": {set(func(b []byte) []byte { binary.LittleEndian.PutUint16(b[r+8+4+1:], 0xffff); return b }), "truncated DMTF"},
		"duplicate block":  {set(func(b []byte) []byte { b[r+8+4+int(binary.LittleEndian.Uint16(b[r+8+2:]))] = b[r+8]; return b }), "duplicate measurement block"},
		"opaque length":    {set(func(b []byte) []byte { binary.LittleEndian.PutUint16(b[opq:], 1); return b }), "unexpected trailing length"},
		"opaque field":     {set(func(b []byte) []byte { binary.LittleEndian.PutUint16(b[opq+2+2:], 0xfff0); return b }), "truncated opaque field"},
		"opaque duplicate": {set(func(b []byte) []byte {
			l := int(binary.LittleEndian.Uint16(b[opq+2+2:]))
			copy(b[opq+2+4+l:], b[opq+2:opq+4]) // second field gets the first one's type
			return b
		}), "duplicate opaque field"},
	} {
		if _, err := parse(tc.rep); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want %q", name, err, tc.want)
		}
	}
}

func TestArchFromChip(t *testing.T) {
	for chip, want := range map[string]string{"GB202": "blackwell", "GH100": "hopper", "AD102": "unknown", "": "unknown"} {
		if got := archFromChip(chip); got != want {
			t.Errorf("%q: %s", chip, got)
		}
	}
}

func TestFwidErrors(t *testing.T) {
	for name, der := range map[string][]byte{
		"empty":        nil,
		"not sequence": {0x02, 0x01, 0x00},
		"no fwids":     {0x30, 0x03, 0x80, 0x01, 0x00},
		"trailing":     {0x30, 0x00, 0x00},
	} {
		if _, err := firstFwidFromDiceTcbInfo(der); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
