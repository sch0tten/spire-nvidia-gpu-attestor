package snp

import (
	"bytes"
	"testing"
	"time"

	spb "github.com/google/go-sev-guest/proto/sevsnp"
)

// FuzzVerify: go-sev-guest's report parsing plus this package's checks on arbitrary bytes, with the real VCEK/ASK/ARK.
// Nothing whose signed bytes differ from the real report may verify (ECDSA malleability allows another signature).
func FuzzVerify(f *testing.F) {
	rep, rd := fixture(f)
	f.Add(rep, rd)
	f.Add(rep[:100], rd)
	v := verifier(f, spb.SevProduct_SEV_PRODUCT_GENOA)
	v.Clock = func() time.Time { return time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC) }
	f.Fuzz(func(t *testing.T, raw, want []byte) {
		r, err := v.Verify(raw, want)
		if err != nil {
			return
		}
		// the signed region is everything before the signature (offset 0x2A0); the ECDSA signature may differ
		if len(raw) < 0x2A0 || !bytes.Equal(raw[:0x2A0], rep[:0x2A0]) {
			t.Fatalf("a report whose signed bytes are not the fixture's verified: measurement %s", r.Measurement)
		}
	})
}
