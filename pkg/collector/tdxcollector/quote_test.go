package tdxcollector

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
)

// realQuotes are the quotes of the GCP TDX recordings, as the agent sent them (zero-padded to 8,000 bytes).
func realQuotes(t testing.TB) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, kind := range []string{"e2e-gcp-tdx", "e2e-gcp-tdx-raw"} {
		for _, g := range fixtures.Groups(t, kind) {
			var ev evidence.TDXEvidence
			if err := json.Unmarshal(fixtures.Read(t, g.Dir, "evidence.json"), &ev); err != nil {
				t.Fatal(err)
			}
			out[g.Dir] = ev.TDXQuote
		}
	}
	if len(out) != 4 {
		t.Fatalf("%d GCP TDX recordings, want 4", len(out))
	}
	return out
}

// TestTrimRealQuotes: each real quote is 8,000 bytes, its own fields say 4,935 or 4,939, and everything after that is
// zero; TrimQuote cuts exactly the padding.
func TestTrimRealQuotes(t *testing.T) {
	for dir, q := range realQuotes(t) {
		n, err := QuoteLength(q)
		if err != nil {
			t.Fatalf("%s: %v", dir, err)
		}
		if len(q) != 8000 || (n != 4935 && n != 4939) {
			t.Errorf("%s: %d bytes, quote length %d (want 8000 and 4935 or 4939, as recorded)", dir, len(q), n)
		}
		got, cut := TrimQuote(q)
		if len(got) != n || cut != len(q)-n || !bytes.Equal(got, q[:n]) {
			t.Errorf("%s: trimmed to %d (cut %d), want %d", dir, len(got), cut, n)
		}
		if again, cut2 := TrimQuote(got); len(again) != n || cut2 != 0 {
			t.Errorf("%s: trimming twice changed it: %d, %d", dir, len(again), cut2)
		}
	}
}

// TestTrimKeepsWhatIsNotPadding: non-zero bytes after the signed data, a quote cut short and garbage stay as they are.
func TestTrimKeepsWhatIsNotPadding(t *testing.T) {
	for dir, q := range realQuotes(t) {
		n, _ := QuoteLength(q)
		dirty := bytes.Clone(q)
		dirty[len(dirty)-1] = 1
		if got, cut := TrimQuote(dirty); len(got) != len(q) || cut != 0 {
			t.Errorf("%s: non-zero trailing byte trimmed", dir)
		}
		if got, cut := TrimQuote(q[:n-1]); len(got) != n-1 || cut != 0 {
			t.Errorf("%s: a short quote changed", dir)
		}
		break
	}
	for _, q := range [][]byte{nil, {1, 2, 3}, make([]byte, 2000)} {
		if got, cut := TrimQuote(q); len(got) != len(q) || cut != 0 {
			t.Errorf("garbage of %d bytes changed", len(q))
		}
	}
}
