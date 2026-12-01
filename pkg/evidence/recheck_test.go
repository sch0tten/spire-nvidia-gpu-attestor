package evidence

// Independent re-check before publication (2026-12-01): the wire-format-2 derivations. Convention as in
// internal/server/recheck_test.go.

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
)

// The trust domain and the challenge are length-prefixed, so moving bytes across the boundary between them changes
// both derived values. (The plugin only ever passes a 32-byte challenge; the functions accept any length, and a
// derivation that concatenated the two would make "ab"+"c…" and "abc"+"…" one value.)
func TestRC_TrustDomainChallengeBoundary(t *testing.T) {
	gpus := []nvgpu.Evidence{{Report: []byte("r"), CertChain: []byte("c")}}
	all := []byte("example.org" + strings.Repeat("N", ChallengeSize))
	seenN, seenR := map[string]int{}, map[string]int{}
	for cut := 0; cut <= len(all); cut++ {
		td, n := string(all[:cut]), all[cut:]
		kn, kr := string(GPUNonce(td, n)), string(SNPReportData(td, n, gpus))
		if len(kn) != 32 || len(kr) != 64 {
			t.Fatalf("sizes %d %d", len(kn), len(kr))
		}
		if prev, dup := seenN[kn]; dup {
			t.Fatalf("GPU nonce: cut %d equals cut %d", cut, prev)
		}
		if prev, dup := seenR[kr]; dup {
			t.Fatalf("report_data: cut %d equals cut %d", cut, prev)
		}
		seenN[kn], seenR[kr] = cut, cut
	}
}

// A trust domain cannot be chosen so that a format-2 value equals a format-1 value or the other half's value: the
// four derivations start with four domain strings, none a prefix of another, and the two formats of one half differ
// at a fixed offset before any caller-controlled byte.
func TestRC_DerivationDomainsAreSeparate(t *testing.T) {
	if len(snpDomain) != len(snpDomainV1) || snpDomain == snpDomainV1 {
		t.Fatalf("report_data domains %q %q", snpDomain, snpDomainV1)
	}
	n := bytes.Repeat([]byte{7}, ChallengeSize)
	gpus := []nvgpu.Evidence{{Report: []byte("r"), CertChain: []byte("c")}}
	// a trust domain shaped to cancel the length prefixes a format-1 preimage does not have
	var lv [8]byte
	binary.BigEndian.PutUint64(lv[:], ChallengeSize)
	for _, td := range []string{"", "a", string(lv[:]), string(n), string(lv[:]) + string(n), strings.Repeat("\x00", 8)} {
		if bytes.Equal(GPUNonce(td, n), GPUNonceV1(n)) {
			t.Fatalf("format-2 nonce for %q equals the format-1 nonce", td)
		}
		if bytes.Equal(SNPReportData(td, n, gpus), SNPReportDataV1(n, gpus)) {
			t.Fatalf("format-2 report_data for %q equals the format-1 value", td)
		}
		if bytes.Equal(SNPReportData(td, n, gpus)[:32], GPUNonce(td, n)) {
			t.Fatalf("report_data and GPU nonce coincide for %q", td)
		}
	}
}

// Collect (the agent half) refuses to bind to an empty or over-long trust domain or to a challenge of another size,
// before any device is asked for evidence.
func TestRC_CollectRefusesBadTrustDomainOrChallenge(t *testing.T) {
	n := make([]byte, ChallengeSize)
	for name, tc := range map[string]struct {
		td string
		n  []byte
	}{
		"empty trust domain":    {"", n},
		"256-byte trust domain": {strings.Repeat("a", MaxTrustDomainLen+1), n},
		"short challenge":       {"td", n[:31]},
		"long challenge":        {"td", append(n, 0)},
		"no challenge":          {"td", nil},
	} {
		c := &rcCollector{}
		if _, err := Collect(c, tc.td, tc.n); err == nil || c.calls != 0 {
			t.Errorf("%s: err %v, device calls %d", name, err, c.calls)
		}
	}
}

type rcCollector struct{ calls int }

func (c *rcCollector) GPUEvidence([]byte) ([]nvgpu.Evidence, error) { c.calls++; return nil, nil }
func (c *rcCollector) SNPReport([]byte) ([]byte, error)             { c.calls++; return nil, nil }

// FuzzBindingSplits cuts one byte string into (trust domain, challenge, report, chain) at two different sets of cut
// points and requires the derived values to differ whenever the tuples differ. With the length prefixes in place a
// failure would be a hash collision; without them (a regression of battle-test F3's fix) the seeds fail at once.
func FuzzBindingSplits(f *testing.F) {
	f.Add([]byte("example.orgNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNreportchain"), uint16(11), uint16(43), uint16(49), uint16(10), uint16(43), uint16(49))
	f.Add([]byte("abcd"), uint16(1), uint16(2), uint16(3), uint16(2), uint16(2), uint16(3))
	f.Add([]byte("abcd"), uint16(1), uint16(2), uint16(3), uint16(1), uint16(3), uint16(3))
	f.Add([]byte("abcd"), uint16(1), uint16(2), uint16(3), uint16(1), uint16(2), uint16(2))
	f.Add([]byte{0, 0, 0, 0, 0, 0, 0, 1, 'x', 0, 0, 0, 0, 0, 0, 0, 1, 'y'}, uint16(0), uint16(9), uint16(18), uint16(9), uint16(9), uint16(18))
	f.Fuzz(func(t *testing.T, data []byte, a1, b1, c1, a2, b2, c2 uint16) {
		cut := func(a, b, c uint16) (string, []byte, []nvgpu.Evidence) {
			x := []int{int(a) % (len(data) + 1), int(b) % (len(data) + 1), int(c) % (len(data) + 1)}
			if x[0] > x[1] {
				x[0], x[1] = x[1], x[0]
			}
			if x[1] > x[2] {
				x[1], x[2] = x[2], x[1]
			}
			if x[0] > x[1] {
				x[0], x[1] = x[1], x[0]
			}
			return string(data[:x[0]]), data[x[0]:x[1]], []nvgpu.Evidence{{Report: data[x[1]:x[2]], CertChain: data[x[2]:]}}
		}
		td1, n1, g1 := cut(a1, b1, c1)
		td2, n2, g2 := cut(a2, b2, c2)
		sameTN := td1 == td2 && bytes.Equal(n1, n2)
		sameG := bytes.Equal(g1[0].Report, g2[0].Report) && bytes.Equal(g1[0].CertChain, g2[0].CertChain)
		if !sameTN && bytes.Equal(GPUNonce(td1, n1), GPUNonce(td2, n2)) {
			t.Fatalf("GPU nonce: (%q,%x) and (%q,%x) give one value", td1, n1, td2, n2)
		}
		if (!sameTN || !sameG) && bytes.Equal(SNPReportData(td1, n1, g1), SNPReportData(td2, n2, g2)) {
			t.Fatalf("report_data: two different tuples give one value")
		}
		// one GPU cut in two is another commitment than the same bytes as two GPUs
		two := []nvgpu.Evidence{{Report: g1[0].Report}, {CertChain: g1[0].CertChain}}
		if bytes.Equal(SNPReportData(td1, n1, g1), SNPReportData(td1, n1, two)) {
			t.Fatal("report_data: one GPU and two GPUs with the same bytes give one value")
		}
	})
}
