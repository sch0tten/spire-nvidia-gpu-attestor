package tdx_test

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/tdxtest"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/collector/tdxcollector"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/tdx"
)

// Real TDX quotes (testdata/fixtures/e2e-gcp, 2026-12-02): GCP a3-highgpu-1g Confidential VMs, two hosts, quote format
// 4 as the agent's collector returned them (configfs-tsm or /dev/tdx_guest: not logged then), zero-padded to 8,000
// bytes, verified against Intel's real collateral for their platform family (intel/00806f050000.json,
// Intel-signed, current until 2027-01-01T18:41:07Z) under the pinned Intel root, at each recording's time. The
// expected report_data is the binding the live server computed: the recorded challenge, example.org and the GPU
// evidence sent with the quote.

const (
	realFMSPC = "00806f050000"
	ppidA     = "f32455455edeee84ccf2e0e90da1f87e" // host of VM A (e2e-gcp/a580-*)
	ppidB     = "72f8a1e7e6013e64df365c67908d0191" // host of VM B (e2e-gcp/b595-*)
)

// collateralEnd is the collateral's earliest nextUpdate (the QE identity's).
var collateralEnd = time.Date(2027, 1, 1, 18, 41, 7, 0, time.UTC)

type realQuote struct {
	dir       string
	quote, rd []byte
	at        time.Time
	recorded  map[string]string // tdx:* selectors the live server returned (name -> value); nil for recorder output
	wantPPID  string
}

func realQuotes(t *testing.T) []realQuote {
	t.Helper()
	var out []realQuote
	for _, kind := range []string{"e2e-gcp-tdx", "e2e-gcp-tdx-raw"} {
		for _, g := range fixtures.Groups(t, kind) {
			ch, err := hex.DecodeString(strings.TrimSpace(string(fixtures.Read(t, g.Dir, "challenge.hex"))))
			if err != nil {
				t.Fatal(err)
			}
			ev, err := evidence.DecodeTDX(fixtures.Read(t, g.Dir, "evidence.json"))
			if err != nil {
				t.Fatalf("%s: %v", g.Dir, err)
			}
			q := realQuote{dir: g.Dir, quote: ev.TDXQuote, rd: evidence.TDXReportData("example.org", ch, ev.GPUs), at: g.Time(t), wantPPID: ppidB}
			if strings.Contains(g.Dir, "a580") {
				q.wantPPID = ppidA
			}
			if kind == "e2e-gcp-tdx" {
				q.recorded = map[string]string{}
				for _, l := range strings.Split(strings.TrimSpace(string(fixtures.Read(t, g.Dir, "selectors.txt"))), "\n") {
					if s, ok := strings.CutPrefix(strings.TrimSpace(l), "nvidia_gpu_tdx:tdx:"); ok {
						k, v, _ := strings.Cut(s, ":")
						q.recorded[k] = v
					}
				}
			}
			out = append(out, q)
		}
	}
	if len(out) != 4 {
		t.Fatalf("%d real TDX recordings, want 4", len(out))
	}
	return out
}

func realVerifier(t *testing.T, at time.Time) *tdx.Verifier {
	t.Helper()
	roots, err := tdx.IntelRoots()
	if err != nil {
		t.Fatal(err)
	}
	s, err := tdx.LoadStore(roots, fixtures.Path(t, "intel", realFMSPC+".json"))
	if err != nil {
		t.Fatalf("real Intel collateral: %v", err)
	}
	if when, _ := s.NextUpdate(); !when.Equal(collateralEnd) {
		t.Fatalf("collateral current until %s, want %s", when, collateralEnd)
	}
	return &tdx.Verifier{Roots: roots, Store: s, Clock: func() time.Time { return at }}
}

// TestRealQuotesVerify: every real quote passes the full verification (signature, QE report, PCK chain to Intel's
// root, CRLs, collateral, TCB levels, TD attributes, binding) at its recording time, with platform, TDX module and QE
// all UpToDate, and gives the measurements the live server returned.
func TestRealQuotesVerify(t *testing.T) {
	byDir := map[string]*tdx.Result{}
	qs := realQuotes(t)
	for _, q := range qs {
		t.Run(q.dir, func(t *testing.T) {
			r, err := realVerifier(t, q.at).Verify(q.quote, q.rd)
			if err != nil {
				t.Fatalf("real quote refused: %v", err)
			}
			byDir[q.dir] = r
			if r.QuoteVersion != 4 || r.FMSPC != realFMSPC || r.PPID != q.wantPPID || r.TCBEvaluationDataNumber != 20 {
				t.Errorf("quote v%d, FMSPC %s, PPID %s, TCB eval %d", r.QuoteVersion, r.FMSPC, r.PPID, r.TCBEvaluationDataNumber)
			}
			if r.TCBStatus != tdx.StatusUpToDate || r.TDXModuleTCBStatus != tdx.StatusUpToDate || r.QETCBStatus != tdx.StatusUpToDate || len(r.AdvisoryIDs) != 0 {
				t.Errorf("statuses %v, advisories %v", r.Statuses(), r.AdvisoryIDs)
			}
			if r.TDAttributes != tdx.AttrSeptVEDisable || r.XFAM != 0x602e7 {
				t.Errorf("TD attributes %#x, XFAM %#x", r.TDAttributes, r.XFAM)
			}
			if strings.Trim(r.RTMRs[3], "0") != "" || strings.Trim(r.MRConfigID, "0") != "" || strings.Trim(r.MROwner, "0") == "" {
				t.Errorf("RTMR3 %s, MRCONFIGID %s, MROWNER %s: want zero, zero, set (by the cloud)", r.RTMRs[3], r.MRConfigID, r.MROwner)
			}
			if q.recorded != nil {
				got := map[string]string{"mrtd": r.MRTD, "rtmr0": r.RTMRs[0], "rtmr1": r.RTMRs[1], "rtmr2": r.RTMRs[2],
					"rtmr3": r.RTMRs[3], "mr_owner": r.MROwner, "fmspc": r.FMSPC}
				for k, v := range got {
					if q.recorded[k] != v {
						t.Errorf("%s = %s, live server returned %s", k, v, q.recorded[k])
					}
				}
			}
		})
	}
	// Boot 3 (recorder output) has boot 2's measurements; boot 1 differs from boot 2 in RTMR1 only (DESIGN §12).
	b1, b2, b3 := byDir["e2e-gcp/a580-tdx-01"], byDir["e2e-gcp/a580-reboot-tdx-01"], byDir["e2e-gcp/a580-boot3-tdx-01"]
	if b1 == nil || b2 == nil || b3 == nil {
		t.Fatal("a VM A boot did not verify")
	}
	if b3.MRTD != b2.MRTD || b3.RTMRs != b2.RTMRs {
		t.Errorf("boot 3 measurements differ from boot 2's: %v vs %v", b3.RTMRs, b2.RTMRs)
	}
	if b1.MRTD != b2.MRTD || b1.RTMRs[0] != b2.RTMRs[0] || b1.RTMRs[2] != b2.RTMRs[2] || b1.RTMRs[1] == b2.RTMRs[1] {
		t.Errorf("boot 1 vs boot 2: want only RTMR1 to differ: %v vs %v", b1.RTMRs, b2.RTMRs)
	}
	if bv := byDir["e2e-gcp/b595-tdx-01"]; bv == nil || bv.MRTD != b1.MRTD || bv.RTMRs[0] == b1.RTMRs[0] {
		t.Errorf("VM B: want VM A's MRTD (same TD firmware) and another RTMR0 (another image)")
	}
}

// TestRealQuoteTampered: one byte changed in the signed TD quote body (MRTD, report_data) or in the quote signature
// is refused before any policy check.
func TestRealQuoteTampered(t *testing.T) {
	q := realQuotes(t)[0]
	const bodyOffset, mrtdOffset, sigOffset = 48, 48 + 136, 48 + 584 + 4
	for _, tc := range []struct {
		name string
		off  int
	}{
		{"MRTD", mrtdOffset},
		{"report_data", tdxtest.ReportDataOffset},
		{"TEE_TCB_SVN", bodyOffset},
		{"signature", sigOffset},
		{"signature, last byte", sigOffset + 63},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := bytes.Clone(q.quote)
			bad[tc.off] ^= 1
			rd := q.rd
			if tc.off == tdxtest.ReportDataOffset {
				rd = bytes.Clone(q.rd)
				rd[0] ^= 1 // expect the changed value, so only the signature can refuse it
			}
			_, err := realVerifier(t, q.at).Verify(bad, rd)
			mustFail(t, err, tc.name, "unable to verify message digest using quote's signature")
		})
	}
	t.Run("another binding", func(t *testing.T) {
		rd := bytes.Clone(q.rd)
		rd[63] ^= 1
		_, err := realVerifier(t, q.at).Verify(q.quote, rd)
		mustFail(t, err, "report_data", "report_data does not match")
	})
}

// TestRealCollateralExpires: the same quote is refused once the collateral is past its nextUpdate (the QE identity's,
// 2027-01-01T18:41:07Z), and accepted just before.
func TestRealCollateralExpires(t *testing.T) {
	q := realQuotes(t)[0]
	if _, err := realVerifier(t, collateralEnd.Add(-time.Minute)).Verify(q.quote, q.rd); err != nil {
		t.Fatalf("a minute before nextUpdate: %v", err)
	}
	_, err := realVerifier(t, collateralEnd.Add(time.Second)).Verify(q.quote, q.rd)
	mustFail(t, err, "expired collateral", "Intel collateral for FMSPC 00806f050000 is not current: qe_identity.nextUpdate was due 2027-01-01T18:41:07Z")
}

// TestRealQuotePadding: the quotes as recorded carry 3,061-3,065 bytes of zero padding after the signed data; they
// verify with it and without it (the v0.2.0 agent trims it). A non-zero byte in that region is refused, though no
// signature covers it, and so is padding beyond MaxQuoteSize.
func TestRealQuotePadding(t *testing.T) {
	for _, q := range realQuotes(t) {
		n, err := tdxcollector.QuoteLength(q.quote)
		if err != nil || len(q.quote) != 8000 || n >= len(q.quote) {
			t.Fatalf("%s: %d bytes, quote length %d, %v", q.dir, len(q.quote), n, err)
		}
		trimmed, _ := tdxcollector.TrimQuote(q.quote)
		if _, err := realVerifier(t, q.at).Verify(trimmed, q.rd); err != nil {
			t.Errorf("%s trimmed to %d bytes: %v", q.dir, len(trimmed), err)
		}
		for _, off := range []int{n, len(q.quote) - 1} {
			dirty := bytes.Clone(q.quote)
			dirty[off] = 0x80
			_, err := realVerifier(t, q.at).Verify(dirty, q.rd)
			mustFail(t, err, "non-zero padding", "bytes after the signed data are not zero padding")
		}
		over := append(bytes.Clone(trimmed), make([]byte, tdx.MaxQuoteSize-len(trimmed)+1)...)
		_, err = realVerifier(t, q.at).Verify(over, q.rd)
		mustFail(t, err, "padding beyond the limit", "TDX quote is")
	}
}
