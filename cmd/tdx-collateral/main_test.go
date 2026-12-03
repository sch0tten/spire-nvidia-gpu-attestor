package main

// Runs the CLI against go-tdx-guest's Intel-signed sample data (testing/testdata: tdx_prod_quote_SPR_E4.dat and the
// collateral served by testing.TestGetter, all from 2023). No network.

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tdxtesting "github.com/google/go-tdx-guest/testing"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/tdxtest"
)

func cli(t *testing.T, at time.Time, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(args, &out, &errOut, tdxtesting.TestGetter, func() time.Time { return at })
	return code, out.String(), errOut.String()
}

func TestCLI(t *testing.T) {
	dir := t.TempDir()
	quote := filepath.Join(dir, "quote.bin")
	if err := os.WriteFile(quote, tdxtest.IntelSampleQuote(t), 0o600); err != nil {
		t.Fatal(err)
	}
	col := filepath.Join(dir, "collateral.json")
	at := tdxtest.IntelSampleTime

	code, out, errOut := cli(t, at, "fetch", "-quote", quote, "-o", col)
	if code != 0 || !strings.Contains(out, "FMSPC 50806f000000 (platform CA), current until") {
		t.Fatalf("fetch: %d %q %q", code, out, errOut)
	}
	if code, out, _ := cli(t, at, "check", col); code != 0 || !strings.Contains(out, "current until") {
		t.Fatalf("check at sample time: %d %q", code, out)
	}
	code, out, errOut = cli(t, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), "check", col)
	if code != 1 || !strings.Contains(out, "NOT CURRENT since") || !strings.Contains(errOut, "no longer current") {
		t.Fatalf("check now: %d %q %q", code, out, errOut)
	}
	if code, _, errOut := cli(t, at, "check", col, col); code != 1 || !strings.Contains(errOut, "already loaded") {
		t.Fatalf("duplicate FMSPC: %d %q", code, errOut)
	}
	// The sample quote's platform reaches no TCB level of the sample TCB info (docs/DESIGN.md §12): signatures, chain,
	// CRLs and collateral pass, the TCB evaluation does not.
	code, _, errOut = cli(t, at, "verify", "-collateral", col, "-quote", quote, "-at", at.Format(time.RFC3339))
	if code != 1 || !strings.Contains(errOut, "no matching TCB level found") {
		t.Fatalf("verify: %d %q", code, errOut)
	}
	code, _, errOut = cli(t, at, "verify", "-collateral", col, "-quote", quote, "-report-data", strings.Repeat("00", 64),
		"-allow-status", "OutOfDate", "-at", at.Format(time.RFC3339))
	if code != 1 || !strings.Contains(errOut, "report_data does not match") {
		t.Fatalf("verify with a binding: %d %q", code, errOut)
	}

	// -allow-status follows the server's allowed_tcb_statuses rule (v0.2.0 review L3): Revoked and unknown names are refused
	for _, st := range []string{"Revoked", "UpToDat", "OutOfDate,revoked"} {
		code, _, errOut := cli(t, at, "verify", "-collateral", col, "-quote", quote, "-allow-status", st, "-at", at.Format(time.RFC3339))
		if code != 1 || !strings.Contains(errOut, "-allow-status:") {
			t.Errorf("-allow-status %s: %d %q", st, code, errOut)
		}
	}

	for name, args := range map[string][]string{
		"none":            nil,
		"unknown command": {"inspect"},
		"fetch no output": {"fetch", "-fmspc", "50806f000000"},
		"fetch both":      {"fetch", "-fmspc", "50806f000000", "-quote", quote, "-o", col},
		"check nothing":   {"check"},
		"verify no quote": {"verify", "-collateral", col},
	} {
		if code, _, errOut := cli(t, at, args...); code != 2 || !strings.Contains(errOut, "usage:") {
			t.Errorf("%s: %d %q", name, code, errOut)
		}
	}
	if code, _, errOut := cli(t, at, "fetch", "-fmspc", "5080", "-o", col); code != 1 || !strings.Contains(errOut, "12 hex digits") {
		t.Errorf("short FMSPC: %d %q", code, errOut)
	}
	if code, _, errOut := cli(t, at, "fetch", "-fmspc", "00a06f000000", "-o", filepath.Join(dir, "x.json")); code != 1 || !strings.Contains(errOut, "GET https://") {
		t.Errorf("unknown FMSPC: %d %q", code, errOut)
	}
}
