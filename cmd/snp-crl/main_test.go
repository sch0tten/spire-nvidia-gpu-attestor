package main

// Runs the CLI against a local TLS server that serves AMD's real lists (testdata/fixtures/amd-crl). No network.

import (
	"bytes"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
)

var (
	fetched = time.Date(2026, 12, 28, 1, 46, 16, 0, time.UTC)
	expired = time.Date(2027, 1, 9, 1, 0, 0, 0, time.UTC)
)

// kds serves the fixture lists at AMD's paths, and a few things AMD does not.
func kds(t *testing.T) *httptest.Server {
	t.Helper()
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("plain")) }))
	t.Cleanup(plain.Close)
	mux := http.NewServeMux()
	for _, line := range []string{"Genoa", "Milan", "Turin"} {
		body := fixtures.Read(t, "amd-crl", strings.ToLower(line)+".crl")
		mux.HandleFunc("/vcek/v1/"+line+"/crl", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) })
	}
	mux.HandleFunc("/tampered", func(w http.ResponseWriter, _ *http.Request) {
		b := bytes.Clone(fixtures.Read(t, "amd-crl", "genoa.crl"))
		b[len(b)-1] ^= 1
		_, _ = w.Write(b)
	})
	mux.HandleFunc("/other-line", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(fixtures.Read(t, "amd-crl", "milan.crl")) })
	mux.HandleFunc("/big", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(make([]byte, 2<<20)) })
	mux.HandleFunc("/downgrade", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, plain.URL, http.StatusFound) })
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func cli(t *testing.T, srv *httptest.Server, path string, at time.Time, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	crlURL := func(ask *x509.Certificate) (string, error) {
		if path != "" {
			return srv.URL + path, nil
		}
		// AMD's own path for the product line, on the test server
		dp := ask.CRLDistributionPoints[0]
		return srv.URL + dp[len("https://kdsintf.amd.com"):], nil
	}
	code := run(args, &out, &errOut, newKDSClient(srv.Client()), crlURL, func() time.Time { return at })
	return code, out.String(), errOut.String()
}

func TestCLI(t *testing.T) {
	srv := kds(t)
	dir := t.TempDir()
	for product, want := range map[string]string{
		"genoa":   "ARK-Genoa, issued 2026-11-24T03:56:04Z, current until 2027-01-09T01:00:00Z, 1 revoked certificate(s); SEV-Genoa (serial 0x20002) is not listed",
		"siena":   "ARK-Genoa, issued 2026-11-24T03:56:04Z",
		"bergamo": "ARK-Genoa, issued 2026-11-24T03:56:04Z",
		"milan":   "ARK-Milan, issued 2026-11-24T04:01:38Z, current until 2027-01-09T01:00:00Z, 0 revoked certificate(s); SEV-Milan (serial 0x10001) is not listed",
		"turin":   "ARK-Turin, issued 2026-11-24T04:04:25Z, current until 2027-01-09T01:00:00Z, 0 revoked certificate(s); SEV-Turin (serial 0x30001) is not listed",
	} {
		out := filepath.Join(dir, product+".crl")
		code, stdout, stderr := cli(t, srv, "", fetched, "fetch", "-product", product, "-o", out)
		if code != 0 || !strings.Contains(stdout, out+": "+want) {
			t.Fatalf("fetch %s: %d %q %q", product, code, stdout, stderr)
		}
		if st, err := os.Stat(out); err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", out, st, err)
		}
		if code, stdout, _ := cli(t, srv, "", fetched, "check", "-product", product, out); code != 0 || !strings.Contains(stdout, want) {
			t.Errorf("check %s: %d %q", product, code, stdout)
		}
	}
	genoa, milan := filepath.Join(dir, "genoa.crl"), filepath.Join(dir, "milan.crl")

	// Past nextUpdate the file is reported, and the exit code says so.
	code, stdout, stderr := cli(t, srv, "", expired, "check", "-product", "genoa", genoa)
	if code != 1 || !strings.Contains(stdout, "NOT CURRENT at 2027-01-09T01:00:00Z, window ends 2027-01-09T01:00:00Z") ||
		!strings.Contains(stderr, "1 file(s) do not pass") {
		t.Errorf("check after nextUpdate: %d %q %q", code, stdout, stderr)
	}
	// A list of another product line is not this line's list.
	if code, _, stderr := cli(t, srv, "", fetched, "check", "-product", "genoa", milan); code != 1 || !strings.Contains(stderr, "is not the ARK") {
		t.Errorf("Milan's list as Genoa's: %d %q", code, stderr)
	}
	if code, _, stderr := cli(t, srv, "", fetched, "check", "-product", "genoa", filepath.Join(dir, "none.crl")); code != 1 || stderr == "" {
		t.Errorf("missing file: %d %q", code, stderr)
	}
}

// What AMD's service is not trusted for: the file is written only when the ARK's signature over it verifies.
func TestFetchWritesNothingItCannotVerify(t *testing.T) {
	srv := kds(t)
	for path, want := range map[string]string{
		"/tampered":   "fetched CRL does not check",
		"/other-line": "is not the ARK",
		"/big":        "response over",
		"/missing":    "HTTP 404",
		"/downgrade":  "not HTTPS",
	} {
		out := filepath.Join(t.TempDir(), "out.crl")
		code, _, stderr := cli(t, srv, path, fetched, "fetch", "-product", "genoa", "-o", out)
		if code != 1 || !strings.Contains(stderr, want) {
			t.Errorf("%s: %d %q (want %q)", path, code, stderr, want)
		}
		if _, err := os.Stat(out); err == nil {
			t.Errorf("%s: a file was written", path)
		}
	}
	// A list AMD has let expire is not written either.
	out := filepath.Join(t.TempDir(), "out.crl")
	if code, _, stderr := cli(t, srv, "", expired, "fetch", "-product", "genoa", "-o", out); code != 1 || !strings.Contains(stderr, "is not current") {
		t.Errorf("expired list: %d %q", code, stderr)
	}
}

func TestUsage(t *testing.T) {
	srv := kds(t)
	for _, args := range [][]string{
		nil, {"nonsense"}, {"fetch"}, {"fetch", "-product", "genoa"}, {"fetch", "-o", "x"}, {"fetch", "-product", "genoa", "-o", "x", "extra"},
		{"check"}, {"check", "-product", "genoa"}, {"check", "x"}, {"fetch", "-nonsense"},
	} {
		if code, _, stderr := cli(t, srv, "", fetched, args...); code != 2 || !strings.Contains(stderr, "usage: snp-crl fetch") {
			t.Errorf("%v: %d %q", args, code, stderr)
		}
	}
	if code, _, stderr := cli(t, srv, "", fetched, "fetch", "-product", "epyc", "-o", filepath.Join(t.TempDir(), "x")); code != 1 || !strings.Contains(stderr, "unknown AMD product") {
		t.Errorf("unknown product: %d %q", code, stderr)
	}
}
