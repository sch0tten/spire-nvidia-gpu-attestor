package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/bttest"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/gpuattest"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvocsp"
)

// offline are the dependencies of a run that must not reach the network: verify, and every usage error.
func offline(t *testing.T, now time.Time) deps {
	t.Helper()
	v, err := nvgpu.NewVerifier()
	if err != nil {
		t.Fatal(err)
	}
	return deps{
		client: &http.Client{Transport: roundTripper(func(r *http.Request) (*http.Response, error) {
			t.Errorf("a request to %s was made", r.URL)
			return nil, http.ErrUseLastResponse
		})},
		verifier: v, url: nvocsp.ResponderURL, now: func() time.Time { return now }, random: strings.NewReader(""),
	}
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func exec(d deps, args ...string) (code int, stdout, stderr string) {
	var o, e bytes.Buffer
	code = run(args, &o, &e, d)
	return code, o.String(), e.String()
}

func TestUsage(t *testing.T) {
	d := offline(t, time.Now())
	chain := fixtures.Path(t, "gpu", "se-c01")
	h := strings.Repeat("ab", 32)
	for _, tc := range []struct {
		args []string
		code int
		want string // on stderr (stdout for code 0)
	}{
		{nil, 2, "usage:"},
		{[]string{"-version"}, 0, "nvgpu-ocsp "},
		{[]string{"help"}, 0, "nvgpu-ocsp verify [nonce flags] [-at TIME] INPUT [RESPONSE...]"},
		{[]string{"fetch", chain}, 2, `unknown command "fetch"`},
		{[]string{"check"}, 2, "usage:"},
		{[]string{"verify"}, 2, "usage:"},
		{[]string{"check", "-nope", chain}, 2, "flag provided but not defined"},
		{[]string{"check", "-at", "2026-12-28T02:00:00Z", chain}, 2, "-at belongs to verify"},
		{[]string{"check", "-url", "http://ocsp.ndis.nvidia.com/", chain}, 2, "is not an https URL"},
		{[]string{"check", "-o", t.TempDir(), chain, chain}, 2, "-o takes one INPUT"},
		{[]string{"check", "-nonce", "abcd", chain}, 2, "-nonce: want 32 bytes in hex (64 digits)"},
		{[]string{"check", "-nonce", h, "-gpu-nonce", h, chain}, 2, "give the nonce one way"},
		{[]string{"check", "-challenge", h, chain}, 2, "-challenge and -trust-domain go together"},
		{[]string{"check", "-trust-domain", "example.org", chain}, 2, "-challenge and -trust-domain go together"},
		{[]string{"check", "-challenge", "zz", "-trust-domain", "example.org", chain}, 2, "-challenge: want 32 bytes in hex"},
		{[]string{"check", "-challenge", h, "-trust-domain", "example.org", "-nonce", h, chain}, 2, "give the nonce one way"},
		{[]string{"verify", "-o", t.TempDir(), chain}, 2, "-o and -url belong to check"},
		{[]string{"verify", "-url", "https://example.org/", chain}, 2, "-o and -url belong to check"},
		{[]string{"verify", "-at", "yesterday", chain}, 2, "-at: want a time such as"},
		{[]string{"verify", "-gpu-nonce", "12", chain}, 2, "-gpu-nonce: want 32 bytes in hex"},
		{[]string{"verify", filepath.Join(chain, "attestation-cert-chain.bin")}, 2, "verify needs the nonce the responses were asked with"},
		{[]string{"verify", filepath.Join(t.TempDir(), "none")}, 1, "no such file"},
		{[]string{"check", filepath.Join(t.TempDir(), "none")}, 1, "no such file"},
		{[]string{"check", t.TempDir()}, 1, "attestation-cert-chain.bin"},
	} {
		code, stdout, stderr := exec(d, tc.args...)
		got := stderr
		if tc.code == 0 {
			got = stdout
		}
		if code != tc.code || !strings.Contains(got, tc.want) {
			t.Errorf("%v: exit %d, stdout %q, stderr %q; want exit %d with %q", tc.args, code, stdout, stderr, tc.code, tc.want)
		}
	}
}

func responseFiles(t *testing.T, group string, n int) []string {
	t.Helper()
	var out []string
	for _, f := range []string{"gpu0-0.ocsp", "gpu0-1.ocsp", "gpu0-2.ocsp"}[:n] {
		out = append(out, fixtures.Path(t, "ocsp", group, f))
	}
	return out
}

// verify with NVIDIA's real responses for a real card (testdata/fixtures/ocsp/se-c01), no network.
func TestVerify_RealResponses(t *testing.T) {
	at := fixtures.GroupOf(t, "ocsp/se-c01").Time(t)
	d := offline(t, at)
	capture := fixtures.Path(t, "gpu", "se-c01")
	files := responseFiles(t, "se-c01", 3)
	code, stdout, stderr := exec(d, append([]string{"verify", capture}, files...)...)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	for _, want := range []string{
		"at " + at.UTC().Format(time.RFC3339),
		"GPU 0, device 416CDBAC6F9CDB0C5A:",
		`GB20X A01 GSP BROM (serial 416CDBAC6F9CDB0C5A): good, signed by "NVIDIA OCSP Responder L3 GB202 ICA 00000"`,
		`NVIDIA GB202 Provisioner ICA 00000 (serial `,
		`NVIDIA GB20X Identity (serial `,
		`signed by "NVIDIA OCSP Responder L1-A 02"`,
		"valid until 2026-12-29T",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("output lacks %q:\n%s", want, stdout)
		}
	}
	// the same with the nonce given each other way
	_, gpuNonce := fixtures.OCSP(t, "se-c01")
	_, _, captureNonce := fixtures.GPU(t, "se-c01")
	pem := filepath.Join(capture, "attestation-cert-chain.bin")
	for _, args := range [][]string{
		{"verify", "-at", at.Format(time.RFC3339), "-nonce", hex.EncodeToString(gpuNonce), pem},
		{"verify", "-gpu-nonce", hex.EncodeToString(captureNonce), pem},
		{"verify", "-nonce", strings.ToUpper(hex.EncodeToString(gpuNonce)), capture},
	} {
		if code, _, stderr := exec(d, append(args, files...)...); code != 0 {
			t.Errorf("%v: exit %d: %s", args[:len(args)-1], code, stderr)
		}
	}

	h100 := fixtures.Path(t, "gpu", "h100-580-c01")
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"a day later": {append([]string{"verify", "-at", at.Add(24 * time.Hour).Format(time.RFC3339), capture}, files...),
			"GPU 0 (device 416CDBAC6F9CDB0C5A): OCSP response 0, for \"GB20X A01 GSP BROM\""},
		"before they were produced": {append([]string{"verify", "-at", "2026-12-01T00:00:00Z", capture}, files...), "from the future"},
		"another card's chain":      {append([]string{"verify", "-gpu-nonce", hex.EncodeToString(captureNonce), h100}, files...), "OCSP response 0"},
		"another nonce":             {append([]string{"verify", "-nonce", strings.Repeat("00", 32), capture}, files...), "nonce is not the one of this attestation"},
		"one response short":        {append([]string{"verify", capture}, files[:2]...), "2 OCSP responses for a chain that needs 3"},
		"the wrong order":           {[]string{"verify", capture, files[1], files[0], files[2]}, "OCSP response 0"},
		"no responses":              {[]string{"verify", capture}, "has no OCSP responses"},
		"a file that is no response": {[]string{"verify", capture, filepath.Join(capture, "nonce.hex"), files[1], files[2]},
			"not an OCSP response"},
		"a response file too large": {[]string{"verify", capture, filepath.Join(capture, "attestation-cert-chain.bin")}, "limit 4096"},
	} {
		code, stdout, stderr := exec(d, tc.args...)
		if code != 1 || !strings.Contains(stderr, tc.want) || strings.Contains(stdout, "good") {
			t.Errorf("%s: exit %d, stdout %q, stderr %q; want exit 1 with %q", name, code, stdout, stderr, tc.want)
		}
	}
	if code, _, stderr := exec(d, append([]string{"verify", capture}, append(files, files...)...)...); code != 1 && code != 2 || stderr == "" {
		t.Errorf("six response files: exit %d %q", code, stderr)
	}
}

// verify reads the responses stapled in an evidence file of any of the three attestors.
func TestVerify_StapledEvidence(t *testing.T) {
	for _, tc := range []struct {
		rec, ocsp string
		devices   []string
	}{
		{"e2e-v2/both-mb-02", "e2e-v2-both-mb-02", []string{"GPU 0, device 4117BE24CEC7863AD4", "GPU 1, device 416CDBAC6F9CDB0C5A"}},
		{"e2e-gcp/b595-tdx-01", "e2e-gcp-b595-tdx-01", []string{"GPU 0, device 41BEBB54D8CA146D3C"}},
		{"e2e-gcp/a580-gpu-01", "e2e-gcp-a580-gpu-01", []string{"GPU 0, device 41F9275522AB528809"}},
	} {
		at := fixtures.GroupOf(t, "ocsp/"+tc.ocsp).Time(t)
		d := offline(t, at)
		challenge := strings.TrimSpace(string(fixtures.Read(t, tc.rec, "challenge.hex")))
		bare := fixtures.Read(t, tc.rec, "evidence.json")
		file := filepath.Join(t.TempDir(), "evidence.json")
		if err := os.WriteFile(file, fixtures.StapleOCSP(t, bare, tc.ocsp), 0o600); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr := exec(d, "verify", "-challenge", challenge, "-trust-domain", "example.org", file)
		if code != 0 {
			t.Fatalf("%s: exit %d: %s", tc.rec, code, stderr)
		}
		for _, want := range tc.devices {
			if !strings.Contains(stdout, want) {
				t.Errorf("%s: output lacks %q:\n%s", tc.rec, want, stdout)
			}
		}
		if n := strings.Count(stdout, ": good, signed by"); n != 3*len(tc.devices) {
			t.Errorf("%s: %d good statuses, want %d", tc.rec, n, 3*len(tc.devices))
		}
		// another trust domain derives another nonce
		if code, _, stderr := exec(d, "verify", "-challenge", challenge, "-trust-domain", "example.com", file); code != 1 ||
			!strings.Contains(stderr, "nonce is not the one of this attestation") {
			t.Errorf("%s, another trust domain: exit %d %q", tc.rec, code, stderr)
		}
		// the recording as it is carries no responses
		if code, _, stderr := exec(d, "verify", "-challenge", challenge, "-trust-domain", "example.org", fixtures.Path(t, tc.rec, "evidence.json")); code != 1 ||
			!strings.Contains(stderr, "has no OCSP responses") {
			t.Errorf("%s, no stapled responses: exit %d %q", tc.rec, code, stderr)
		}
		// RESPONSE files go with one GPU
		if len(tc.devices) > 1 {
			if code, _, stderr := exec(d, append([]string{"verify", "-challenge", challenge, "-trust-domain", "example.org", file},
				responseFiles(t, tc.ocsp, 3)...)...); code != 2 || !strings.Contains(stderr, "holds 2 GPUs") {
				t.Errorf("%s, response files with two GPUs: exit %d %q", tc.rec, code, stderr)
			}
		}
	}
	// not evidence
	d := offline(t, time.Now())
	junk := filepath.Join(t.TempDir(), "junk.json")
	for content, want := range map[string]string{
		`{"gpus":[]}`:       "0 GPUs in the evidence",
		`{"gpus":"x"}`:      "cannot unmarshal",
		`{"version":2}`:     "0 GPUs in the evidence",
		"not a certificate": "certificate chain",
	} {
		if err := os.WriteFile(junk, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if code, _, stderr := exec(d, "verify", "-nonce", strings.Repeat("00", 32), junk); code != 1 || !strings.Contains(stderr, want) {
			t.Errorf("%q: exit %d %q, want %q", content, code, stderr, want)
		}
	}
}

// world is a synthetic device PKI, its responder behind TLS, and the tool's dependencies pointed at both.
type world struct {
	ca  *bttest.CA
	svc *bttest.OCSPService
	d   deps
	dir string
}

var clock = func() time.Time { return time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC) }

func newWorld(t *testing.T) *world {
	t.Helper()
	ca := bttest.NewCA(t)
	svc := ca.NewOCSPService(t, clock)
	srv := httptest.NewTLSServer(svc)
	t.Cleanup(srv.Close)
	return &world{ca, svc, deps{client: srv.Client(), verifier: &nvgpu.Verifier{Roots: ca.Pool(), Clock: clock}, url: srv.URL,
		now: clock, random: fill(0x5A)}, t.TempDir()}
}

// fill is a source of "random" bytes that are all the same.
type fill byte

func (f fill) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(f)
	}
	return len(p), nil
}

// chainFile writes a new card's chain as a PEM file and returns the path and the card.
func (w *world) chainFile(t *testing.T, serial string) (string, *bttest.Device) {
	t.Helper()
	d := w.ca.NewDevice(t, serial)
	path := filepath.Join(w.dir, serial+".pem")
	if err := os.WriteFile(path, d.Chain(t, bytes.Repeat([]byte{1}, 48)), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, d
}

func TestCheck(t *testing.T) {
	w := newWorld(t)
	good, _ := w.chainFile(t, "0C5B0001")
	code, stdout, stderr := exec(w.d, "check", good)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	// with no nonce given the tool draws one
	random := strings.Repeat("5a", 32)
	for _, want := range []string{
		good + " (OCSP nonce " + random + "):",
		"GPU 0, device 0C5B0001:",
		"BT GSP BROM (serial ",
		"BATTLE-TEST Provisioner ICA (serial ",
		"BATTLE-TEST GB20X Identity (serial ",
		"valid until 2026-12-29T12:00:00Z",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("output lacks %q:\n%s", want, stdout)
		}
	}
	if w.svc.Requests() != 3 || strings.Count(stdout, ": good, signed by") != 3 {
		t.Errorf("%d requests, output:\n%s", w.svc.Requests(), stdout)
	}
	// no entropy, no check
	w.d.random = strings.NewReader("")
	if code, _, stderr := exec(w.d, "check", good); code != 1 || !strings.Contains(stderr, "EOF") {
		t.Errorf("no entropy: exit %d %q", code, stderr)
	}
}

// check -o saves what verify accepts later, offline: the round trip an operator makes to keep a record.
func TestCheckSavesWhatVerifyAccepts(t *testing.T) {
	w := newWorld(t)
	good, _ := w.chainFile(t, "0C5B0001")
	out := filepath.Join(w.dir, "saved")
	gpuNonce := strings.Repeat("42", 32)
	if code, _, stderr := exec(w.d, "check", "-gpu-nonce", gpuNonce, "-o", out, good); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	saved, err := os.ReadFile(filepath.Join(out, "ocsp-nonce.hex"))
	if err != nil {
		t.Fatal(err)
	}
	if want := hex.EncodeToString(gpuattest.OCSPNonce(bytes.Repeat([]byte{0x42}, 32))) + "\n"; string(saved) != want {
		t.Errorf("ocsp-nonce.hex %q, want %q", saved, want)
	}
	files := []string{filepath.Join(out, "gpu0-0.ocsp"), filepath.Join(out, "gpu0-1.ocsp"), filepath.Join(out, "gpu0-2.ocsp")}
	for _, f := range files {
		fi, err := os.Stat(f)
		if err != nil || fi.Size() == 0 || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", f, fi, err)
		}
	}
	// offline from here: a client that fails the test if it is used
	off := w.d
	off.client = offline(t, clock()).client
	if code, stdout, stderr := exec(off, append([]string{"verify", "-gpu-nonce", gpuNonce, good}, files...)...); code != 0 ||
		strings.Count(stdout, ": good, signed by") != 3 {
		t.Errorf("verify of the saved responses: exit %d %q\n%s", code, stderr, stdout)
	}
	if code, _, stderr := exec(off, append([]string{"verify", "-nonce", strings.TrimSpace(string(saved)), "-at", "2026-12-29T12:00:00Z", good}, files...)...); code != 1 ||
		!strings.Contains(stderr, "the response expired") {
		t.Errorf("verify at the nextUpdate: exit %d %q", code, stderr)
	}
}

// A capture directory's nonce.hex is the GPU nonce; an evidence file's GPUs are all checked.
func TestCheckInputs(t *testing.T) {
	w := newWorld(t)
	pem1, _ := w.chainFile(t, "0C5B0001")
	pem2, _ := w.chainFile(t, "0C5B0002")
	chain1, _ := os.ReadFile(pem1)
	chain2, _ := os.ReadFile(pem2)

	capture := filepath.Join(w.dir, "capture")
	if err := os.Mkdir(capture, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(capture, "attestation-cert-chain.bin"), chain1, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(capture, "nonce.hex"), []byte(strings.Repeat("42", 32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	derived := hex.EncodeToString(gpuattest.OCSPNonce(bytes.Repeat([]byte{0x42}, 32)))
	if code, stdout, stderr := exec(w.d, "check", capture); code != 0 || !strings.Contains(stdout, "(OCSP nonce "+derived+")") {
		t.Errorf("capture directory: exit %d %q\n%s", code, stderr, stdout)
	}
	if err := os.WriteFile(filepath.Join(capture, "nonce.hex"), []byte("4242\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := exec(w.d, "check", capture); code != 2 || !strings.Contains(stderr, "nonce.hex: want 32 bytes in hex") {
		t.Errorf("capture directory with a short nonce: exit %d %q", code, stderr)
	}

	ev := []byte(`{"version":1,"gpus":[{"report":"cg==","cert_chain":"` + b64(chain1) + `"},{"report":"cg==","cert_chain":"` + b64(chain2) + `"}]}`)
	file := filepath.Join(w.dir, "evidence.json")
	if err := os.WriteFile(file, ev, 0o600); err != nil {
		t.Fatal(err)
	}
	before := w.svc.Requests()
	code, stdout, stderr := exec(w.d, "check", "-challenge", strings.Repeat("07", 32), "-trust-domain", "example.org", file)
	if code != 0 || !strings.Contains(stdout, "GPU 0, device 0C5B0001:") || !strings.Contains(stdout, "GPU 1, device 0C5B0002:") {
		t.Errorf("evidence file: exit %d %q\n%s", code, stderr, stdout)
	}
	// the two cards share their CAs: asked about once per input
	if got := w.svc.Requests() - before; got != 4 {
		t.Errorf("%d requests for two cards under the same CAs, want 4", got)
	}
}

func TestCheckFails(t *testing.T) {
	w := newWorld(t)
	good, _ := w.chainFile(t, "0C5B0001")
	bad, dev := w.chainFile(t, "0C5B0002")
	w.svc.Revoked[dev.Brom.SerialNumber.String()] = true

	// a revoked card fails the run; the other inputs are still checked and reported
	out := filepath.Join(w.dir, "saved")
	code, stdout, stderr := exec(w.d, "check", bad, good)
	if code != 1 || !strings.Contains(stderr, "1 GPU(s) failed the revocation check") ||
		!strings.Contains(stdout, "GPU 0, device 0C5B0002: FAILED: ") || !strings.Contains(stdout, "certificate revoked by NVIDIA on") ||
		!strings.Contains(stdout, "GPU 0, device 0C5B0001:\n") || strings.Count(stdout, ": good, signed by") != 3 {
		t.Errorf("exit %d %q\n%s", code, stderr, stdout)
	}
	// nothing is saved as a record of a failed check
	if code, stdout, _ := exec(w.d, "check", "-o", out, bad); code != 1 || !strings.Contains(stdout, "certificate revoked by NVIDIA on") {
		t.Errorf("revoked with -o: exit %d\n%s", code, stdout)
	}
	if _, err := os.Stat(filepath.Join(out, "ocsp-nonce.hex")); err == nil {
		t.Error("a failed check left an ocsp-nonce.hex")
	}

	// NVIDIA's real chain is not under this world's root: refused before anything is asked
	before := w.svc.Requests()
	code, _, stderr = exec(w.d, "check", fixtures.Path(t, "gpu", "se-c01"))
	if code != 1 || !strings.Contains(stderr, "GPU 0: certificate chain to the NVIDIA root") || w.svc.Requests() != before {
		t.Errorf("foreign chain: exit %d %q, %d requests", code, stderr, w.svc.Requests()-before)
	}

	w.svc.Status = http.StatusBadGateway
	code, stdout, stderr = exec(w.d, "check", good)
	if code != 1 || !strings.Contains(stdout, "FAILED: ") || !strings.Contains(stdout, "the responder answered HTTP 502") {
		t.Errorf("responder down: exit %d %q\n%s", code, stderr, stdout)
	}
	w.svc.Status = 0

	// another responder address, not reachable
	code, stdout, _ = exec(w.d, "check", "-url", "https://127.0.0.1:1/", good)
	if code != 1 || !strings.Contains(stdout, "FAILED: ") {
		t.Errorf("unreachable responder: exit %d\n%s", code, stdout)
	}
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
