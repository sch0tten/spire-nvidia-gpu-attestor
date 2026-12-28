package main

import (
	"strings"
	"testing"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
)

// The recordings of the v0.3.0 live run (2026-12-28) carry the responses an agent stapled at attestation time, so
// verify reads them as recorded: nothing is stapled by the test. These are the checks the run made with this tool in
// the VM (lab results, phase ocspcli), repeated on the recorded bytes at the recorded time.
func TestVerify_LiveStapledEvidence(t *testing.T) {
	const device = "GPU 0, device 411BD76F072D8A0922"
	for _, rec := range []string{"e2e-gcp/c595-tdx-ocsp-01", "e2e-gcp/c595-gpu-ocsp-01"} {
		g := fixtures.GroupOf(t, rec)
		d := offline(t, g.Time(t))
		challenge := strings.TrimSpace(string(fixtures.Read(t, rec, "challenge.hex")))
		file := fixtures.Path(t, rec, "evidence.json")
		code, stdout, stderr := exec(d, "verify", "-challenge", challenge, "-trust-domain", "example.org", file)
		if code != 0 {
			t.Fatalf("%s: exit %d: %s", rec, code, stderr)
		}
		if !strings.Contains(stdout, device) || strings.Count(stdout, ": good, signed by") != 3 {
			t.Errorf("%s: want %q and three good statuses:\n%s", rec, device, stdout)
		}
		for _, responder := range []string{"NVIDIA OCSP Responder L3 GH100 ICA1 Identity", "NVIDIA OCSP Responder L2 GH100 Identity", "NVIDIA OCSP Responder L1-A 02"} {
			if !strings.Contains(stdout, responder) {
				t.Errorf("%s: no response signed by %q:\n%s", rec, responder, stdout)
			}
		}
		// another trust domain, and another attestation's challenge, derive another nonce
		if code, _, stderr := exec(d, "verify", "-challenge", challenge, "-trust-domain", "example.com", file); code != 1 ||
			!strings.Contains(stderr, "nonce is not the one of this attestation") {
			t.Errorf("%s, another trust domain: exit %d %q", rec, code, stderr)
		}
		other := strings.TrimSpace(string(fixtures.Read(t, strings.Replace(rec, "-ocsp-01", "-plain-01", 1), "challenge.hex")))
		if other == challenge {
			t.Fatalf("%s: the plain recording has the same challenge", rec)
		}
		if code, _, stderr := exec(d, "verify", "-challenge", other, "-trust-domain", "example.org", file); code != 1 ||
			!strings.Contains(stderr, "nonce is not the one of this attestation") {
			t.Errorf("%s, another attestation's challenge: exit %d %q", rec, code, stderr)
		}
		// two days later the responses have expired
		late := offline(t, g.Time(t).AddDate(0, 0, 2))
		if code, _, stderr := exec(late, "verify", "-challenge", challenge, "-trust-domain", "example.org", file); code != 1 ||
			!strings.Contains(stderr, "expired") {
			t.Errorf("%s, two days later: exit %d %q", rec, code, stderr)
		}
	}
	// the evidence the live servers refused: fresh evidence carrying an earlier attestation's responses
	for _, rec := range []string{"e2e-gcp/c595-tdx-ocsp-old-01", "e2e-gcp/c595-gpu-ocsp-old-01"} {
		d := offline(t, fixtures.GroupOf(t, rec).Time(t))
		challenge := strings.TrimSpace(string(fixtures.Read(t, rec, "challenge.hex")))
		if code, _, stderr := exec(d, "verify", "-challenge", challenge, "-trust-domain", "example.org", fixtures.Path(t, rec, "evidence.json")); code != 1 ||
			!strings.Contains(stderr, "nonce is not the one of this attestation") {
			t.Errorf("%s: exit %d %q", rec, code, stderr)
		}
	}
	// evidence without responses
	for _, rec := range []string{"e2e-gcp/c595-tdx-plain-01", "e2e-gcp/c595-gpu-plain-01"} {
		d := offline(t, fixtures.GroupOf(t, rec).Time(t))
		challenge := strings.TrimSpace(string(fixtures.Read(t, rec, "challenge.hex")))
		if code, _, stderr := exec(d, "verify", "-challenge", challenge, "-trust-domain", "example.org", fixtures.Path(t, rec, "evidence.json")); code != 1 ||
			!strings.Contains(stderr, "has no OCSP responses") {
			t.Errorf("%s: exit %d %q", rec, code, stderr)
		}
	}
}
