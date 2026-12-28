package gpuattest

// The revocation check of the GPU half (ocsp.go, docs/DESIGN.md §14): with NVIDIA's real responses for the real
// captures (testdata/fixtures/ocsp), and with a synthetic responder for what NVIDIA's has not sent (a revoked card).

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/bttest"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvocsp"
)

// stapled is a real capture with NVIDIA's recorded responses for it, and the nonce its report was requested with.
func stapled(t *testing.T, name string) (nvgpu.Evidence, []byte) {
	t.Helper()
	ev, n := capture(t, name)
	resp, ocspNonce := fixtures.OCSP(t, name)
	if !bytes.Equal(ocspNonce, OCSPNonce(n)) {
		t.Fatalf("ocsp/%s was not asked with OCSPNonce(the capture's nonce)", name)
	}
	ev.OCSP = resp[0]
	return ev, n
}

// at returns the appraiser of the other tests with the clock at the time the responses were recorded.
func at(t *testing.T, mode OCSPMode) *Appraiser {
	t.Helper()
	a := appraiser(t, true)
	when := fixtures.GroupOf(t, "ocsp/se-c01").Time(t)
	a.Verifier.Clock = func() time.Time { return when }
	a.OCSP = mode
	return a
}

func twoBoards(t *testing.T) ([]nvgpu.Evidence, func(int) []byte) {
	t.Helper()
	se, n0 := stapled(t, "se-c01")
	mq, n1 := stapled(t, "maxq-c01")
	nonces := [][]byte{n0, n1}
	return []nvgpu.Evidence{se, mq}, func(i int) []byte { return nonces[i] }
}

func unstapled(evs []nvgpu.Evidence) []nvgpu.Evidence {
	out := slices.Clone(evs)
	for i := range out {
		out[i].OCSP = nil
	}
	return out
}

// The nonce of the OCSP requests is derived from the GPU nonce under its own domain string, so it is bound to the
// trust domain and the challenge, and neither value is sent to NVIDIA's responder.
func TestOCSPNonce(t *testing.T) {
	gpu := Nonce("example.org", bytes.Repeat([]byte{7}, 32))
	h := sha256.New()
	h.Write([]byte("spire-nvidia-gpu-attestor/v2/ocsp-nonce"))
	var l [8]byte
	binary.BigEndian.PutUint64(l[:], 32)
	h.Write(l[:])
	h.Write(gpu)
	got := OCSPNonce(gpu)
	if !bytes.Equal(got, h.Sum(nil)) || len(got) != nvocsp.NonceLen {
		t.Fatalf("OCSPNonce = %x", got)
	}
	if bytes.Equal(got, gpu) {
		t.Error("the OCSP nonce is the GPU nonce")
	}
	other := OCSPNonce(Nonce("other.example", bytes.Repeat([]byte{7}, 32)))
	if bytes.Equal(got, other) || bytes.Equal(got, OCSPNonce(Nonce("example.org", bytes.Repeat([]byte{8}, 32)))) {
		t.Error("the OCSP nonce does not change with the trust domain or the challenge")
	}
}

func TestParseOCSPMode(t *testing.T) {
	for in, want := range map[string]OCSPMode{"": OCSPOff, "off": OCSPOff, "accept": OCSPAccept, "require": OCSPRequire} {
		if got, err := ParseOCSPMode(in); err != nil || got != want {
			t.Errorf("%q: %v, %v", in, got, err)
		}
	}
	for _, in := range []string{"on", "true", "Require", "required", " off"} {
		if _, err := ParseOCSPMode(in); err == nil || !strings.Contains(err.Error(), `want "off" (default), "accept" or "require"`) {
			t.Errorf("%q: %v", in, err)
		}
	}
}

// NVIDIA's real responses for two real cards: checked in "accept" and "require", ignored in "off".
func TestOCSP_RealResponses(t *testing.T) {
	evs, nonces := twoBoards(t)
	for mode, checked := range map[OCSPMode]bool{OCSPOff: false, OCSPAccept: true, OCSPRequire: true} {
		r, err := at(t, mode).Appraise(evs, nonces)
		if err != nil {
			t.Fatalf("mode %d: %v", mode, err)
		}
		if slices.Contains(r.Selectors, OCSPSelector) != checked {
			t.Errorf("mode %d: selectors %v", mode, r.Selectors)
		}
		for i, g := range r.GPUs {
			if !checked {
				if g.OCSP != nil {
					t.Errorf("mode off: GPU %d has statuses", i)
				}
				continue
			}
			if len(g.OCSP) != 3 || g.OCSP[0].Serial != DeviceSelectorValue(g.Facts.DeviceID) || g.OCSP[0].Subject != "GB20X A01 GSP BROM" ||
				g.OCSP[1].Subject != "NVIDIA GB202 Provisioner ICA 00000" || g.OCSP[2].Subject != "NVIDIA GB20X Identity" {
				t.Errorf("mode %d: GPU %d statuses %+v", mode, i, g.OCSP)
			}
		}
		// the check adds one selector and changes no other
		plain, err := at(t, OCSPOff).Appraise(unstapled(evs), nonces)
		if err != nil {
			t.Fatal(err)
		}
		want := slices.Clone(plain.Selectors)
		if checked {
			want = append(want, OCSPSelector)
			slices.Sort(want)
		}
		if !slices.Equal(r.Selectors, want) {
			t.Errorf("mode %d: selectors %v, want %v", mode, r.Selectors, want)
		}
	}
}

func TestOCSP_Missing(t *testing.T) {
	evs, nonces := twoBoards(t)
	bare := unstapled(evs)
	if _, err := at(t, OCSPRequire).Appraise(bare, nonces); err == nil ||
		!strings.Contains(err.Error(), "GPU 0 (device 416CDBAC6F9CDB0C5A): the evidence carries no OCSP responses and gpu_ocsp = \"require\" requires them") {
		t.Errorf("require: %v", err)
	}
	for _, mode := range []OCSPMode{OCSPAccept, OCSPOff} {
		r, err := at(t, mode).Appraise(bare, nonces)
		if err != nil {
			t.Fatalf("mode %d: %v", mode, err)
		}
		if slices.Contains(r.Selectors, OCSPSelector) {
			t.Errorf("mode %d: a node that stapled nothing has %s", mode, OCSPSelector)
		}
	}
}

// Responses for some GPUs only: refused in both checking modes, whichever GPU lacks them.
func TestOCSP_AllOrNone(t *testing.T) {
	evs, nonces := twoBoards(t)
	for missing := range evs {
		part := slices.Clone(evs)
		part[missing].OCSP = nil
		if _, err := at(t, OCSPAccept).Appraise(part, nonces); err == nil || !strings.Contains(err.Error(), "OCSP responses for 1 of 2 GPUs: all or none") {
			t.Errorf("accept, GPU %d without: %v", missing, err)
		}
		if _, err := at(t, OCSPRequire).Appraise(part, nonces); err == nil || !strings.Contains(err.Error(), "requires them") {
			t.Errorf("require, GPU %d without: %v", missing, err)
		}
		if r, err := at(t, OCSPOff).Appraise(part, nonces); err != nil || slices.Contains(r.Selectors, OCSPSelector) {
			t.Errorf("off, GPU %d without: %v", missing, err)
		}
	}
}

func TestOCSP_Refused(t *testing.T) {
	evs, nonces := twoBoards(t)
	edit := func(f func(e []nvgpu.Evidence)) []nvgpu.Evidence {
		c := slices.Clone(evs)
		for i := range c {
			c[i].OCSP = slices.Clone(c[i].OCSP)
		}
		f(c)
		return c
	}
	// the same Server Edition card answered another challenge in e2e-v2/both-mb-02 (its GPU 1): responses fetched
	// for that attestation are fresh and good, for another nonce
	elsewhere, _ := fixtures.OCSP(t, "e2e-v2-both-mb-02")
	for name, tc := range map[string]struct {
		evs  []nvgpu.Evidence
		want string
	}{
		"the two cards' responses swapped": {edit(func(e []nvgpu.Evidence) { e[0].OCSP, e[1].OCSP = e[1].OCSP, e[0].OCSP }),
			"GPU 0 (device 416CDBAC6F9CDB0C5A): revocation check: OCSP response 0"},
		"responses of another attestation of the same card": {edit(func(e []nvgpu.Evidence) { e[0].OCSP = elsewhere[1] }),
			"nonce is not the one of this attestation"},
		"one response short": {edit(func(e []nvgpu.Evidence) { e[1].OCSP = e[1].OCSP[:2] }),
			"GPU 1 (device 4117BE24CEC7863AD4): revocation check: 2 OCSP responses for a chain that needs 3"},
		"the device's response twice": {edit(func(e []nvgpu.Evidence) { e[0].OCSP[1] = e[0].OCSP[0] }), "OCSP response 1"},
	} {
		for _, mode := range []OCSPMode{OCSPAccept, OCSPRequire} {
			if _, err := at(t, mode).Appraise(tc.evs, nonces); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s, mode %d: got %v, want %q", name, mode, err, tc.want)
			}
		}
	}
	// a day later the responses are stale; the GPU evidence itself would still verify
	late := at(t, OCSPRequire)
	when := late.Verifier.Clock().Add(24 * time.Hour)
	late.Verifier.Clock = func() time.Time { return when }
	if _, err := late.Appraise(evs, nonces); err == nil || !strings.Contains(err.Error(), "the response expired") {
		t.Errorf("a day later: %v", err)
	}
	late.OCSP = OCSPOff
	if _, err := late.Appraise(evs, nonces); err != nil {
		t.Errorf("a day later, no revocation check: %v", err)
	}
}

// ocspWorld is a synthetic card that reports the Server Edition capture's measurements, an appraiser that trusts
// only the synthetic root, and that root's responder.
type ocspWorld struct {
	a   *Appraiser
	ca  *bttest.CA
	dev *bttest.Device
	ev  nvgpu.Evidence
}

func newOCSPWorld(t *testing.T, mode OCSPMode) *ocspWorld {
	t.Helper()
	a, ca := synthetic(t)
	a.Verifier.Clock = btClock
	a.OCSP = mode
	d := ca.NewDevice(t, "0C5B0001")
	return &ocspWorld{a, ca, d, clone(t, d, "se-c01", nil)}
}

func (w *ocspWorld) chain(t *testing.T, ev nvgpu.Evidence) []nvocsp.Pair {
	t.Helper()
	c, err := w.a.Verifier.VerifiedChain(ev.CertChain)
	if err != nil {
		t.Fatal(err)
	}
	return nvocsp.Pairs(c)
}

// good staples what a correct responder answers for the evidence's chain.
func (w *ocspWorld) good(t *testing.T, ev nvgpu.Evidence) nvgpu.Evidence {
	t.Helper()
	ev.OCSP = nil
	for _, p := range w.chain(t, ev) {
		ev.OCSP = append(ev.OCSP, w.ca.GoodResponse(t, p.Cert, p.Issuer, OCSPNonce(btNonce), btClock()).DER(t))
	}
	return ev
}

func TestOCSP_Synthetic(t *testing.T) {
	w := newOCSPWorld(t, OCSPRequire)
	r, err := w.a.Appraise([]nvgpu.Evidence{w.good(t, w.ev)}, nonce)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(r.Selectors, OCSPSelector) || len(r.GPUs[0].OCSP) != 3 {
		t.Fatalf("selectors %v, statuses %+v", r.Selectors, r.GPUs[0].OCSP)
	}
	// asked with the GPU nonce itself instead of the derived nonce: refused
	ev := w.ev
	for _, p := range w.chain(t, ev) {
		ev.OCSP = append(ev.OCSP, w.ca.GoodResponse(t, p.Cert, p.Issuer, btNonce, btClock()).DER(t))
	}
	if _, err := w.a.Appraise([]nvgpu.Evidence{ev}, nonce); err == nil || !strings.Contains(err.Error(), "nonce is not the one of this attestation") {
		t.Errorf("responses carrying the GPU nonce: %v", err)
	}
}

// A revoked card is refused as revoked, in both checking modes, before its firmware is looked at.
func TestOCSP_RevokedCardRefused(t *testing.T) {
	for _, mode := range []OCSPMode{OCSPAccept, OCSPRequire} {
		w := newOCSPWorld(t, mode)
		revoke := func(ev nvgpu.Evidence, pair int, reason int) nvgpu.Evidence {
			ev = w.good(t, ev)
			p := w.chain(t, ev)[pair]
			r := w.ca.GoodResponse(t, p.Cert, p.Issuer, OCSPNonce(btNonce), btClock())
			r.Singles[0].Status, r.Singles[0].RevokedAt, r.Singles[0].Reason = bttest.OCSPRevoked, btClock().Add(-72*time.Hour), reason
			ev.OCSP = slices.Clone(ev.OCSP)
			ev.OCSP[pair] = r.DER(t)
			return ev
		}
		_, err := w.a.Appraise([]nvgpu.Evidence{revoke(w.ev, 0, 1)}, nonce)
		if !errors.Is(err, nvocsp.ErrRevoked) || !strings.Contains(err.Error(), "GPU 0 (device 0C5B0001): revocation check: OCSP response 0") ||
			!strings.Contains(err.Error(), "certificate revoked by NVIDIA on 2026-11-27T12:00:00Z (keyCompromise)") {
			t.Errorf("mode %d, revoked card: %v", mode, err)
		}
		// certificate hold is revoked: this verifier has no setting to let it through
		if _, err := w.a.Appraise([]nvgpu.Evidence{revoke(w.ev, 0, 6)}, nonce); !errors.Is(err, nvocsp.ErrRevoked) {
			t.Errorf("mode %d, certificate hold: %v", mode, err)
		}
		// a revoked intermediate CA
		if _, err := w.a.Appraise([]nvgpu.Evidence{revoke(w.ev, 1, 2)}, nonce); !errors.Is(err, nvocsp.ErrRevoked) ||
			!strings.Contains(err.Error(), "BATTLE-TEST Provisioner ICA") {
			t.Errorf("mode %d, revoked intermediate: %v", mode, err)
		}
		// a revoked card whose firmware no reference value covers: the reason given is the revocation
		unknown := clone(t, w.dev, "se-c01", func(r *bttest.Report) { r.SetBlock(t, 1, bytes.Repeat([]byte{0xEE}, 48)) })
		if _, err := w.a.Appraise([]nvgpu.Evidence{revoke(unknown, 0, 1)}, nonce); !errors.Is(err, nvocsp.ErrRevoked) {
			t.Errorf("mode %d, revoked card with other firmware: %v", mode, err)
		}
		// one revoked card among two refuses the node
		second := w.ca.NewDevice(t, "0C5B0002")
		two := []nvgpu.Evidence{w.good(t, w.ev), revoke(clone(t, second, "se-c01", nil), 0, 1)}
		if _, err := w.a.Appraise(two, nonce); !errors.Is(err, nvocsp.ErrRevoked) || !strings.Contains(err.Error(), "GPU 1 (device 0C5B0002)") {
			t.Errorf("mode %d, second card revoked: %v", mode, err)
		}
	}
}

// INFO (docs/DESIGN.md §14): with gpu_ocsp off the server does not look at stapled responses at all, so even one
// that says revoked changes nothing. The check exists only where the server turns it on.
func TestOCSP_INFO_OffLooksAtNothing(t *testing.T) {
	w := newOCSPWorld(t, OCSPOff)
	ev := w.good(t, w.ev)
	p := w.chain(t, ev)[0]
	r := w.ca.GoodResponse(t, p.Cert, p.Issuer, OCSPNonce(btNonce), btClock())
	r.Singles[0].Status, r.Singles[0].RevokedAt = bttest.OCSPRevoked, btClock()
	ev.OCSP[0] = r.DER(t)
	res, err := w.a.Appraise([]nvgpu.Evidence{ev}, nonce)
	if err != nil || slices.Contains(res.Selectors, OCSPSelector) || res.GPUs[0].OCSP != nil {
		t.Fatalf("off: %v, %v", res, err)
	}
	ev.OCSP = [][]byte{[]byte("not even DER")}
	if _, err := w.a.Appraise([]nvgpu.Evidence{ev}, nonce); err != nil {
		t.Fatalf("off, garbage stapled: %v", err)
	}
}

// service is the synthetic responder behind TLS, as the agent side reaches NVIDIA's.
func service(t *testing.T, w *ocspWorld) (*bttest.OCSPService, *httptest.Server) {
	t.Helper()
	svc := w.ca.NewOCSPService(t, btClock)
	srv := httptest.NewTLSServer(svc)
	t.Cleanup(srv.Close)
	return svc, srv
}

func (w *ocspWorld) stapler(srv *httptest.Server) *Stapler {
	return &Stapler{Client: srv.Client(), URL: srv.URL, Verifier: w.a.Verifier}
}

// The agent side: one request per certificate, the shared intermediates asked about once, and what is stapled is
// what a server with gpu_ocsp = "require" accepts.
func TestStapler(t *testing.T) {
	w := newOCSPWorld(t, OCSPRequire)
	svc, srv := service(t, w)
	gpus := []nvgpu.Evidence{w.ev, clone(t, w.ca.NewDevice(t, "0C5B0002"), "se-c01", nil), clone(t, w.ca.NewDevice(t, "0C5B0003"), "se-c01", nil)}
	if err := w.stapler(srv).Staple(context.Background(), btNonce, gpus); err != nil {
		t.Fatal(err)
	}
	for i, g := range gpus {
		if len(g.OCSP) != 3 {
			t.Fatalf("GPU %d: %d responses", i, len(g.OCSP))
		}
	}
	if !bytes.Equal(gpus[0].OCSP[1], gpus[2].OCSP[1]) || !bytes.Equal(gpus[0].OCSP[2], gpus[1].OCSP[2]) || bytes.Equal(gpus[0].OCSP[0], gpus[1].OCSP[0]) {
		t.Error("the GPUs do not share the intermediates' responses")
	}
	if got := svc.Requests(); got != 5 {
		t.Errorf("%d requests for three cards under the same two CAs, want 5 (3 device certificates + 2 CAs)", got)
	}
	r, err := w.a.Appraise(gpus, nonce)
	if err != nil {
		t.Fatalf("the stapled evidence is refused: %v", err)
	}
	if !slices.Contains(r.Selectors, OCSPSelector) || !slices.Contains(r.Selectors, "gpu:count:3") {
		t.Errorf("selectors %v", r.Selectors)
	}
}

func TestStaplerFails(t *testing.T) {
	w := newOCSPWorld(t, OCSPRequire)
	t.Run("a revoked card", func(t *testing.T) {
		svc, srv := service(t, w)
		second := w.ca.NewDevice(t, "0C5B0002")
		svc.Revoked[second.Brom.SerialNumber.String()] = true
		gpus := []nvgpu.Evidence{w.ev, clone(t, second, "se-c01", nil)}
		err := w.stapler(srv).Staple(context.Background(), btNonce, gpus)
		if !errors.Is(err, nvocsp.ErrRevoked) || !strings.Contains(err.Error(), "GPU 1: OCSP for \"BT GSP BROM\"") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("the responder is down", func(t *testing.T) {
		svc, srv := service(t, w)
		svc.Status = http.StatusServiceUnavailable
		err := w.stapler(srv).Staple(context.Background(), btNonce, []nvgpu.Evidence{w.ev})
		if err == nil || !strings.Contains(err.Error(), "the responder answered HTTP 503") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("the responder answers for another nonce", func(t *testing.T) {
		svc, srv := service(t, w)
		svc.Edit = func(r *bttest.OCSPResponse) {
			r.Extensions[0].Value = append([]byte{0x04, 0x20}, bytes.Repeat([]byte{9}, 32)...)
		}
		err := w.stapler(srv).Staple(context.Background(), btNonce, []nvgpu.Evidence{w.ev})
		if err == nil || !strings.Contains(err.Error(), "nonce is not the one of this attestation") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("the responder says tryLater", func(t *testing.T) {
		svc, srv := service(t, w)
		svc.Edit = func(r *bttest.OCSPResponse) { r.RespStatus = 3 }
		err := w.stapler(srv).Staple(context.Background(), btNonce, []nvgpu.Evidence{w.ev})
		if err == nil || !strings.Contains(err.Error(), "did not answer: tryLater") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("a chain that is not under the root: nothing is asked", func(t *testing.T) {
		svc, srv := service(t, w)
		real, _ := capture(t, "se-c01") // NVIDIA's chain; this stapler trusts the synthetic root only
		err := w.stapler(srv).Staple(context.Background(), btNonce, []nvgpu.Evidence{w.ev, real})
		if err == nil || !strings.Contains(err.Error(), "GPU 1: certificate chain to the NVIDIA root") {
			t.Fatalf("got %v", err)
		}
		if svc.Requests() != 3 {
			t.Errorf("%d requests, want the first card's 3", svc.Requests())
		}
	})
	t.Run("the time allowed runs out", func(t *testing.T) {
		slow := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
		}))
		t.Cleanup(slow.Close)
		s := w.stapler(slow)
		s.Timeout = 50 * time.Millisecond
		start := time.Now()
		err := s.Staple(context.Background(), btNonce, []nvgpu.Evidence{w.ev})
		if err == nil || !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 3*time.Second {
			t.Fatalf("got %v after %s", err, time.Since(start))
		}
	})
	t.Run("plain HTTP", func(t *testing.T) {
		plain := httptest.NewServer(w.ca.NewOCSPService(t, btClock))
		t.Cleanup(plain.Close)
		err := (&Stapler{Client: plain.Client(), URL: plain.URL, Verifier: w.a.Verifier}).Staple(context.Background(), btNonce, []nvgpu.Evidence{w.ev})
		if err == nil || !strings.Contains(err.Error(), "is not an https URL") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("no client", func(t *testing.T) {
		if err := (&Stapler{}).Staple(context.Background(), btNonce, nil); err == nil {
			t.Fatal("no error")
		}
		var s *Stapler
		if err := s.Staple(context.Background(), btNonce, nil); err == nil {
			t.Fatal("no error")
		}
	})
}
