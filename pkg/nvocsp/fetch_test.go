package nvocsp

// The agent side: Fetcher against a local responder for the synthetic PKI (internal/bttest.OCSPService) behind TLS.
// What is asked for, what is cached, and what the transport refuses. Stapling as the agents use it is tested in
// pkg/gpuattest (Stapler) and internal/agenttest.

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/asn1"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func fixedNow() time.Time { return now }

// fetcher returns a Fetcher for the TLS test server srv.
func fetcher(srv *httptest.Server) *Fetcher {
	c := NewClient(5 * time.Second)
	c.Transport = srv.Client().Transport
	return &Fetcher{Client: c, URL: srv.URL, Nonce: nonce, Now: fixedNow}
}

// One request per certificate between leaf and root; what comes back verifies as the server verifies it; an
// intermediate CA is asked about once per Fetcher, a device certificate once per device.
func TestFetch_ChainAndCache(t *testing.T) {
	w := newWorld(t)
	svc := w.ca.NewOCSPService(t, fixedNow)
	srv := httptest.NewTLSServer(svc)
	defer srv.Close()

	f := fetcher(srv)
	got, err := f.Chain(context.Background(), w.chain)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || svc.Requests() != 3 {
		t.Fatalf("%d responses from %d requests, want 3 from 3", len(got), svc.Requests())
	}
	if _, err := Verify(w.chain, got, nonce, now); err != nil {
		t.Fatalf("what the fetcher returned does not verify: %v", err)
	}

	// a second card of the same family: only its own certificate is new
	second := w.card(t, w.ca.NewDevice(t, "D1"))
	got2, err := f.Chain(context.Background(), second.chain)
	if err != nil {
		t.Fatal(err)
	}
	if svc.Requests() != 4 {
		t.Errorf("%d requests after the second card, want 4 (the two CAs were already asked about)", svc.Requests())
	}
	if !bytes.Equal(got[1], got2[1]) || !bytes.Equal(got[2], got2[2]) || bytes.Equal(got[0], got2[0]) {
		t.Error("the second card's responses: want the same two CA responses and its own device response")
	}
	if _, err := Verify(second.chain, got2, nonce, now); err != nil {
		t.Fatal(err)
	}

	// the same card again: nothing is asked
	if _, err := f.Chain(context.Background(), w.chain); err != nil || svc.Requests() != 4 {
		t.Errorf("the first card again: err %v, %d requests, want 4", err, svc.Requests())
	}
	// another Fetcher (another attestation) starts empty
	if _, err := fetcher(srv).Chain(context.Background(), w.chain); err != nil || svc.Requests() != 7 {
		t.Errorf("a new fetcher: err %v, %d requests, want 7", err, svc.Requests())
	}
}

// A response that does not verify is not cached and not returned: the fetch fails at the first such certificate
// and names it.
func TestFetch_StopsAtTheFirstBadAnswer(t *testing.T) {
	w := newWorld(t)
	svc := w.ca.NewOCSPService(t, fixedNow)
	svc.Revoked[w.chain[2].SerialNumber.String()] = true // the provisioner CA
	srv := httptest.NewTLSServer(svc)
	defer srv.Close()

	f := fetcher(srv)
	_, err := f.Chain(context.Background(), w.chain)
	if err == nil || !strings.Contains(err.Error(), "revoked by NVIDIA") || !strings.Contains(err.Error(), w.chain[2].Subject.CommonName) {
		t.Fatalf("err = %v, want the provisioner CA named as revoked", err)
	}
	if svc.Requests() != 2 {
		t.Errorf("%d requests, want 2 (the identity CA is not asked about after the failure)", svc.Requests())
	}
	// revocation lifted: the same Fetcher asks again about the certificate that failed, not about the one that passed
	delete(svc.Revoked, w.chain[2].SerialNumber.String())
	if _, err := f.Chain(context.Background(), w.chain); err != nil {
		t.Fatal(err)
	}
	if svc.Requests() != 4 {
		t.Errorf("%d requests, want 4", svc.Requests())
	}
}

// What the transport refuses, whatever the responder would have said.
func TestFetch_Transport(t *testing.T) {
	w := newWorld(t)
	svc := w.ca.NewOCSPService(t, fixedNow)
	good := httptest.NewTLSServer(svc)
	defer good.Close()
	plain := httptest.NewServer(svc)
	defer plain.Close()

	var hops atomic.Int32
	mux := http.NewServeMux()
	mux.Handle("/ocsp", svc)
	mux.HandleFunc("/307", func(rw http.ResponseWriter, r *http.Request) {
		http.Redirect(rw, r, "/ocsp", http.StatusTemporaryRedirect)
	})
	mux.HandleFunc("/302", func(rw http.ResponseWriter, r *http.Request) {
		http.Redirect(rw, r, "/ocsp", http.StatusFound)
	})
	mux.HandleFunc("/to-plain", func(rw http.ResponseWriter, r *http.Request) {
		http.Redirect(rw, r, plain.URL, http.StatusTemporaryRedirect)
	})
	// review V-note: the request names the device and carries the nonce; it is not sent on to another host, HTTPS or not
	mux.HandleFunc("/to-other-host", func(rw http.ResponseWriter, r *http.Request) {
		http.Redirect(rw, r, good.URL, http.StatusTemporaryRedirect)
	})
	mux.HandleFunc("/loop", func(rw http.ResponseWriter, r *http.Request) {
		hops.Add(1)
		http.Redirect(rw, r, "/loop", http.StatusTemporaryRedirect)
	})
	mux.HandleFunc("/big", func(rw http.ResponseWriter, r *http.Request) {
		_, _ = rw.Write(bytes.Repeat([]byte{0x30}, MaxResponseSize+1))
	})
	mux.HandleFunc("/exact", func(rw http.ResponseWriter, r *http.Request) {
		_, _ = rw.Write(bytes.Repeat([]byte{0x30}, MaxResponseSize))
	})
	mux.HandleFunc("/empty", func(rw http.ResponseWriter, r *http.Request) {})
	mux.HandleFunc("/html", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write([]byte("<html>maintenance</html>")) })
	release := make(chan struct{}) // closed when the test is over, so the slow handler does not hold the server open
	mux.HandleFunc("/slow", func(rw http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-time.After(30 * time.Second):
		}
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	defer close(release)

	cases := []struct {
		name, url, want string
	}{
		{"direct", srv.URL + "/ocsp", ""},
		{"a 307 over HTTPS keeps the POST and is followed", srv.URL + "/307", ""},
		{"a 302 turns the POST into a GET, which the responder refuses", srv.URL + "/302", "the responder answered HTTP 400"},
		{"a redirect to plain HTTP", srv.URL + "/to-plain", "not HTTPS"},
		{"a redirect to another HTTPS host", srv.URL + "/to-other-host", "to another host"},
		{"a redirect loop", srv.URL + "/loop", "stopped after 3 redirects"},
		{"an answer over the size bound", srv.URL + "/big", "over 4096 bytes"},
		{"an answer of exactly the size bound is read, and is no response", srv.URL + "/exact", "not an OCSP response"},
		{"an empty answer", srv.URL + "/empty", "response is 0 bytes"},
		{"a web page", srv.URL + "/html", "not an OCSP response"},
		{"not found", srv.URL + "/nothing-here", "the responder answered HTTP 404"},
		{"a plain HTTP responder", plain.URL, "is not an https URL"},
		{"no URL", "", "is not an https URL"},
		{"credentials in the URL", strings.Replace(srv.URL, "https://", "https://user:secret@", 1) + "/ocsp", "is not an https URL"},
		{"a URL without a host", "https:///ocsp", "is not an https URL"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			before := svc.Requests()
			f := fetcher(srv)
			f.URL = c.url
			got, err := f.Chain(context.Background(), w.chain)
			if c.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				if _, err := Verify(w.chain, got, nonce, now); err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
			if got != nil {
				t.Error("responses returned with an error")
			}
			if strings.Contains(c.want, "https URL") && svc.Requests() != before {
				t.Error("a request was sent to a URL that is not HTTPS")
			}
			if (strings.Contains(c.want, "another host") || strings.Contains(c.want, "not HTTPS")) && svc.Requests() != before {
				t.Error("the request was sent on to where the redirect pointed")
			}
			if strings.Contains(err.Error(), "secret") && !strings.Contains(c.name, "credentials") {
				t.Errorf("error text: %v", err)
			}
		})
	}
	if n := hops.Load(); n < 3 || n > 5 {
		t.Errorf("the redirect loop was followed %d times, want it stopped after 3 redirects", n)
	}

	t.Run("the client's timeout", func(t *testing.T) {
		f := fetcher(srv)
		f.Client.Timeout = 150 * time.Millisecond
		f.URL = srv.URL + "/slow"
		start := time.Now()
		_, err := f.Chain(context.Background(), w.chain)
		if err == nil || time.Since(start) > 3*time.Second {
			t.Fatalf("err = %v after %s, want a timeout", err, time.Since(start))
		}
	})
	t.Run("a cancelled context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		before := svc.Requests()
		f := fetcher(srv)
		f.URL = srv.URL + "/ocsp"
		if _, err := f.Chain(ctx, w.chain); err == nil || !strings.Contains(err.Error(), "context canceled") {
			t.Fatalf("err = %v, want context canceled", err)
		}
		if svc.Requests() != before {
			t.Error("the responder was asked under a cancelled context")
		}
	})
	t.Run("a server certificate the client does not trust", func(t *testing.T) {
		f := &Fetcher{Client: NewClient(5 * time.Second), URL: srv.URL + "/ocsp", Nonce: nonce, Now: fixedNow}
		before := svc.Requests()
		if _, err := f.Chain(context.Background(), w.chain); err == nil || !strings.Contains(err.Error(), "certificate") {
			t.Fatalf("err = %v, want a TLS certificate error", err)
		}
		if svc.Requests() != before {
			t.Error("a request reached a responder whose TLS certificate did not verify")
		}
	})
}

// What Chain refuses before it asks anything.
func TestFetch_Inputs(t *testing.T) {
	w := newWorld(t)
	svc := w.ca.NewOCSPService(t, fixedNow)
	srv := httptest.NewTLSServer(svc)
	defer srv.Close()

	long := []*x509.Certificate{w.chain[0]}
	for i := 0; i < MaxResponses+1; i++ {
		long = append(long, w.chain[1])
	}
	long = append(long, w.chain[4])
	noSerial := *w.chain[1]
	noSerial.SerialNumber = nil
	negative := *w.chain[1]
	negative.SerialNumber = big.NewInt(-5)

	cases := []struct {
		name  string
		chain []*x509.Certificate
		nonce []byte
		want  string
	}{
		{"no chain", nil, nonce, "a chain of 0 certificates"},
		{"leaf and root only", []*x509.Certificate{w.chain[0], w.chain[4]}, nonce, "a chain of 2 certificates"},
		{"more certificates than the bound", long, nonce, "a chain of 10 certificates: want 3-9"},
		{"a short nonce", w.chain, nonce[:16], "OCSP nonce is 16 bytes, want 32"},
		{"no nonce", w.chain, nil, "OCSP nonce is 0 bytes, want 32"},
		{"a long nonce", w.chain, append(bytes.Clone(nonce), 0), "OCSP nonce is 33 bytes, want 32"},
		{"a certificate without a serial", []*x509.Certificate{w.chain[0], &noSerial, w.chain[2], w.chain[3], w.chain[4]}, nonce, "has no usable serial number"},
		{"a negative serial", []*x509.Certificate{w.chain[0], &negative, w.chain[2], w.chain[3], w.chain[4]}, nonce, "has no usable serial number"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := fetcher(srv)
			f.Nonce = c.nonce
			if _, err := f.Chain(context.Background(), c.chain); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
		})
	}
	if svc.Requests() != 0 {
		t.Errorf("%d requests were sent for inputs that cannot be asked about", svc.Requests())
	}
}

// The request the fetcher sends is Request's bytes, as a POST of application/ocsp-request, and nothing else about
// the agent travels with it: no cookie, no authorization, no query string.
func TestFetch_RequestOnTheWire(t *testing.T) {
	w := newWorld(t)
	svc := w.ca.NewOCSPService(t, fixedNow)
	type seen struct {
		method, ctype, accept, query string
		body                         []byte
		headers                      http.Header
	}
	var reqs []seen
	srv := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		buf := new(bytes.Buffer)
		_, _ = buf.ReadFrom(r.Body)
		reqs = append(reqs, seen{r.Method, r.Header.Get("Content-Type"), r.Header.Get("Accept"), r.URL.RawQuery, buf.Bytes(), r.Header.Clone()})
		r.Body = http.NoBody
		r2 := r.Clone(r.Context())
		r2.Body = nopCloser{bytes.NewReader(buf.Bytes())}
		svc.ServeHTTP(rw, r2)
	}))
	defer srv.Close()

	if _, err := fetcher(srv).Chain(context.Background(), w.chain); err != nil {
		t.Fatal(err)
	}
	if len(reqs) != 3 {
		t.Fatalf("%d requests, want 3", len(reqs))
	}
	for i, p := range Pairs(w.chain) {
		want, err := Request(p.Cert, p.Issuer, nonce)
		if err != nil {
			t.Fatal(err)
		}
		r := reqs[i]
		if r.method != http.MethodPost || r.ctype != "application/ocsp-request" || r.accept != "application/ocsp-response" || r.query != "" {
			t.Errorf("request %d: %s %q accept %q query %q", i, r.method, r.ctype, r.accept, r.query)
		}
		if !bytes.Equal(r.body, want) {
			t.Errorf("request %d is not Request's encoding for %q", i, p.Cert.Subject.CommonName)
		}
		for _, h := range []string{"Cookie", "Authorization", "Referer", "X-Forwarded-For"} {
			if r.headers.Get(h) != "" {
				t.Errorf("request %d carries a %s header", i, h)
			}
		}
	}
}

type nopCloser struct{ *bytes.Reader }

func (nopCloser) Close() error { return nil }

// The reason names of RFC 5280 that a refusal prints; an unassigned code prints as its number.
func TestReasonNames(t *testing.T) {
	for code, want := range map[int]string{0: "unspecified", 1: "keyCompromise", 2: "cACompromise", 6: "certificateHold",
		8: "removeFromCRL", 10: "aACompromise", 7: "reason 7", 11: "reason 11", -1: "reason -1"} {
		if got := reason(asn1.Enumerated(code)); got != want {
			t.Errorf("reason(%d) = %q, want %q", code, got, want)
		}
	}
	for code, want := range map[int]string{1: "malformedRequest", 2: "internalError", 3: "tryLater", 5: "sigRequired", 6: "unauthorized", 4: "status 4", 9: "status 9"} {
		if got := responseStatus(asn1.Enumerated(code)); got != want {
			t.Errorf("responseStatus(%d) = %q, want %q", code, got, want)
		}
	}
}
