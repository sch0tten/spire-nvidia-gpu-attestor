package main

// v0.3.0 audit (docs/REVIEWS.md), finding A6: `fetch` used go-tdx-guest's default getter (http.DefaultClient: no
// timeout, any redirect; a body of any size; two minutes of retries for every failure). It uses its own now.

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/tdx"
)

func TestAudit_A6_PCSGetter(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("plain")) }))
	defer plain.Close()
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("TCB-Info-Issuer-Chain", "chain")
		_, _ = w.Write([]byte("body"))
	})
	mux.HandleFunc("/big", func(w http.ResponseWriter, _ *http.Request) {
		chunk := make([]byte, 1<<20)
		for i := 0; i <= tdx.MaxBundleSize>>20; i++ {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	})
	mux.HandleFunc("/missing", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no such FMSPC", http.StatusNotFound) })
	mux.HandleFunc("/downgrade", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, plain.URL, http.StatusFound) })
	mux.HandleFunc("/moved", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/ok", http.StatusFound) })
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	g := newPCSGetter(srv.Client())

	hdr, body, err := g.Get(srv.URL + "/ok")
	if err != nil || string(body) != "body" || len(hdr["Tcb-Info-Issuer-Chain"]) != 1 {
		t.Fatalf("plain fetch: %v %q %v", err, body, hdr)
	}
	if _, body, err := g.Get(srv.URL + "/moved"); err != nil || string(body) != "body" {
		t.Fatalf("an HTTPS redirect: %v %q", err, body)
	}
	for u, want := range map[string]string{
		plain.URL:              "is not an https URL",
		srv.URL + "/downgrade": "not HTTPS",
		srv.URL + "/big":       "response over",
		srv.URL + "/missing":   "HTTP 404",
	} {
		if _, _, err := g.Get(u); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v (want %q)", u, err, want)
		}
	}
	if g.c.Timeout != pcsTimeout {
		t.Errorf("timeout %s", g.c.Timeout)
	}
}
