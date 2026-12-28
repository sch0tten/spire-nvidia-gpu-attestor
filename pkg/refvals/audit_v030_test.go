package refvals

// v0.3.0 audit (docs/REVIEWS.md), finding A6: `nvgpu-refvals fetch` followed redirects with Go's default policy: to any
// host, and from HTTPS to plain HTTP. The RIM's XML signature is not verified (docs/DESIGN.md §1), so the TLS channel
// to NVIDIA's host is all that authenticates a fetched RIM.

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAudit_A6_RIMClientRedirects(t *testing.T) {
	const id = "NV_GPU_DRIVER_TEST_1.0"
	elsewhere := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("from another host")) }))
	defer elsewhere.Close()
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("over plain HTTP")) }))
	defer plain.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/rim/"+id, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("the document")) })
	mux.HandleFunc("/moved/"+id, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/v1/rim/"+id, http.StatusFound) })
	mux.HandleFunc("/other-host/"+id, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, elsewhere.URL, http.StatusFound) })
	mux.HandleFunc("/downgrade/"+id, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, plain.URL, http.StatusFound) })
	mux.HandleFunc("/gone/"+id, func(w http.ResponseWriter, _ *http.Request) { http.NotFound(w, nil) })
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	c := RIMClient(10 * time.Second)
	c.Transport = srv.Client().Transport // trusts the test servers' certificate
	ctx := context.Background()

	for _, base := range []string{srv.URL + "/v1/rim", srv.URL + "/moved"} {
		if doc, err := FetchRIM(ctx, c, base, id); err != nil || string(doc) != "the document" {
			t.Errorf("%s: %q %v", base, doc, err)
		}
	}
	for _, base := range []string{srv.URL + "/other-host", srv.URL + "/downgrade"} {
		doc, err := FetchRIM(ctx, c, base, id)
		if err == nil {
			t.Errorf("%s: the redirect was followed: %q", base, doc)
		} else if !strings.Contains(err.Error(), "refusing a redirect") {
			t.Errorf("%s: %v", base, err)
		}
	}
	if _, err := FetchRIM(ctx, c, srv.URL+"/gone", id); !errors.Is(err, ErrRIMNotFound) {
		t.Errorf("not found: %v", err)
	}
	// Go's default policy, which the tool used, follows both.
	d := &http.Client{Transport: c.Transport}
	for _, base := range []string{srv.URL + "/other-host", srv.URL + "/downgrade"} {
		if _, err := FetchRIM(ctx, d, base, id); err != nil {
			t.Errorf("default client, %s: %v (the case can go if Go's default changed)", base, err)
		}
	}
}
