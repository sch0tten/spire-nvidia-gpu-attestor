package agentkit

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/bttest"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/gpuattest"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvocsp"
)

func TestCheck(t *testing.T) {
	for _, tc := range []struct {
		o    OCSP
		want string
	}{
		{OCSP{}, ""},
		{OCSP{Enabled: true}, ""},
		{OCSP{Enabled: true, URL: "https://ocsp.proxy.example.org/nvidia"}, ""},
		{OCSP{URL: "https://ocsp.proxy.example.org/nvidia"}, "gpu_ocsp_url is set but gpu_ocsp is not true"},
		{OCSP{Enabled: true, URL: "http://ocsp.ndis.nvidia.com/"}, `gpu_ocsp_url: OCSP responder URL "http://ocsp.ndis.nvidia.com/" is not an https URL`},
		{OCSP{Enabled: true, URL: "file:///etc/passwd"}, "is not an https URL"},
		{OCSP{Enabled: true, URL: "https://user@example.org/"}, "is not an https URL"},
		{OCSP{Enabled: true, URL: "HTTPS://example.org/"}, ""}, // url.Parse lowers the scheme
	} {
		err := tc.o.Check()
		if (tc.want == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: got %v, want %q", tc.o, err, tc.want)
		}
	}
}

// The plugins' stapler: none unless gpu_ocsp is on; NVIDIA's responder unless gpu_ocsp_url names another; a client
// that gives up on one exchange after RequestTimeout and does not leave HTTPS.
func TestStapler(t *testing.T) {
	if s := (OCSP{}).Stapler(Hooks{}); s != nil {
		t.Fatalf("a stapler with gpu_ocsp off: %+v", s)
	}
	s := OCSP{Enabled: true}.Stapler(Hooks{})
	if s == nil || s.URL != nvocsp.ResponderURL || s.Verifier != nil {
		t.Fatalf("default stapler %+v", s)
	}
	if nvocsp.ResponderURL != "https://ocsp.ndis.nvidia.com/" {
		t.Errorf("the responder is %s: docs/OPERATIONS.md names https://ocsp.ndis.nvidia.com/ for the egress rule", nvocsp.ResponderURL)
	}
	if s.Client == nil || s.Client.Timeout != RequestTimeout || RequestTimeout >= gpuattest.DefaultStapleTimeout {
		t.Errorf("default client timeout %v (one exchange %v, all exchanges %v)", s.Client.Timeout, RequestTimeout, gpuattest.DefaultStapleTimeout)
	}
	// the default client refuses a redirect to plain HTTP
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the client followed a redirect to plain HTTP")
	}))
	defer plain.Close()
	redirecting := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL, http.StatusTemporaryRedirect)
	}))
	defer redirecting.Close()
	tr, ok := redirecting.Client().Transport.(*http.Transport)
	if !ok {
		t.Fatal("test server transport")
	}
	s.Client.Transport = tr
	resp, err := s.Client.Post(redirecting.URL, "application/ocsp-request", strings.NewReader("x"))
	if err == nil {
		_ = resp.Body.Close()
		t.Error("a redirect to plain HTTP was followed")
	}

	v := &nvgpu.Verifier{}
	c := &http.Client{}
	s = OCSP{Enabled: true, URL: "https://ocsp.proxy.example.org/nvidia"}.Stapler(Hooks{Client: c, Verifier: v})
	if s.URL != "https://ocsp.proxy.example.org/nvidia" || s.Client != c || s.Verifier != v {
		t.Errorf("stapler with hooks %+v", s)
	}
}

func TestOptions(t *testing.T) {
	if o := Options(context.Background(), nil, hclog.NewNullLogger()); len(o) != 0 {
		t.Fatalf("%d options without a stapler", len(o))
	}
	clock := func() time.Time { return time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC) }
	ca := bttest.NewCA(t)
	svc := ca.NewOCSPService(t, clock)
	srv := httptest.NewTLSServer(svc)
	defer srv.Close()
	gpus := []nvgpu.Evidence{{Report: []byte("r"), CertChain: ca.NewDevice(t, "0A6E0001").Chain(t, bytes.Repeat([]byte{1}, 48))}}
	s := OCSP{Enabled: true, URL: srv.URL}.Stapler(Hooks{Client: srv.Client(), Verifier: &nvgpu.Verifier{Roots: ca.Pool(), Clock: clock}})

	var logged bytes.Buffer
	log := hclog.New(&hclog.LoggerOptions{Output: &logged, Level: hclog.Debug})
	challenge := bytes.Repeat([]byte{7}, evidence.ChallengeSize)
	ev, err := evidence.CollectGPUOnly(gpuCollector{gpus}, "example.org", challenge, Options(context.Background(), s, log)...)
	if err != nil {
		t.Fatal(err)
	}
	if len(ev.GPUs) != 1 || len(ev.GPUs[0].OCSP) != 3 {
		t.Fatalf("evidence %+v", ev)
	}
	// the one step that leaves the node is logged, with the responder and the counts and without any response
	line := logged.String()
	for _, want := range []string{"[DEBUG]", "OCSP responses stapled", "gpus=1", "responses=3", "responder=" + srv.URL, "elapsed="} {
		if !strings.Contains(line, want) {
			t.Errorf("log line %q lacks %q", line, want)
		}
	}
	// a cancelled attestation stops the stapling
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	logged.Reset()
	_, err = evidence.CollectGPUOnly(gpuCollector{gpus}, "example.org", challenge, Options(ctx, s, log)...)
	if err == nil || !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "OCSP responses for the GPU certificates: GPU 0: ") {
		t.Errorf("cancelled: %v", err)
	}
	if logged.Len() != 0 {
		t.Errorf("a failed stapling is logged as done: %q", logged.String())
	}
}

type gpuCollector struct{ gpus []nvgpu.Evidence }

func (c gpuCollector) GPUEvidence([]byte) ([]nvgpu.Evidence, error) { return c.gpus, nil }
