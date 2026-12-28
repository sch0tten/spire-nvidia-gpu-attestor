// Package agenttest holds the OCSP stapling test cases that the three agent plugins (internal/agent,
// internal/tdxagent, internal/gpuagent) share, so that each plugin is held to the same behaviour by the same code:
// the settings, the stapled evidence, and every way the stapling fails. Test code only: nothing links it into a
// plugin binary.
package agenttest

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/spiffe/spire-plugin-sdk/pluginsdk"
	"github.com/spiffe/spire-plugin-sdk/plugintest"
	agentv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/agent/nodeattestor/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/agentkit"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/bttest"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/gpuattest"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvocsp"
)

// TrustDomain is the trust domain the plugins are configured with.
const TrustDomain = "example.org"

// Plugin is what the three agent plugins have in common.
type Plugin interface {
	agentv1.NodeAttestorServer
	configv1.ConfigServer
	SetOCSPHooks(agentkit.Hooks)
}

// Suite describes one agent plugin to the shared cases.
type Suite struct {
	// New returns the plugin with a collector that hands out gpus (and, where the attestor has a CPU TEE, any CPU
	// evidence of the right shape).
	New func(gpus []nvgpu.Evidence) Plugin
	// GPUs decodes the plugin's evidence and returns its GPU entries.
	GPUs func(raw []byte) ([]nvgpu.Evidence, error)
}

var clock = func() time.Time { return time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC) }

// world is a synthetic device PKI with two cards and its OCSP responder behind TLS.
type world struct {
	ca   *bttest.CA
	devs []*bttest.Device
	gpus []nvgpu.Evidence
	v    *nvgpu.Verifier
	svc  *bttest.OCSPService
	srv  *httptest.Server
}

func newWorld(t *testing.T) *world {
	t.Helper()
	ca := bttest.NewCA(t)
	w := &world{ca: ca, v: &nvgpu.Verifier{Roots: ca.Pool(), Clock: clock}}
	for _, serial := range []string{"0A6E0001", "0A6E0002"} {
		d := ca.NewDevice(t, serial)
		w.devs = append(w.devs, d)
		// the agent verifies the chain before it asks about it; the report is the server's concern
		w.gpus = append(w.gpus, nvgpu.Evidence{Report: []byte("report of " + serial), CertChain: d.Chain(t, bytes.Repeat([]byte{1}, 48))})
	}
	w.svc = ca.NewOCSPService(t, clock)
	w.srv = httptest.NewTLSServer(w.svc)
	t.Cleanup(w.srv.Close)
	return w
}

func (w *world) hooks() agentkit.Hooks { return agentkit.Hooks{Client: w.srv.Client(), Verifier: w.v} }

func (w *world) hcl() string { return "gpu_ocsp = true\ngpu_ocsp_url = \"" + w.srv.URL + "\"\n" }

type clients struct {
	na  agentv1.NodeAttestorPluginClient
	cfg configv1.ConfigServiceClient
}

func serve(t *testing.T, p Plugin) clients {
	t.Helper()
	na := new(agentv1.NodeAttestorPluginClient)
	cfg := new(configv1.ConfigServiceClient)
	plugintest.ServeInBackground(t, plugintest.Config{
		PluginServer:   agentv1.NodeAttestorPluginServer(p),
		PluginClient:   na,
		ServiceServers: []pluginsdk.ServiceServer{configv1.ConfigServiceServer(p)},
		ServiceClients: []pluginsdk.ServiceClient{cfg},
	})
	return clients{*na, *cfg}
}

func (c clients) configure(hcl string) error {
	_, err := c.cfg.Configure(context.Background(), &configv1.ConfigureRequest{
		CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: TrustDomain}, HclConfiguration: hcl})
	return err
}

// attest sends the challenge and returns the agent's evidence or its error.
func (c clients) attest(t *testing.T, challenge []byte) ([]byte, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	stream, err := c.na.AidAttestation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); err != nil {
		return nil, err
	}
	if err := stream.Send(&agentv1.Challenge{Challenge: challenge}); err != nil {
		t.Fatal(err)
	}
	resp, err := stream.Recv()
	if err != nil {
		return nil, err
	}
	return resp.GetChallengeResponse(), nil
}

// Run runs the shared cases.
func Run(t *testing.T, s Suite) {
	t.Run("settings", func(t *testing.T) { settings(t, s) })
	t.Run("stapled evidence", func(t *testing.T) { stapledEvidence(t, s) })
	t.Run("off by default", func(t *testing.T) { offByDefault(t, s) })
	t.Run("failures", func(t *testing.T) { failures(t, s) })
	t.Run("reconfigured", func(t *testing.T) { reconfigured(t, s) })
}

func settings(t *testing.T, s Suite) {
	c := serve(t, s.New(nil))
	on := "gpu_ocsp = true\n"
	for _, tc := range []struct{ hcl, want string }{
		{"", ""},
		{on, ""},
		{"gpu_ocsp = false\n", ""},
		{on + "gpu_ocsp_url = \"https://ocsp.proxy.example.org/nvidia\"\n", ""},
		{on + "gpu_ocsp_url = \"https://example.org/?a=b\"\n", ""},
		{on + "gpu_ocsp_url = \"https://[::1]:8443/ocsp\"\n", ""},
		{"gpu_ocsp = \"true\"\n", `"gpu_ocsp": want true or false`},
		{"gpu_ocsp = 1\n", `"gpu_ocsp": want true or false`},
		{"gpu_ocsp = \"require\"\n", `"gpu_ocsp": want true or false`},
		{on + on, `"gpu_ocsp" is set more than once`},
		{"gpu_ocsp_url = \"https://ocsp.proxy.example.org\"\n", "gpu_ocsp_url is set but gpu_ocsp is not true"},
		{"gpu_ocsp = false\ngpu_ocsp_url = \"https://example.org\"\n", "gpu_ocsp_url is set but gpu_ocsp is not true"},
		{on + "gpu_ocsp_url = \"http://ocsp.example.org\"\n", `gpu_ocsp_url: OCSP responder URL "http://ocsp.example.org" is not an https URL`},
		{on + "gpu_ocsp_url = \"ocsp.example.org\"\n", "is not an https URL"},
		{on + "gpu_ocsp_url = \"https://\"\n", "is not an https URL"},
		{on + "gpu_ocsp_url = \"https://u:p@example.org/\"\n", "is not an https URL"},
		{on + "gpu_ocsp_url = \"https://example.org:x/ocsp\"\n", "is not an https URL"},
		{on + "gpu_ocsp_url = [\"https://example.org\"]\n", `"gpu_ocsp_url": want a string`},
		{on + "gpu_ocsp_timeout = \"5s\"\n", `unknown configuration key(s) "gpu_ocsp_timeout"`},
		{on + "GPU_OCSP_URL = \"https://example.org\"\n", "unknown configuration key(s)"},
	} {
		hcl, want := tc.hcl, tc.want
		err := c.configure(hcl)
		v, verr := c.cfg.Validate(context.Background(), &configv1.ValidateRequest{
			CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: TrustDomain}, HclConfiguration: hcl})
		if verr != nil {
			t.Fatalf("%q: Validate: %v", hcl, verr)
		}
		if want == "" {
			if err != nil || !v.Valid {
				t.Errorf("%q: Configure %v, Validate %+v", hcl, err, v)
			}
			continue
		}
		if status.Code(err) != codes.InvalidArgument || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: Configure %v, want InvalidArgument with %q", hcl, err, want)
		}
		if v.Valid || len(v.Notes) != 1 || !strings.Contains(v.Notes[0], want) {
			t.Errorf("%q: Validate %+v, want invalid with %q", hcl, v, want)
		}
	}
}

func stapledEvidence(t *testing.T, s Suite) {
	w := newWorld(t)
	p := s.New(w.gpus)
	p.SetOCSPHooks(w.hooks())
	c := serve(t, p)
	if err := c.configure(w.hcl()); err != nil {
		t.Fatal(err)
	}
	for round, challenge := range [][]byte{bytes.Repeat([]byte{0x42}, evidence.ChallengeSize), bytes.Repeat([]byte{0x43}, evidence.ChallengeSize)} {
		raw, err := c.attest(t, challenge)
		if err != nil {
			t.Fatal(err)
		}
		gpus, err := s.GPUs(raw)
		if err != nil {
			t.Fatalf("the agent's evidence does not decode: %v", err)
		}
		if len(gpus) != 2 {
			t.Fatalf("%d GPUs", len(gpus))
		}
		nonce := gpuattest.OCSPNonce(evidence.GPUNonce(TrustDomain, challenge))
		for i, g := range gpus {
			if !bytes.Equal(g.Report, w.gpus[i].Report) || !bytes.Equal(g.CertChain, w.gpus[i].CertChain) {
				t.Errorf("GPU %d: the stapling changed the report or the chain", i)
			}
			chain, err := w.v.VerifiedChain(g.CertChain)
			if err != nil {
				t.Fatal(err)
			}
			// what the agent stapled is what a server verifies: one good response per certificate between the leaf
			// and the root, carrying this attestation's nonce
			st, err := nvocsp.Verify(chain, g.OCSP, nonce, clock())
			if err != nil {
				t.Fatalf("GPU %d: %v", i, err)
			}
			if len(st) != 3 || st[0].Subject != "BT GSP BROM" {
				t.Errorf("GPU %d: statuses %+v", i, st)
			}
			// and not for another attestation
			other := gpuattest.OCSPNonce(evidence.GPUNonce("other.example", challenge))
			if _, err := nvocsp.Verify(chain, g.OCSP, other, clock()); err == nil {
				t.Errorf("GPU %d: the responses verify for another trust domain", i)
			}
		}
		// two device certificates and the two CAs above them, asked again at every attestation
		if got, want := w.svc.Requests(), 4*(round+1); got != want {
			t.Errorf("round %d: %d OCSP requests so far, want %d", round, got, want)
		}
	}
}

func offByDefault(t *testing.T, s Suite) {
	w := newWorld(t)
	for _, hcl := range []string{"", "gpu_ocsp = false\n"} {
		p := s.New(w.gpus)
		p.SetOCSPHooks(w.hooks())
		c := serve(t, p)
		if err := c.configure(hcl); err != nil {
			t.Fatal(err)
		}
		raw, err := c.attest(t, bytes.Repeat([]byte{0x42}, evidence.ChallengeSize))
		if err != nil {
			t.Fatal(err)
		}
		// byte for byte the evidence of an agent that knows nothing of OCSP: a v0.2.0 server reads it
		if bytes.Contains(raw, []byte("ocsp")) {
			t.Errorf("%q: the evidence names OCSP: %.200s", hcl, raw)
		}
		gpus, err := s.GPUs(raw)
		if err != nil || len(gpus) != 2 || gpus[0].OCSP != nil {
			t.Errorf("%q: %v %v", hcl, gpus, err)
		}
	}
	if n := w.svc.Requests(); n != 0 {
		t.Errorf("an agent without gpu_ocsp made %d requests", n)
	}
}

func failures(t *testing.T, s Suite) {
	challenge := bytes.Repeat([]byte{0x42}, evidence.ChallengeSize)
	for name, tc := range map[string]struct {
		spoil func(w *world)
		want  string
	}{
		"the responder is down": {func(w *world) { w.svc.Status = http.StatusServiceUnavailable },
			"OCSP responses for the GPU certificates: GPU 0: OCSP for \"BT GSP BROM\" (serial"},
		"the responder is unreachable": {func(w *world) { w.srv.Close() }, "OCSP responses for the GPU certificates: GPU 0: "},
		"the second card is revoked": {func(w *world) { w.svc.Revoked[w.devs[1].Brom.SerialNumber.String()] = true },
			"GPU 1: OCSP for \"BT GSP BROM\""},
		"an intermediate CA is revoked": {func(w *world) { w.svc.Revoked[w.ca.Prov.SerialNumber.String()] = true },
			"certificate revoked by NVIDIA"},
		"the responder answers for another nonce": {func(w *world) {
			w.svc.Edit = func(r *bttest.OCSPResponse) {
				r.Extensions[0].Value = append([]byte{0x04, 0x20}, bytes.Repeat([]byte{9}, 32)...)
			}
		}, "nonce is not the one of this attestation"},
		"the responder leaves the nonce out": {func(w *world) {
			w.svc.Edit = func(r *bttest.OCSPResponse) { r.Extensions = nil }
		}, "nonce"},
		"the responder says unknown": {func(w *world) {
			w.svc.Edit = func(r *bttest.OCSPResponse) { r.Singles[0].Status = bttest.OCSPUnknown }
		}, "status unknown"},
		"a chain that is not under the root": {func(w *world) {
			other := bttest.NewCA(t)
			w.gpus[1].CertChain = other.NewDevice(t, "0A6E00FF").Chain(t, bytes.Repeat([]byte{1}, 48))
		}, "OCSP responses for the GPU certificates: GPU 1: "},
		"a chain that is not PEM": {func(w *world) { w.gpus[0].CertChain = []byte("not a chain") },
			"OCSP responses for the GPU certificates: GPU 0: "},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			tc.spoil(w)
			p := s.New(w.gpus)
			p.SetOCSPHooks(w.hooks())
			c := serve(t, p)
			if err := c.configure(w.hcl()); err != nil {
				t.Fatal(err)
			}
			// the agent sends no evidence: an attestation that asked for the check does not go on without it
			raw, err := c.attest(t, challenge)
			if err == nil {
				t.Fatalf("the agent sent %d bytes of evidence", len(raw))
			}
			st := status.Convert(err)
			if st.Code() != codes.Internal || !strings.Contains(st.Message(), "collect evidence: ") || !strings.Contains(st.Message(), tc.want) {
				t.Errorf("got %v %q, want Internal with %q", st.Code(), st.Message(), tc.want)
			}
		})
	}
}

// A second Configure replaces the stapling settings: off stops the requests, another URL moves them.
func reconfigured(t *testing.T, s Suite) {
	w := newWorld(t)
	second := w.ca.NewOCSPService(t, clock)
	srv2 := httptest.NewTLSServer(second)
	t.Cleanup(srv2.Close)
	p := s.New(w.gpus)
	// one client that trusts both local servers
	client := w.srv.Client()
	tr, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("the test server's client has a %T transport", client.Transport)
	}
	pool := tr.TLSClientConfig.RootCAs.Clone()
	pool.AddCert(srv2.Certificate())
	tr.TLSClientConfig.RootCAs = pool
	p.SetOCSPHooks(agentkit.Hooks{Client: client, Verifier: w.v})
	c := serve(t, p)
	challenge := bytes.Repeat([]byte{0x42}, evidence.ChallengeSize)
	// step reconfigures, attests once and checks how many requests the second responder has seen; the first one is
	// asked by the first configuration only (two device certificates and two CAs: 4 requests).
	step := func(hcl string, wantSecond int) {
		t.Helper()
		if err := c.configure(hcl); err != nil {
			t.Fatal(err)
		}
		if _, err := c.attest(t, challenge); err != nil {
			t.Fatal(err)
		}
		if a, b := w.svc.Requests(), second.Requests(); a != 4 || b != wantSecond {
			t.Errorf("after %q: %d and %d requests, want 4 and %d", hcl, a, b, wantSecond)
		}
	}
	step(w.hcl(), 0)
	step("", 0)
	step("gpu_ocsp = true\ngpu_ocsp_url = \""+srv2.URL+"\"\n", 4)
	step("gpu_ocsp = false\n", 4)
}
