package crosscheck

// The revocation check (gpu_ocsp, docs/DESIGN.md §14) on the three node attestors, with recorded live attestations
// and NVIDIA's real OCSP responses for them (testdata/fixtures/ocsp, fetched for the recorded challenges): the same
// setting gives the same result on nvidia_gpu_snp, nvidia_gpu_tdx and nvidia_gpu. No network: a local server replays
// the recorded responses where an agent asks for them.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spiffe/spire-plugin-sdk/pluginsdk"
	"github.com/spiffe/spire-plugin-sdk/plugintest"
	agentv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/agent/nodeattestor/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/agent"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/agentkit"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/gpuagent"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/tdxagent"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/testrefs"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/gpuattest"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvocsp"
)

// ocspCase is one attestor with a recorded attestation and the responses recorded for it.
type ocspCase struct {
	name   string
	new    func() serverPlugin
	hcl    string
	hello  []byte
	rec    recording
	ocsp   string // fixture group ocsp/<ocsp>
	at     time.Time
	gpus   int
	device string // GPU 0
}

func ocspCases(t *testing.T) []ocspCase {
	t.Helper()
	f2 := mustJSON(t, evidence.Hello{Version: evidence.Version})
	g1 := mustJSON(t, evidence.GPUOnlyHello{Version: evidence.GPUOnlyVersion, TEE: evidence.TEENone})
	cases := []ocspCase{
		{name: "nvidia_gpu_snp", new: newSNP, hcl: snpHCL(t, testrefs.VendorFile(t), testrefs.OwnerFullFile(t)), hello: f2,
			rec: record(t, "e2e-v2/both-mb-02"), ocsp: "e2e-v2-both-mb-02", gpus: 2, device: "4117BE24CEC7863AD4"},
		{name: "nvidia_gpu_tdx", new: newTDX, hcl: tdxHCL(t, testrefs.HopperFile(t)), hello: f2,
			rec: record(t, "e2e-gcp/b595-tdx-01"), ocsp: "e2e-gcp-b595-tdx-01", gpus: 1, device: "41BEBB54D8CA146D3C"},
		{name: "nvidia_gpu", new: newGPU, hcl: gpuHCL(testrefs.HopperFile(t)), hello: g1,
			rec: record(t, "e2e-gcp/a580-gpu-01"), ocsp: "e2e-gcp-a580-gpu-01", gpus: 1, device: "41F9275522AB528809"},
	}
	for i := range cases {
		cases[i].at = fixtures.GroupOf(t, "ocsp/"+cases[i].ocsp).Time(t)
	}
	return cases
}

func (c ocspCase) stapled(t *testing.T) []byte { return fixtures.StapleOCSP(t, c.rec.raw, c.ocsp) }

// attestAt replays the recording's challenge at a server with the given gpu_ocsp ("" leaves the key out).
func (c ocspCase) attestAt(t *testing.T, mode string, at time.Time, raw []byte) ([]string, string, error) {
	t.Helper()
	hcl := c.hcl
	if mode != "" {
		hcl += "gpu_ocsp = \"" + mode + "\"\n"
	}
	a, err := start(t, c.new(), c.rec.challenge, at, hcl).attest(t, c.hello, func([]byte) []byte { return raw })
	if err != nil {
		return nil, "", err
	}
	return a.SelectorValues, a.SpiffeId, nil
}

func refusedWith(t *testing.T, err error, want string) {
	t.Helper()
	st := status.Convert(err)
	if st.Code() != codes.PermissionDenied || !strings.Contains(st.Message(), want) {
		t.Errorf("got %v %q, want PermissionDenied with %q", st.Code(), st.Message(), want)
	}
}

// The matrix of the server's setting and what the agent stapled, the same on the three attestors.
func TestOCSP_SettingMatrix(t *testing.T) {
	for _, c := range ocspCases(t) {
		t.Run(c.name, func(t *testing.T) {
			bare, stapled := c.rec.raw, c.stapled(t)
			base, baseID, err := c.attestAt(t, "", c.at, bare)
			if err != nil {
				t.Fatalf("the recording does not replay at the responses' time: %v", err)
			}
			if slices.Contains(base, gpuattest.OCSPSelector) {
				t.Fatalf("a server without gpu_ocsp emits %s", gpuattest.OCSPSelector)
			}
			checked := append(slices.Clone(base), gpuattest.OCSPSelector)
			slices.Sort(checked)
			for _, tc := range []struct {
				mode string
				raw  []byte
				want []string // nil: refused
				why  string
			}{
				{"require", stapled, checked, ""},
				{"accept", stapled, checked, ""},
				{"off", stapled, base, ""},
				{"", stapled, base, ""},
				{"accept", bare, base, ""},
				{"off", bare, base, ""},
				{"require", bare, nil, "GPU 0 (device " + c.device + "): the evidence carries no OCSP responses and gpu_ocsp = \"require\" requires them"},
			} {
				sels, id, err := c.attestAt(t, tc.mode, c.at, tc.raw)
				name := "gpu_ocsp " + tc.mode + ", stapled " + map[bool]string{true: "yes", false: "no"}[bytes.Equal(tc.raw, stapled)]
				if tc.want == nil {
					if err == nil {
						t.Errorf("%s: attested", name)
						continue
					}
					refusedWith(t, err, tc.why)
					continue
				}
				if err != nil {
					t.Errorf("%s: %v", name, err)
					continue
				}
				// the check adds one selector; the agent ID and every other selector are the same
				if !slices.Equal(sels, tc.want) || id != baseID {
					t.Errorf("%s: agent %s, selectors %v\nwant agent %s, selectors %v", name, id, sels, baseID, tc.want)
				}
			}
		})
	}
}

// What a server with a checking mode refuses, on the three attestors.
func TestOCSP_Refusals(t *testing.T) {
	for _, c := range ocspCases(t) {
		t.Run(c.name, func(t *testing.T) {
			resp, _ := fixtures.OCSP(t, c.ocsp)
			edit := func(f func(r [][][]byte)) []byte {
				cp := make([][][]byte, len(resp))
				for i := range resp {
					cp[i] = slices.Clone(resp[i])
				}
				f(cp)
				return fixtures.Staple(t, c.rec.raw, cp)
			}
			// responses fetched for another attestation of a card under the same NVIDIA CAs
			other := "e2e-gcp-a580-gpu-01"
			if c.ocsp == other {
				other = "e2e-gcp-b595-tdx-01"
			}
			if c.name == "nvidia_gpu_snp" {
				other = "se-c01"
			}
			foreign, _ := fixtures.OCSP(t, other)
			for name, tc := range map[string]struct {
				raw  []byte
				at   time.Time
				want string
			}{
				"a day later": {c.stapled(t), c.at.Add(24 * time.Hour), "the response expired"},
				"before the responses were produced": {c.stapled(t), c.at.Add(-time.Hour),
					"revocation check: OCSP response 0, for"},
				"the device's response dropped": {edit(func(r [][][]byte) { r[0] = r[0][1:] }),
					c.at, "revocation check: 2 OCSP responses for a chain that needs 3"},
				"the intermediates' responses swapped": {edit(func(r [][][]byte) { r[0][1], r[0][2] = r[0][2], r[0][1] }),
					c.at, "revocation check: OCSP response 1"},
				"another attestation's responses": {edit(func(r [][][]byte) { r[0] = foreign[0] }), c.at, "revocation check: OCSP response 0"},
				"a response cut short": {edit(func(r [][][]byte) { r[0][0] = r[0][0][:len(r[0][0])-1] }), c.at,
					"not an OCSP response"},
				"a bit of a signature flipped": {edit(func(r [][][]byte) {
					b := bytes.Clone(r[0][2])
					b[len(b)-600] ^= 0x10
					r[0][2] = b
				}), c.at, "revocation check: OCSP response 2"},
			} {
				for _, mode := range []string{"require", "accept"} {
					_, _, err := c.attestAt(t, mode, tc.at, tc.raw)
					if err == nil {
						t.Errorf("%s, gpu_ocsp %s: attested", name, mode)
						continue
					}
					refusedWith(t, err, tc.want)
				}
				// without the check the same evidence attests (an hour earlier the TDX collateral is the same)
				if _, _, err := c.attestAt(t, "off", tc.at, tc.raw); err != nil {
					t.Errorf("%s, gpu_ocsp off: %v", name, err)
				}
			}
			if c.gpus == 2 {
				part := edit(func(r [][][]byte) { r[1] = nil })
				_, _, err := c.attestAt(t, "accept", c.at, part)
				refusedWith(t, err, "OCSP responses for 1 of 2 GPUs: all or none")
				_, _, err = c.attestAt(t, "require", c.at, part)
				refusedWith(t, err, "GPU 1 (device 416CDBAC6F9CDB0C5A): the evidence carries no OCSP responses")
				swapped := edit(func(r [][][]byte) { r[0], r[1] = r[1], r[0] })
				_, _, err = c.attestAt(t, "require", c.at, swapped)
				refusedWith(t, err, "GPU 0 (device 4117BE24CEC7863AD4): revocation check: OCSP response 0")
			}
		})
	}
}

// Evidence over the wire bounds is refused by the decoder of every server, whatever gpu_ocsp says: the bounds hold
// before anything is verified.
func TestOCSP_WireBounds(t *testing.T) {
	for _, c := range ocspCases(t) {
		resp, _ := fixtures.OCSP(t, c.ocsp)
		many := slices.Clone(resp)
		for len(many[0]) <= nvocsp.MaxResponses {
			many[0] = append(many[0], resp[0][0])
		}
		big := slices.Clone(resp)
		big[0] = [][]byte{make([]byte, nvocsp.MaxResponseSize+1)}
		for name, tc := range map[string]struct {
			raw  []byte
			want string
		}{
			"too many responses":    {fixtures.Staple(t, c.rec.raw, many), "GPU 0 carries 8 OCSP responses, limit 7"},
			"an oversized response": {fixtures.Staple(t, c.rec.raw, big), "GPU 0 OCSP response 0 is 4097 bytes (1-4096)"},
		} {
			for _, mode := range []string{"", "accept", "require"} {
				_, _, err := c.attestAt(t, mode, c.at, tc.raw)
				st := status.Convert(err)
				if st.Code() != codes.InvalidArgument || !strings.Contains(st.Message(), tc.want) {
					t.Errorf("%s, %s, gpu_ocsp %q: got %v %q, want InvalidArgument with %q", c.name, name, mode, st.Code(), st.Message(), tc.want)
				}
			}
		}
	}
}

func TestOCSP_Configuration(t *testing.T) {
	for _, c := range ocspCases(t) {
		h := serve(t, c.new())
		for hcl, want := range map[string]string{
			"gpu_ocsp = \"on\"\n":                          `gpu_ocsp = "on": want "off" (default), "accept" or "require"`,
			"gpu_ocsp = \"Require\"\n":                     `gpu_ocsp = "Require"`,
			"gpu_ocsp = true\n":                            `"gpu_ocsp": want a string`,
			"gpu_ocsp = [\"require\"]\n":                   `"gpu_ocsp": want a string`,
			"gpu_ocsp = \"require\"\ngpu_ocsp = \"off\"\n": `"gpu_ocsp" is set more than once`,
			"gpu_ocsp_url = \"https://example.org\"\n":     `unknown configuration key(s) "gpu_ocsp_url"`,
		} {
			_, err := h.config.Configure(context.Background(), &configv1.ConfigureRequest{
				CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: td}, HclConfiguration: c.hcl + hcl})
			if status.Code(err) != codes.InvalidArgument || !strings.Contains(err.Error(), want) {
				t.Errorf("%s, %q: got %v, want %q", c.name, hcl, err, want)
			}
		}
		// "accept" is announced: Validate returns the warning, "require" and "off" add none
		notes := func(mode string) []string {
			v, err := h.config.Validate(context.Background(), &configv1.ValidateRequest{
				CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: td}, HclConfiguration: c.hcl + "gpu_ocsp = \"" + mode + "\"\n"})
			if err != nil || !v.Valid {
				t.Fatalf("%s, gpu_ocsp %s: %+v %v", c.name, mode, v, err)
			}
			return v.Notes
		}
		warned := func(n []string) bool {
			return slices.ContainsFunc(n, func(s string) bool {
				return strings.Contains(s, `gpu_ocsp = "accept"`) && strings.Contains(s, gpuattest.OCSPSelector)
			})
		}
		if !warned(notes("accept")) {
			t.Errorf("%s: gpu_ocsp accept is not announced: %v", c.name, notes("accept"))
		}
		if warned(notes("require")) || warned(notes("off")) || len(notes("require")) != len(notes("off")) {
			t.Errorf("%s: notes for require %v, off %v", c.name, notes("require"), notes("off"))
		}
	}
}

// replayResponder answers the OCSP requests an agent makes for a recorded attestation with NVIDIA's recorded
// responses: the agent's request for a certificate and nonce is the same bytes every time (nvocsp.Request).
func replayResponder(t *testing.T, c ocspCase, gpus []nvgpu.Evidence) (*httptest.Server, *int) {
	t.Helper()
	v, err := nvgpu.NewVerifier()
	if err != nil {
		t.Fatal(err)
	}
	v.Clock = func() time.Time { return c.at }
	resp, nonce := fixtures.OCSP(t, c.ocsp)
	answers := map[string][]byte{}
	for i, g := range gpus {
		chain, err := v.VerifiedChain(g.CertChain)
		if err != nil {
			t.Fatal(err)
		}
		for j, p := range nvocsp.Pairs(chain) {
			req, err := nvocsp.Request(p.Cert, p.Issuer, nonce)
			if err != nil {
				t.Fatal(err)
			}
			answers[string(req)] = resp[i][j]
		}
	}
	requests := new(int)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*requests++
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
		a, ok := answers[string(body)]
		if !ok || r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/ocsp-request" {
			http.Error(w, "not a request this recording has an answer for", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/ocsp-response")
		_, _ = w.Write(a)
	}))
	t.Cleanup(srv.Close)
	return srv, requests
}

// replayCollector hands an agent plugin the recorded evidence, as the node's GPUs and CPU would for the recorded
// challenge; the GPUs come without the stapled responses.
type replayCollector struct {
	t     *testing.T
	nonce []byte
	gpus  []nvgpu.Evidence
	cpu   []byte
}

func (c replayCollector) GPUEvidence(n []byte) ([]nvgpu.Evidence, error) {
	if !bytes.Equal(n, c.nonce) {
		c.t.Errorf("the agent asked the GPUs with nonce %x, the recording has %x", n, c.nonce)
	}
	return slices.Clone(c.gpus), nil
}
func (c replayCollector) SNPReport([]byte) ([]byte, error) { return c.cpu, nil }
func (c replayCollector) TDXQuote([]byte) ([]byte, error)  { return c.cpu, nil }

// agentFailure serves an agent plugin, sends it a challenge and returns the message it fails with.
func agentFailure(t *testing.T, p agentPlugin, hcl string, challenge []byte) string {
	t.Helper()
	na := new(agentv1.NodeAttestorPluginClient)
	cfg := new(configv1.ConfigServiceClient)
	plugintest.ServeInBackground(t, plugintest.Config{
		PluginServer:   agentv1.NodeAttestorPluginServer(p),
		PluginClient:   na,
		ServiceServers: []pluginsdk.ServiceServer{configv1.ConfigServiceServer(p)},
		ServiceClients: []pluginsdk.ServiceClient{cfg},
	})
	if _, err := cfg.Configure(context.Background(), &configv1.ConfigureRequest{
		CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: td}, HclConfiguration: hcl}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	stream, err := na.AidAttestation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); err != nil {
		t.Fatalf("agent hello: %v", err)
	}
	if err := stream.Send(&agentv1.Challenge{Challenge: challenge}); err != nil {
		t.Fatal(err)
	}
	resp, err := stream.Recv()
	if err == nil {
		t.Fatalf("the agent answered the challenge with %d bytes of evidence", len(resp.GetChallengeResponse()))
	}
	return status.Convert(err).Message()
}

// The whole loop with the real agent plugins: an agent with gpu_ocsp = true collects the recorded evidence, asks the
// responder (here: the replay of NVIDIA's recorded answers), staples, and a server with gpu_ocsp = "require" admits
// it with gpu:ocsp:good. The same agent with gpu_ocsp left out is refused by that server.
func TestOCSP_AgentToServer(t *testing.T) {
	for _, c := range ocspCases(t) {
		t.Run(c.name, func(t *testing.T) {
			var ev struct {
				SNPReport []byte           `json:"snp_report"`
				TDXQuote  []byte           `json:"tdx_quote"`
				GPUs      []nvgpu.Evidence `json:"gpus"`
			}
			if err := json.Unmarshal(c.rec.raw, &ev); err != nil {
				t.Fatal(err)
			}
			rc := replayCollector{t, evidence.GPUNonce(td, c.rec.challenge), ev.GPUs, append(ev.SNPReport, ev.TDXQuote...)}
			srv, requests := replayResponder(t, c, ev.GPUs)
			// the agent checks what it staples as the server will: its clock is the responses' time too
			v, err := nvgpu.NewVerifier()
			if err != nil {
				t.Fatal(err)
			}
			v.Clock = func() time.Time { return c.at }
			newAgent := func() (agentPlugin, func(agentkit.Hooks)) {
				switch c.name {
				case "nvidia_gpu_snp":
					p := agent.NewWithCollector(rc)
					return p, p.SetOCSPHooks
				case "nvidia_gpu_tdx":
					p := tdxagent.NewWithCollector(rc)
					return p, p.SetOCSPHooks
				}
				p := gpuagent.NewWithCollector(rc)
				return p, p.SetOCSPHooks
			}
			serveWith := func(hcl string) agentv1.NodeAttestorPluginClient {
				p, setHooks := newAgent()
				setHooks(agentkit.Hooks{Client: srv.Client(), Verifier: v})
				na := new(agentv1.NodeAttestorPluginClient)
				cfg := new(configv1.ConfigServiceClient)
				plugintest.ServeInBackground(t, plugintest.Config{
					PluginServer:   agentv1.NodeAttestorPluginServer(p),
					PluginClient:   na,
					ServiceServers: []pluginsdk.ServiceServer{configv1.ConfigServiceServer(p)},
					ServiceClients: []pluginsdk.ServiceClient{cfg},
				})
				if _, err := cfg.Configure(context.Background(), &configv1.ConfigureRequest{
					CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: td}, HclConfiguration: hcl}); err != nil {
					t.Fatal(err)
				}
				return *na
			}
			server := func(mode string) *harness {
				return start(t, c.new(), c.rec.challenge, c.at, c.hcl+"gpu_ocsp = \""+mode+"\"\n")
			}
			stapling := "gpu_ocsp = true\ngpu_ocsp_url = \"" + srv.URL + "\"\n"

			if err := run(t, serveWith(stapling), server("require")); err != nil {
				t.Fatalf("stapling agent at a require server: %v", err)
			}
			// one request per device certificate, and one per intermediate CA however many cards share it
			if want := c.gpus + 2; *requests != want {
				t.Errorf("%d OCSP requests for %d GPUs, want %d", *requests, c.gpus, want)
			}
			// an agent whose clock is a day ahead refuses the same answers itself, before it sends anything
			late, err := nvgpu.NewVerifier()
			if err != nil {
				t.Fatal(err)
			}
			late.Clock = func() time.Time { return c.at.Add(24 * time.Hour) }
			p, setHooks := newAgent()
			setHooks(agentkit.Hooks{Client: srv.Client(), Verifier: late})
			if msg := agentFailure(t, p, stapling, c.rec.challenge); !strings.Contains(msg, "the response expired") {
				t.Errorf("agent a day later: %q", msg)
			}
			*requests = 0
			err = run(t, serveWith(""), server("require"))
			refusedWith(t, err, "the evidence carries no OCSP responses")
			if *requests != 0 {
				t.Errorf("an agent without gpu_ocsp made %d OCSP requests", *requests)
			}
			if err := run(t, serveWith(""), server("accept")); err != nil {
				t.Errorf("plain agent at an accept server: %v", err)
			}
			if err := run(t, serveWith(stapling), server("off")); err != nil {
				t.Errorf("stapling agent at a server without the check: %v", err)
			}
		})
	}
}
