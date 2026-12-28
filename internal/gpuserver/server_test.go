package gpuserver

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spiffe/spire-plugin-sdk/pluginsdk"
	"github.com/spiffe/spire-plugin-sdk/plugintest"
	nodeattestorv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/nodeattestor/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/testrefs"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
)

// The GPU halves of the e2e-v2 recordings (testdata/fixtures/e2e-v2: real Max-Q, Server Edition and both boards,
// answering a live server's challenge for trust domain example.org) replayed through the GPU-only plugin. The GPU
// nonce derivation is the same in both formats, so these are real device reports for exactly this protocol; the
// SNP report of the recording is dropped. Only the challenge (the recorded one) and the clock are hooked. Vendor
// values are synthetic (internal/testrefs), owner values our own enrolment.

const td = "example.org"

type capture struct {
	name      string
	challenge []byte
	gpus      []nvgpu.Evidence
	snpRaw    []byte   // the recording as sent to the nvidia_gpu_snp server
	gpuSels   []string // the gpu:* selectors the live nvidia_gpu_snp server returned
	at        time.Time
}

func captures(t *testing.T) []capture {
	t.Helper()
	var out []capture
	for _, g := range fixtures.Groups(t, "e2e-v2") {
		c := capture{name: g.Dir, at: g.Time(t)}
		var err error
		if c.challenge, err = hex.DecodeString(strings.TrimSpace(string(fixtures.Read(t, g.Dir, "challenge.hex")))); err != nil {
			t.Fatal(err)
		}
		c.snpRaw = fixtures.Read(t, g.Dir, "evidence.json")
		ev, err := evidence.Decode(c.snpRaw)
		if err != nil {
			t.Fatalf("%s: %v", g.Dir, err)
		}
		c.gpus = ev.GPUs
		for _, l := range strings.Split(strings.TrimSpace(string(fixtures.Read(t, g.Dir, "selectors.txt"))), "\n") {
			if s := strings.TrimPrefix(strings.TrimSpace(l), "nvidia_gpu_snp:"); strings.HasPrefix(s, "gpu:") {
				c.gpuSels = append(c.gpuSels, s)
			}
		}
		out = append(out, c)
	}
	if len(out) != 3 {
		t.Fatalf("%d e2e-v2 captures, want 3 (Max-Q, SE, both)", len(out))
	}
	return out
}

func byName(t *testing.T, cs []capture, part string) capture {
	t.Helper()
	for _, c := range cs {
		if strings.Contains(c.name, part) {
			return c
		}
	}
	t.Fatalf("no capture %q", part)
	return capture{}
}

type harness struct {
	client nodeattestorv1.NodeAttestorPluginClient
	config configv1.ConfigServiceClient
}

func serve(t *testing.T, p *Plugin) *harness {
	t.Helper()
	na := new(nodeattestorv1.NodeAttestorPluginClient)
	cfg := new(configv1.ConfigServiceClient)
	plugintest.ServeInBackground(t, plugintest.Config{
		PluginServer:   nodeattestorv1.NodeAttestorPluginServer(p),
		PluginClient:   na,
		ServiceServers: []pluginsdk.ServiceServer{configv1.ConfigServiceServer(p)},
		ServiceClients: []pluginsdk.ServiceClient{cfg},
	})
	return &harness{*na, *cfg}
}

func plugin(c capture, challenge []byte) *Plugin {
	p := New()
	p.challenge = func() ([]byte, error) { return bytes.Clone(challenge), nil }
	p.now = func() time.Time { return c.at }
	return p
}

func refsHCL(t *testing.T, owner bool) string {
	t.Helper()
	paths := []string{`"` + testrefs.VendorFile(t) + `"`}
	if owner {
		paths = append(paths, `"`+testrefs.OwnerFullFile(t)+`"`)
	}
	return "reference_values = [" + strings.Join(paths, ",") + "]\n"
}

func (h *harness) configure(t *testing.T, trustDomain, hcl string) error {
	t.Helper()
	_, err := h.config.Configure(context.Background(), &configv1.ConfigureRequest{
		CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: trustDomain}, HclConfiguration: hcl})
	return err
}

// start serves the plugin for capture c with the recorded challenge, detailed refusals and the given extra HCL.
func start(t *testing.T, c capture, owner bool, extra string) *harness {
	t.Helper()
	h := serve(t, plugin(c, c.challenge))
	if err := h.configure(t, td, refsHCL(t, owner)+"detailed_refusals = true\n"+extra); err != nil {
		t.Fatal(err)
	}
	return h
}

func helloRaw() []byte {
	b, _ := json.Marshal(evidence.GPUOnlyHello{Version: evidence.GPUOnlyVersion, TEE: evidence.TEENone})
	return b
}

func gpuOnlyRaw(gpus []nvgpu.Evidence) []byte {
	b, _ := json.Marshal(evidence.GPUOnlyEvidence{Version: evidence.GPUOnlyVersion, GPUs: gpus})
	return b
}

// ended reports whether a Send failed only because the server had already ended the stream. A server may refuse
// before it reads a message (a plugin that is not configured does). gRPC then makes Send return io.EOF and hands the
// server's status to the next Recv, so that io.EOF is not a failure of the test: on a busy machine the refusal can
// arrive before the first Send.
func ended(err error) bool { return errors.Is(err, io.EOF) }

func (h *harness) attest(t *testing.T, hello, resp []byte) (*nodeattestorv1.AgentAttributes, error) {
	t.Helper()
	stream, err := h.client.Attest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&nodeattestorv1.AttestRequest{Request: &nodeattestorv1.AttestRequest_Payload{Payload: hello}}); err != nil && !ended(err) {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); err != nil { // the challenge; resp is fixed (a recording or a hostile answer)
		return nil, err
	}
	if err := stream.Send(&nodeattestorv1.AttestRequest{Request: &nodeattestorv1.AttestRequest_ChallengeResponse{ChallengeResponse: resp}}); err != nil && !ended(err) {
		t.Fatal(err)
	}
	r, err := stream.Recv()
	if err != nil {
		return nil, err
	}
	return r.GetAgentAttributes(), nil
}

func refused(t *testing.T, err error, code codes.Code, why, reason string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: attested", why)
	}
	st := status.Convert(err)
	if st.Code() != code || !strings.Contains(st.Message(), reason) {
		t.Fatalf("%s: got %v %q, want %v containing %q", why, st.Code(), st.Message(), code, reason)
	}
}

func devicesOf(a *nodeattestorv1.AgentAttributes) []string {
	var out []string
	for _, s := range a.SelectorValues {
		if d, ok := strings.CutPrefix(s, "gpu:device:"); ok {
			out = append(out, d)
		}
	}
	return out
}

// TestRecordedGPUEvidenceAttests: the real GPU evidence of every recording attests; the gpu:* selectors equal what the
// live nvidia_gpu_snp server returned, plus tee:none and one gpu:device per card; no snp:* selector.
func TestRecordedGPUEvidenceAttests(t *testing.T) {
	for _, c := range captures(t) {
		t.Run(c.name, func(t *testing.T) {
			a, err := start(t, c, true, "").attest(t, helloRaw(), gpuOnlyRaw(c.gpus))
			if err != nil {
				t.Fatalf("real GPU evidence refused: %v", err)
			}
			devs := devicesOf(a)
			if len(devs) != len(c.gpus) {
				t.Fatalf("%d gpu:device selectors for %d GPUs: %v", len(devs), len(c.gpus), a.SelectorValues)
			}
			var got []string
			for _, s := range a.SelectorValues {
				switch {
				case s == "tee:none", strings.HasPrefix(s, "gpu:device:"):
				case strings.HasPrefix(s, "gpu:"):
					got = append(got, s)
				default:
					t.Errorf("unexpected selector %q", s)
				}
			}
			want := slices.Sorted(slices.Values(c.gpuSels))
			if !slices.Equal(got, want) {
				t.Errorf("gpu selectors differ from the live server's:\n got  %v\n want %v", got, want)
			}
			if !slices.Contains(a.SelectorValues, "tee:none") {
				t.Error("no tee:none selector")
			}
			wantID := "spiffe://" + td + "/spire/agent/" + PluginName + "/" + AgentIDOf(devs)
			if a.SpiffeId != wantID || !a.CanReattest {
				t.Errorf("agent ID %s (reattest %v), want %s", a.SpiffeId, a.CanReattest, wantID)
			}
		})
	}
}

// TestAgentIDNamesTheCardSet: the two-board guest's device set is the union of the single-board guests', and each
// set gets its own agent ID, independent of the order the GPUs are presented in.
func TestAgentIDNamesTheCardSet(t *testing.T) {
	cs := captures(t)
	ids := map[string][]string{}
	for _, part := range []string{"maxq", "se-", "both"} {
		c := byName(t, cs, part)
		a, err := start(t, c, true, "").attest(t, helloRaw(), gpuOnlyRaw(c.gpus))
		if err != nil {
			t.Fatal(err)
		}
		ids[a.SpiffeId] = devicesOf(a)
	}
	if len(ids) != 3 {
		t.Fatalf("agent IDs not distinct: %v", ids)
	}
	var single, both []string
	for _, d := range ids {
		if len(d) == 2 {
			both = d
		} else {
			single = append(single, d...)
		}
	}
	slices.Sort(single)
	if !slices.Equal(single, both) {
		t.Errorf("two-board device set %v is not the union of the single boards %v", both, single)
	}
	if AgentIDOf([]string{"A", "B"}) != AgentIDOf([]string{"B", "A"}) || AgentIDOf([]string{"AB"}) == AgentIDOf([]string{"A", "B"}) {
		t.Error("AgentIDOf depends on order or is ambiguous")
	}
}

func TestRefusals(t *testing.T) {
	cs := captures(t)
	maxq, se, both := byName(t, cs, "maxq"), byName(t, cs, "se-"), byName(t, cs, "both")
	other := bytes.Repeat([]byte{0x42}, evidence.ChallengeSize)

	t.Run("replay against a new challenge", func(t *testing.T) {
		h := serve(t, plugin(se, other))
		if err := h.configure(t, td, refsHCL(t, true)+"detailed_refusals = true\n"); err != nil {
			t.Fatal(err)
		}
		_, err := h.attest(t, helloRaw(), gpuOnlyRaw(se.gpus))
		refused(t, err, codes.PermissionDenied, "replayed evidence", "nonce does not match")
	})
	t.Run("another trust domain issued the same challenge", func(t *testing.T) {
		h := serve(t, plugin(se, se.challenge))
		if err := h.configure(t, "acme.example", refsHCL(t, true)+"detailed_refusals = true\n"); err != nil {
			t.Fatal(err)
		}
		_, err := h.attest(t, helloRaw(), gpuOnlyRaw(se.gpus))
		refused(t, err, codes.PermissionDenied, "other trust domain", "nonce does not match")
	})
	t.Run("no owner values for the Max-Q", func(t *testing.T) {
		_, err := start(t, maxq, false, "").attest(t, helloRaw(), gpuOnlyRaw(maxq.gpus))
		refused(t, err, codes.PermissionDenied, "Max-Q without owner values", "no usable VBIOS reference value")
		if _, err := start(t, se, false, "").attest(t, helloRaw(), gpuOnlyRaw(se.gpus)); err != nil {
			t.Errorf("vendor-endorsed SE refused without owner values: %v", err)
		}
	})
	t.Run("device not in allowed_gpu_devices", func(t *testing.T) {
		a, err := start(t, se, true, "").attest(t, helloRaw(), gpuOnlyRaw(se.gpus))
		if err != nil {
			t.Fatal(err)
		}
		allow := `allowed_gpu_devices = ["` + strings.ToLower(devicesOf(a)[0]) + `"]` + "\n"
		if _, err := start(t, se, true, allow).attest(t, helloRaw(), gpuOnlyRaw(se.gpus)); err != nil {
			t.Errorf("allowed device refused: %v", err)
		}
		_, err = start(t, both, true, allow).attest(t, helloRaw(), gpuOnlyRaw(both.gpus))
		refused(t, err, codes.PermissionDenied, "Max-Q with only the SE allowed", "not in allowed_gpu_devices")
	})
	t.Run("one card presented twice", func(t *testing.T) {
		_, err := start(t, se, true, "min_gpus = 2\n").attest(t, helloRaw(), gpuOnlyRaw([]nvgpu.Evidence{se.gpus[0], se.gpus[0]}))
		refused(t, err, codes.PermissionDenied, "duplicate GPU", "same device")
	})
	t.Run("fewer GPUs than min_gpus", func(t *testing.T) {
		_, err := start(t, se, true, "min_gpus = 2\n").attest(t, helloRaw(), gpuOnlyRaw(se.gpus))
		refused(t, err, codes.PermissionDenied, "min_gpus", "at least 2 required")
	})
	t.Run("nvidia_gpu_snp evidence", func(t *testing.T) {
		_, err := start(t, se, true, "").attest(t, helloRaw(), se.snpRaw)
		refused(t, err, codes.InvalidArgument, "SNP-format evidence", "snp_report")
	})
	t.Run("nvidia_gpu_snp hello", func(t *testing.T) {
		_, err := start(t, se, true, "").attest(t, []byte(`{"version":2}`), gpuOnlyRaw(se.gpus))
		refused(t, err, codes.InvalidArgument, "SNP hello", "GPU-only format")
	})
	t.Run("terse by default", func(t *testing.T) {
		h := serve(t, plugin(se, other))
		if err := h.configure(t, td, refsHCL(t, true)); err != nil {
			t.Fatal(err)
		}
		_, err := h.attest(t, helloRaw(), gpuOnlyRaw(se.gpus))
		refused(t, err, codes.PermissionDenied, "terse refusal", "the reason is in the SPIRE server log")
		if strings.Contains(status.Convert(err).Message(), "nonce") {
			t.Errorf("default refusal discloses the reason: %v", err)
		}
	})
}

func TestConfig(t *testing.T) {
	c := captures(t)[0]
	for _, tc := range []struct{ name, hcl, reason string }{
		{"no reference values", "", "reference_values required"},
		{"unknown key", refsHCL(t, true) + "allowed_snp_measurements = [\"00\"]\n", "unknown"},
		{"empty device list", refsHCL(t, true) + "allowed_gpu_devices = []\n", "present but empty"},
		{"bad device", refsHCL(t, true) + "allowed_gpu_devices = [\"zz\"]\n", "not a certificate serial"},
		{"bad uncovered_blocks", refsHCL(t, true) + "uncovered_blocks = \"ignore\"\n", "uncovered_blocks"},
		{"min_gpus", refsHCL(t, true) + "min_gpus = 99\n", "min_gpus"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := serve(t, plugin(c, c.challenge)).configure(t, td, tc.hcl)
			refused(t, err, codes.InvalidArgument, tc.name, tc.reason)
		})
	}
	t.Run("validate warns", func(t *testing.T) {
		h := serve(t, plugin(c, c.challenge))
		r, err := h.config.Validate(context.Background(), &configv1.ValidateRequest{
			CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: td}, HclConfiguration: refsHCL(t, true)})
		if err != nil || !r.Valid || !slices.Contains(r.Notes, NoTEEWarning) {
			t.Fatalf("validate: %v %v", r, err)
		}
	})
	t.Run("not configured", func(t *testing.T) {
		_, err := serve(t, plugin(c, c.challenge)).attest(t, helloRaw(), gpuOnlyRaw(c.gpus))
		refused(t, err, codes.FailedPrecondition, "unconfigured", "not configured")
	})
}
