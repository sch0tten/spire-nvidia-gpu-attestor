package crosscheck

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/spiffe/spire-plugin-sdk/pluginsdk"
	"github.com/spiffe/spire-plugin-sdk/plugintest"
	nodeattestorv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/nodeattestor/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/gpuserver"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/server"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/tdxserver"
)

const td = "example.org"

// serverPlugin is what the three server plugins have in common.
type serverPlugin interface {
	nodeattestorv1.NodeAttestorServer
	configv1.ConfigServer
	SetReplayHooks(challenge func() ([]byte, error), now func() time.Time)
}

type harness struct {
	client nodeattestorv1.NodeAttestorPluginClient
	config configv1.ConfigServiceClient
}

func serve(t *testing.T, p serverPlugin) *harness {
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

// start serves p with the given challenge (nil: production) and clock (zero: production), configured with hcl.
func start(t *testing.T, p serverPlugin, challenge []byte, at time.Time, hcl string) *harness {
	t.Helper()
	if challenge != nil {
		p.SetReplayHooks(func() ([]byte, error) { return bytes.Clone(challenge), nil }, func() time.Time { return at })
	}
	h := serve(t, p)
	if _, err := h.config.Configure(context.Background(), &configv1.ConfigureRequest{
		CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: td}, HclConfiguration: hcl}); err != nil {
		t.Fatalf("configure: %v", err)
	}
	return h
}

// ended reports whether a Send failed only because the server had already ended the stream. A server may refuse
// before it reads a message (a plugin that is not configured does). gRPC then makes Send return io.EOF and hands the
// server's status to the next Recv, so that io.EOF is not a failure of the test: on a busy machine the refusal can
// arrive before the first Send.
func ended(err error) bool { return errors.Is(err, io.EOF) }

// attest sends hello, then respond(challenge); it returns the attributes or the error.
func (h *harness) attest(t *testing.T, hello []byte, respond func(ch []byte) []byte) (*nodeattestorv1.AgentAttributes, error) {
	t.Helper()
	stream, err := h.client.Attest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&nodeattestorv1.AttestRequest{Request: &nodeattestorv1.AttestRequest_Payload{Payload: hello}}); err != nil && !ended(err) {
		t.Fatal(err)
	}
	r, err := stream.Recv()
	if err != nil {
		return nil, err
	}
	if err := stream.Send(&nodeattestorv1.AttestRequest{Request: &nodeattestorv1.AttestRequest_ChallengeResponse{
		ChallengeResponse: respond(r.GetChallenge())}}); err != nil && !ended(err) {
		t.Fatal(err)
	}
	r, err = stream.Recv()
	if err != nil {
		return nil, err
	}
	return r.GetAgentAttributes(), nil
}

func snpHCL(t *testing.T, refs ...string) string {
	t.Helper()
	return "vcek_path = \"" + fixtures.Path(t, "snp", "vcek.pem") + "\"\nask_path = \"" + fixtures.Path(t, "snp", "ask.pem") +
		"\"\nark_path = \"" + fixtures.Path(t, "snp", "ark.pem") + "\"\namd_product = \"siena\"\n" +
		"allow_any_snp_measurement = true\ndetailed_refusals = true\n" + refsHCL(refs)
}

func tdxHCL(t *testing.T, refs ...string) string {
	t.Helper()
	return "intel_collateral = [\"" + fixtures.Path(t, "intel", "00806f050000.json") + "\"]\nallow_any_mrtd = true\n" +
		"detailed_refusals = true\n" + refsHCL(refs)
}

func gpuHCL(refs ...string) string { return "detailed_refusals = true\n" + refsHCL(refs) }

func refsHCL(refs []string) string {
	return "reference_values = [\"" + strings.Join(refs, "\", \"") + "\"]\n"
}

func newSNP() serverPlugin { return server.New() }
func newTDX() serverPlugin { return tdxserver.New() }
func newGPU() serverPlugin { return gpuserver.New() }

// recording is one live attestation of testdata/fixtures: its challenge, the evidence as sent and its time.
type recording struct {
	dir       string
	challenge []byte
	raw       []byte
	at        time.Time
}

func record(t *testing.T, dir string) recording {
	t.Helper()
	ch, err := hex.DecodeString(strings.TrimSpace(string(fixtures.Read(t, dir, "challenge.hex"))))
	if err != nil {
		t.Fatal(err)
	}
	return recording{dir, ch, fixtures.Read(t, dir, "evidence.json"), fixtures.GroupOf(t, dir).Time(t)}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func gpuSelectors(sels []string) []string {
	var out []string
	for _, s := range sels {
		if strings.HasPrefix(s, "gpu:") {
			out = append(out, s)
		}
	}
	return out
}
