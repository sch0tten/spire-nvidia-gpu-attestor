package crosscheck

import (
	"context"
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
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/gpuagent"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/tdxagent"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/testrefs"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
)

// shapeCollector returns evidence of the right shape and no meaning: one GPU with a one-byte report and chain, an
// all-zero SNP report and an all-zero minimum-size TDX quote. Enough to get through every decoder; nothing verifies.
type shapeCollector struct{}

func (shapeCollector) GPUEvidence([]byte) ([]nvgpu.Evidence, error) {
	return []nvgpu.Evidence{{Report: []byte{1}, CertChain: []byte{1}}}, nil
}
func (shapeCollector) SNPReport([]byte) ([]byte, error) { return make([]byte, 1184), nil }
func (shapeCollector) TDXQuote([]byte) ([]byte, error) {
	return make([]byte, evidence.TDXQuoteMinSize), nil
}

type agentPlugin interface {
	agentv1.NodeAttestorServer
	configv1.ConfigServer
}

// serveAgent serves an agent plugin configured for td and returns its client.
func serveAgent(t *testing.T, p agentPlugin) agentv1.NodeAttestorPluginClient {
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
		CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: td}}); err != nil {
		t.Fatal(err)
	}
	return *na
}

// run plays SPIRE: it relays the agent plugin's messages to the server plugin and back, and returns the server's
// final answer.
func run(t *testing.T, a agentv1.NodeAttestorPluginClient, s *harness) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	as, err := a.AidAttestation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	hello, err := as.Recv()
	if err != nil {
		t.Fatalf("agent hello: %v", err)
	}
	var agentErr error
	_, err = s.attest(t, hello.GetPayload(), func(ch []byte) []byte {
		if err := as.Send(&agentv1.Challenge{Challenge: ch}); err != nil {
			t.Fatal(err)
		}
		resp, err := as.Recv()
		if err != nil {
			agentErr = err
			return nil
		}
		return resp.GetChallengeResponse()
	})
	if agentErr != nil {
		t.Fatalf("agent: %v", agentErr)
	}
	return err
}

// TestEveryAgentAtEveryServer runs each attestor's real agent plugin (with evidence of the right shape) against each
// attestor's real server plugin. Matching pairs get past every decoder and are refused only by the appraisal (the
// evidence is meaningless); every other pair is refused at the first message that tells the two protocols apart, with
// a message that names the server and what the agent speaks.
func TestEveryAgentAtEveryServer(t *testing.T) {
	refs := testrefs.VendorFile(t)
	servers := []struct {
		name string
		new  func() serverPlugin
		hcl  string
	}{
		{"nvidia_gpu_snp", newSNP, snpHCL(t, refs)},
		{"nvidia_gpu_tdx", newTDX, tdxHCL(t, refs)},
		{"nvidia_gpu", newGPU, gpuHCL(refs)},
	}
	agents := []struct {
		name string
		new  func() agentPlugin
	}{
		{"nvidia_gpu_snp", func() agentPlugin { return agent.NewWithCollector(shapeCollector{}) }},
		{"nvidia_gpu_tdx", func() agentPlugin { return tdxagent.NewWithCollector(shapeCollector{}) }},
		{"nvidia_gpu", func() agentPlugin { return gpuagent.NewWithCollector(shapeCollector{}) }},
	}
	// want[agent][server]: the message for a mismatched pair ("" for a matching one).
	want := map[string]map[string]string{
		"nvidia_gpu_snp": {
			"nvidia_gpu_tdx": "challenge response: this is an nvidia_gpu_tdx server; the agent speaks nvidia_gpu_snp (an SEV-SNP report) (",
			"nvidia_gpu":     "attestation payload: this is an nvidia_gpu server (GPU-only, tee none); the agent speaks wire format 2 of nvidia_gpu_snp or nvidia_gpu_tdx (",
		},
		"nvidia_gpu_tdx": {
			"nvidia_gpu_snp": "challenge response: this is an nvidia_gpu_snp server; the agent speaks nvidia_gpu_tdx (a TDX quote) (",
			"nvidia_gpu":     "attestation payload: this is an nvidia_gpu server (GPU-only, tee none); the agent speaks wire format 2 of nvidia_gpu_snp or nvidia_gpu_tdx (",
		},
		"nvidia_gpu": {
			"nvidia_gpu_snp": "attestation payload: this is an nvidia_gpu_snp server; the agent speaks nvidia_gpu (GPU-only, tee none) (",
			"nvidia_gpu_tdx": "attestation payload: this is an nvidia_gpu_tdx server; the agent speaks nvidia_gpu (GPU-only, tee none) (",
		},
	}
	for _, ag := range agents {
		for _, sv := range servers {
			t.Run(ag.name+" agent at "+sv.name+" server", func(t *testing.T) {
				err := run(t, serveAgent(t, ag.new()), start(t, sv.new(), nil, time.Time{}, sv.hcl))
				st := status.Convert(err)
				if ag.name == sv.name {
					// past the decoders: refused by the appraisal of meaningless evidence
					if st.Code() != codes.PermissionDenied || strings.Contains(st.Message(), "speaks") {
						t.Fatalf("matching pair: %v %q, want an appraisal refusal", st.Code(), st.Message())
					}
					return
				}
				w := want[ag.name][sv.name]
				if st.Code() != codes.InvalidArgument || !strings.HasPrefix(st.Message(), w) {
					t.Fatalf("got %v %q\nwant InvalidArgument starting %q", st.Code(), st.Message(), w)
				}
			})
		}
	}
}

// TestHandMadeCrossMessages: what the agents never send but a client could. GPU-only evidence after a format-2 hello
// at the SNP and TDX servers, and SNP or TDX evidence after a GPU-only hello at the GPU-only server, are refused as
// the other protocol's.
func TestHandMadeCrossMessages(t *testing.T) {
	refs := testrefs.VendorFile(t)
	gpus := []nvgpu.Evidence{{Report: []byte{1}, CertChain: []byte{1}}}
	f2 := mustJSON(t, evidence.Hello{Version: evidence.Version})
	g1 := mustJSON(t, evidence.GPUOnlyHello{Version: evidence.GPUOnlyVersion, TEE: evidence.TEENone})
	gpuOnly := mustJSON(t, evidence.GPUOnlyEvidence{Version: evidence.GPUOnlyVersion, GPUs: gpus})
	snpEv := mustJSON(t, evidence.Evidence{Version: evidence.Version, SNPReport: make([]byte, 1184), GPUs: gpus})
	tdxEv := mustJSON(t, evidence.TDXEvidence{Version: evidence.Version, TDXQuote: make([]byte, evidence.TDXQuoteMinSize), GPUs: gpus})
	for _, c := range []struct {
		name        string
		srv         func() serverPlugin
		hcl         string
		hello, resp []byte
		want        string
	}{
		{"GPU-only evidence at the SNP server", newSNP, snpHCL(t, refs), f2, gpuOnly,
			"challenge response: this is an nvidia_gpu_snp server; the agent speaks nvidia_gpu (GPU-only, tee none) (evidence: version 1"},
		{"GPU-only evidence at the TDX server", newTDX, tdxHCL(t, refs), f2, gpuOnly,
			"challenge response: this is an nvidia_gpu_tdx server; the agent speaks nvidia_gpu (GPU-only, tee none) (evidence: version 1"},
		{"SNP evidence at the GPU-only server", newGPU, gpuHCL(refs), g1, snpEv,
			"challenge response: this is an nvidia_gpu server (GPU-only, tee none); the agent speaks nvidia_gpu_snp (an SEV-SNP report) (evidence: unexpected key"},
		{"TDX evidence at the GPU-only server", newGPU, gpuHCL(refs), g1, tdxEv,
			"challenge response: this is an nvidia_gpu server (GPU-only, tee none); the agent speaks nvidia_gpu_tdx (a TDX quote) (evidence: unexpected key"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := start(t, c.srv(), nil, time.Time{}, c.hcl).attest(t, c.hello, func([]byte) []byte { return c.resp })
			st := status.Convert(err)
			if st.Code() != codes.InvalidArgument || !strings.HasPrefix(st.Message(), c.want) {
				t.Fatalf("got %v %q\nwant InvalidArgument starting %q", st.Code(), st.Message(), c.want)
			}
		})
	}
}
