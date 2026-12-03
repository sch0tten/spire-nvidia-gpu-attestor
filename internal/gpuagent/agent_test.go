package gpuagent

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/spiffe/spire-plugin-sdk/pluginsdk"
	"github.com/spiffe/spire-plugin-sdk/plugintest"
	nodeattestorv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/agent/nodeattestor/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
)

type fakeCollector struct {
	nonce *[]byte
	gpus  []nvgpu.Evidence
	err   error
}

func (f fakeCollector) GPUEvidence(n []byte) ([]nvgpu.Evidence, error) {
	if f.nonce != nil {
		*f.nonce = bytes.Clone(n)
	}
	return f.gpus, f.err
}

func serve(t *testing.T, c evidence.GPUCollector) (nodeattestorv1.NodeAttestorPluginClient, configv1.ConfigServiceClient) {
	t.Helper()
	p := NewWithCollector(c)
	na := new(nodeattestorv1.NodeAttestorPluginClient)
	cfg := new(configv1.ConfigServiceClient)
	plugintest.ServeInBackground(t, plugintest.Config{
		PluginServer:   nodeattestorv1.NodeAttestorPluginServer(p),
		PluginClient:   na,
		ServiceServers: []pluginsdk.ServiceServer{configv1.ConfigServiceServer(p)},
		ServiceClients: []pluginsdk.ServiceClient{cfg},
	})
	return *na, *cfg
}

func configure(t *testing.T, cfg configv1.ConfigServiceClient, hclText string) error {
	t.Helper()
	_, err := cfg.Configure(context.Background(), &configv1.ConfigureRequest{
		CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: "example.org"}, HclConfiguration: hclText})
	return err
}

func TestAidAttestation(t *testing.T) {
	var nonce []byte
	gpus := []nvgpu.Evidence{{Report: []byte("r0"), CertChain: []byte("c0")}, {Report: []byte("r1"), CertChain: []byte("c1")}}
	na, cfg := serve(t, fakeCollector{nonce: &nonce, gpus: gpus})
	if err := configure(t, cfg, ""); err != nil {
		t.Fatal(err)
	}
	stream, err := na.AidAttestation(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	first, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := evidence.DecodeGPUOnlyHello(first.GetPayload()); err != nil {
		t.Fatalf("hello: %v", err)
	}
	ch := bytes.Repeat([]byte{0x42}, evidence.ChallengeSize)
	if err := stream.Send(&nodeattestorv1.Challenge{Challenge: ch}); err != nil {
		t.Fatal(err)
	}
	resp, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	ev, err := evidence.DecodeGPUOnly(resp.GetChallengeResponse())
	if err != nil {
		t.Fatal(err)
	}
	if len(ev.GPUs) != 2 || !bytes.Equal(nonce, evidence.GPUNonce("example.org", ch)) {
		t.Fatalf("evidence %+v, nonce %x", ev, nonce)
	}
}

func TestAgentRefuses(t *testing.T) {
	t.Run("not configured", func(t *testing.T) {
		na, _ := serve(t, fakeCollector{})
		stream, _ := na.AidAttestation(context.Background())
		if _, err := stream.Recv(); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("config key", func(t *testing.T) {
		_, cfg := serve(t, fakeCollector{})
		if err := configure(t, cfg, `foo = "bar"`); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("short challenge", func(t *testing.T) {
		na, cfg := serve(t, fakeCollector{})
		_ = configure(t, cfg, "")
		stream, _ := na.AidAttestation(context.Background())
		_, _ = stream.Recv()
		_ = stream.Send(&nodeattestorv1.Challenge{Challenge: []byte("short")})
		if _, err := stream.Recv(); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("GPU not in CC mode", func(t *testing.T) {
		na, cfg := serve(t, fakeCollector{err: errors.New("GPU 0 attestation report: Not Supported")})
		_ = configure(t, cfg, "")
		stream, _ := na.AidAttestation(context.Background())
		_, _ = stream.Recv()
		_ = stream.Send(&nodeattestorv1.Challenge{Challenge: make([]byte, evidence.ChallengeSize)})
		_, err := stream.Recv()
		if status.Code(err) != codes.Internal || !strings.Contains(err.Error(), "Not Supported") {
			t.Fatalf("got %v", err)
		}
	})
}
