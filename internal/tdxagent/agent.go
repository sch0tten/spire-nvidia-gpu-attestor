// Package tdxagent is the agent half of the nvidia_gpu_tdx node attestor. It runs inside the Intel TDX guest (TD):
// it sends a hello, receives the server's challenge, and answers with evidence.CollectTDX: every GPU's attestation
// report with nonce GPUNonce(trust domain, challenge), then a TDX quote whose report_data commits to the trust
// domain, the challenge and that GPU evidence (pkg/evidence, wire format 2, TDX variant).
//
// It mirrors internal/agent (the nvidia_gpu_snp agent) line for line, with the TDX collector.
package tdxagent

import (
	"context"
	"encoding/json"
	"sync"

	"github.com/hashicorp/go-hclog"
	"github.com/spiffe/spire-plugin-sdk/pluginsdk"
	nodeattestorv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/agent/nodeattestor/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/agentkit"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/pluginconf"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/version"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/collector/tdxcollector"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/gpuattest"
)

// PluginName is the node attestor this agent half belongs to (its server half's selector type).
const PluginName = "nvidia_gpu_tdx"

var _ pluginsdk.NeedsLogger = (*Plugin)(nil)

// Config is the HCL plugin_data. What is accepted is the server's decision alone; the agent's settings only turn on
// the OCSP stapling. Any other key is an error.
type Config struct {
	// Fetch NVIDIA's OCSP responses for every GPU certificate chain at each attestation and staple them into the
	// evidence, for a server with gpu_ocsp = "accept" or "require" (docs/DESIGN.md §14). Default false: the agent
	// then makes no network call of its own.
	GPUOCSP bool `hcl:"gpu_ocsp"`
	// Another OCSP responder address than NVIDIA's (https; a forwarding proxy). Needs gpu_ocsp = true.
	GPUOCSPURL string `hcl:"gpu_ocsp_url"`
}

// Plugin is the agent node attestor.
type Plugin struct {
	nodeattestorv1.UnimplementedNodeAttestorServer
	configv1.UnimplementedConfigServer

	mtx         sync.RWMutex
	cfg         *Config
	trustDomain string
	stapler     *gpuattest.Stapler // nil: no OCSP stapling
	logger      hclog.Logger
	collector   evidence.TDXCollector

	// Test hooks of the OCSP stapling (zero: agentkit's client, the embedded NVIDIA root, the wall clock).
	ocspHooks agentkit.Hooks
}

// New returns the plugin with the platform collector (NVML + configfs-tsm or /dev/tdx_guest on Linux), which logs
// the quote's source and size at debug level through the plugin's logger.
func New() *Plugin {
	p := NewWithCollector(nil)
	p.collector = tdxcollector.NewWithLog(func(msg string, args ...any) { p.log().Debug(msg, args...) })
	return p
}

func (p *Plugin) log() hclog.Logger {
	p.mtx.RLock()
	defer p.mtx.RUnlock()
	return p.logger
}

// NewWithCollector returns the plugin with a given collector (tests, other platforms).
func NewWithCollector(c evidence.TDXCollector) *Plugin {
	return &Plugin{collector: c, logger: hclog.NewNullLogger()}
}

// SetOCSPHooks replaces the HTTP client and the verifier of the OCSP stapling before Configure, so that tests (here
// and in internal/crosscheck) point the agent at a local responder with a fixed clock. The plugin binary never calls
// it; the package is internal to this module.
func (p *Plugin) SetOCSPHooks(h agentkit.Hooks) { p.ocspHooks = h }

// SetLogger is called by the plugin framework.
func (p *Plugin) SetLogger(l hclog.Logger) {
	p.mtx.Lock()
	p.logger = l
	p.mtx.Unlock()
	l.Info("plugin loaded", version.LogArgs(PluginName)...)
}

func parseConfig(core *configv1.CoreConfiguration, text string) (*Config, error) {
	if core == nil || core.TrustDomain == "" || len(core.TrustDomain) > evidence.MaxTrustDomainLen {
		return nil, status.Error(codes.InvalidArgument, "trust domain missing from core configuration (or longer than 255 bytes)")
	}
	c := new(Config)
	if err := pluginconf.Decode(text, c); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "plugin configuration: %v", err)
	}
	if err := c.ocsp().Check(); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "plugin configuration: %v", err)
	}
	return c, nil
}

func (c *Config) ocsp() agentkit.OCSP { return agentkit.OCSP{Enabled: c.GPUOCSP, URL: c.GPUOCSPURL} }

// Configure applies plugin_data.
func (p *Plugin) Configure(_ context.Context, req *configv1.ConfigureRequest) (*configv1.ConfigureResponse, error) {
	c, err := parseConfig(req.CoreConfiguration, req.HclConfiguration)
	if err != nil {
		return nil, err
	}
	p.mtx.Lock()
	p.cfg, p.trustDomain, p.stapler = c, req.CoreConfiguration.TrustDomain, c.ocsp().Stapler(p.ocspHooks)
	p.mtx.Unlock()
	return &configv1.ConfigureResponse{}, nil
}

// Validate checks plugin_data without applying it.
func (p *Plugin) Validate(_ context.Context, req *configv1.ValidateRequest) (*configv1.ValidateResponse, error) {
	if _, err := parseConfig(req.CoreConfiguration, req.HclConfiguration); err != nil { // invalid configuration: a valid answer
		return &configv1.ValidateResponse{Valid: false, Notes: []string{status.Convert(err).Message()}}, nil //nolint:nilerr // see above
	}
	return &configv1.ValidateResponse{Valid: true}, nil
}

// AidAttestation sends the hello, then answers the challenge with the evidence.
func (p *Plugin) AidAttestation(stream nodeattestorv1.NodeAttestor_AidAttestationServer) error {
	p.mtx.RLock()
	configured, td, stapler := p.cfg != nil, p.trustDomain, p.stapler
	p.mtx.RUnlock()
	if !configured {
		return status.Error(codes.FailedPrecondition, "not configured")
	}
	hello, err := json.Marshal(evidence.Hello{Version: evidence.Version})
	if err != nil {
		return status.Errorf(codes.Internal, "encode hello: %v", err)
	}
	if err := stream.Send(&nodeattestorv1.PayloadOrChallengeResponse{Data: &nodeattestorv1.PayloadOrChallengeResponse_Payload{Payload: hello}}); err != nil {
		return err
	}
	ch, err := stream.Recv()
	if err != nil {
		return err
	}
	if len(ch.GetChallenge()) != evidence.ChallengeSize {
		return status.Errorf(codes.InvalidArgument, "challenge is %d bytes, want %d", len(ch.GetChallenge()), evidence.ChallengeSize)
	}
	ev, err := evidence.CollectTDX(p.collector, td, ch.GetChallenge(), agentkit.Options(stream.Context(), stapler, p.log())...)
	if err != nil {
		return status.Errorf(codes.Internal, "collect evidence: %v", err)
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return status.Errorf(codes.Internal, "encode evidence: %v", err)
	}
	p.log().Debug("evidence collected", "gpus", len(ev.GPUs), "bytes", len(raw))
	return stream.Send(&nodeattestorv1.PayloadOrChallengeResponse{Data: &nodeattestorv1.PayloadOrChallengeResponse_ChallengeResponse{ChallengeResponse: raw}})
}
