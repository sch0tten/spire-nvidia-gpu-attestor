// Package gpuserver is the server half of the GPU-only node attestor nvidia_gpu: it issues a challenge, verifies every
// NVIDIA GPU's attestation report against NVIDIA's root and the challenge, appraises each GPU's firmware against
// vendor/owner reference values (pkg/gpuattest, the same code as nvidia_gpu_snp) and returns the agent ID and
// selectors. There is no CPU TEE evidence: what a pass proves, and the larger list of what it does not, is in
// docs/DESIGN.md §11. Every node it admits carries the selector tee:none.
package gpuserver

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/spiffe/spire-plugin-sdk/pluginsdk"
	nodeattestorv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/nodeattestor/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/pluginconf"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/serverkit"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/version"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/gpuattest"
)

// PluginName is the selector type and the agent-ID path segment.
const PluginName = "nvidia_gpu"

// NoTEEWarning is logged at every Configure and returned by Validate.
const NoTEEWarning = "nvidia_gpu attests GPUs only (no CPU TEE): a pass shows that genuine NVIDIA GPUs running the " +
	"reference firmware answered this challenge, not where they are installed nor what software drives them. Whoever " +
	"controls the machine (the host operator) can run the agent, relay a genuine GPU's answer and receive the identity: " +
	"do not release data or keys to an nvidia_gpu identity that the host operator must not have (docs/DESIGN.md §11)"

var _ pluginsdk.NeedsLogger = (*Plugin)(nil)

// Config is the HCL plugin_data.
type Config struct {
	// Reference values (JSON): vendor values (nvidia/rim/<id>, cmd/nvgpu-refvals fetch) and owner values
	// (owner/nvidia/rim/<id>, cmd/nvgpu-refvals enroll). Same files and rules as nvidia_gpu_snp.
	ReferenceValues []string `hcl:"reference_values"`
	// Minimum number of GPUs (default 1, at most evidence.MaxGPUs). Every GPU present must pass.
	MinGPUs int `hcl:"min_gpus"`
	// Optional allow-list of GPU device identities (the serial of the GSP BROM certificate, as the gpu:device
	// selector shows it). When set, every GPU presented must be in it: for a fleet of known cards.
	AllowedGPUDevices []string `hcl:"allowed_gpu_devices"`
	// Send the refusal reason to the attesting agent (lab use); default: a reference, the reason in the server log.
	DetailedRefusals bool `hcl:"detailed_refusals"`
	// "refuse" (default) or "report" for measured non-zero GPU blocks no reference value covers (DESIGN §8, decision 7).
	UncoveredBlocks string `hcl:"uncovered_blocks"`
	// "fallback" (default) or "supplement" for owner values next to NVIDIA's VBIOS value (as for nvidia_gpu_snp).
	OwnerValues string `hcl:"owner_values"`
	// "off" (default), "accept" or "require" for NVIDIA's OCSP responses stapled by the agent (as for nvidia_gpu_snp).
	GPUOCSP string `hcl:"gpu_ocsp"`
}

type configured struct {
	trustDomain      string
	gpus             *gpuattest.Appraiser
	devices          map[string]bool // nil: any device
	detailedRefusals bool
}

// Plugin is the server node attestor.
type Plugin struct {
	nodeattestorv1.UnimplementedNodeAttestorServer
	configv1.UnimplementedConfigServer

	mtx    sync.RWMutex
	cfg    *configured
	logger hclog.Logger

	// Test hooks: production uses a random challenge and the wall clock.
	challenge        func() ([]byte, error)
	now              func() time.Time
	challengeTimeout time.Duration
}

// DefaultChallengeTimeout bounds the time between the challenge and its response (serverkit).
const DefaultChallengeTimeout = serverkit.DefaultChallengeTimeout

// New returns a plugin with production defaults.
func New() *Plugin {
	return &Plugin{
		logger:           hclog.NewNullLogger(),
		challenge:        serverkit.NewChallenge,
		now:              time.Now,
		challengeTimeout: DefaultChallengeTimeout,
	}
}

// SetLogger is called by the plugin framework.
func (p *Plugin) SetLogger(l hclog.Logger) {
	p.logger = l
	l.Info("plugin loaded", version.LogArgs(PluginName)...)
}

// SetReplayHooks replaces the challenge source and the clock, so that tests in other packages can replay a recorded
// attestation (internal/crosscheck). Production never calls it; the package is internal to this module.
func (p *Plugin) SetReplayHooks(challenge func() ([]byte, error), now func() time.Time) {
	p.challenge, p.now = challenge, now
}

func (p *Plugin) build(core *configv1.CoreConfiguration, text string) (*configured, []string, error) {
	if core == nil || core.TrustDomain == "" || len(core.TrustDomain) > evidence.MaxTrustDomainLen {
		return nil, nil, errors.New("trust domain missing from core configuration")
	}
	c := new(Config)
	present, err := pluginconf.DecodeKeys(text, c)
	if err != nil {
		return nil, nil, fmt.Errorf("plugin_data: %w", err)
	}
	if len(c.ReferenceValues) == 0 {
		return nil, nil, errors.New("plugin_data: reference_values required")
	}
	gs := serverkit.GPUSettings{ReferenceValues: c.ReferenceValues, MinGPUs: c.MinGPUs, UncoveredBlocks: c.UncoveredBlocks,
		OwnerValues: c.OwnerValues, OCSP: c.GPUOCSP}
	if err := gs.Check(); err != nil {
		return nil, nil, err
	}
	var devices map[string]bool
	if present["allowed_gpu_devices"] {
		if len(c.AllowedGPUDevices) == 0 {
			// a list rendered from an empty variable must not silently allow every device
			return nil, nil, errors.New("allowed_gpu_devices is present but empty (remove it to allow any device)")
		}
		devices = map[string]bool{}
		for _, d := range c.AllowedGPUDevices {
			d = strings.ToUpper(strings.TrimSpace(d))
			if _, err := hex.DecodeString(d); err != nil || d == "" || len(d) > 64 {
				return nil, nil, fmt.Errorf("allowed_gpu_devices: %q is not a certificate serial in hex", d)
			}
			devices[d] = true
		}
	}
	refs, err := gs.LoadRefs()
	if err != nil {
		return nil, nil, err
	}
	ga, err := gs.Appraiser(refs, p.now)
	if err != nil {
		return nil, nil, err
	}
	return &configured{core.TrustDomain, ga, devices, c.DetailedRefusals}, append([]string{NoTEEWarning}, gs.Warnings()...), nil
}

// Configure applies plugin_data atomically.
func (p *Plugin) Configure(_ context.Context, req *configv1.ConfigureRequest) (*configv1.ConfigureResponse, error) {
	cfg, warnings, err := p.build(req.CoreConfiguration, req.HclConfiguration)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	for _, w := range warnings {
		p.logger.Warn(w)
	}
	p.mtx.Lock()
	p.cfg = cfg
	p.mtx.Unlock()
	return &configv1.ConfigureResponse{}, nil
}

// Validate checks plugin_data (including that every file it names loads) without applying it.
func (p *Plugin) Validate(_ context.Context, req *configv1.ValidateRequest) (*configv1.ValidateResponse, error) {
	_, warnings, err := p.build(req.CoreConfiguration, req.HclConfiguration)
	if err != nil { // an invalid configuration is a valid answer, not an RPC failure
		return &configv1.ValidateResponse{Valid: false, Notes: []string{err.Error()}}, nil //nolint:nilerr // see above
	}
	return &configv1.ValidateResponse{Valid: true, Notes: warnings}, nil
}

func (p *Plugin) getConfig() (*configured, error) {
	p.mtx.RLock()
	defer p.mtx.RUnlock()
	if p.cfg == nil {
		return nil, status.Error(codes.FailedPrecondition, "not configured")
	}
	return p.cfg, nil
}

// Attest runs payload -> challenge -> response -> attributes (serverkit.Exchange).
func (p *Plugin) Attest(stream nodeattestorv1.NodeAttestor_AttestServer) error {
	cfg, err := p.getConfig()
	if err != nil {
		return err
	}
	return serverkit.Exchange[*evidence.GPUOnlyEvidence]{
		Name:   PluginName,
		Note:   " (GPU-only, tee none)",
		Logger: p.logger,
		CheckHello: func(raw []byte) error {
			_, err := evidence.DecodeGPUOnlyHello(raw)
			return err
		},
		Challenge: p.challenge,
		Timeout:   p.challengeTimeout,
		Decode:    evidence.DecodeGPUOnly,
		Appraise: func(ch []byte, ev *evidence.GPUOnlyEvidence) (*nodeattestorv1.AgentAttributes, error) {
			return p.appraise(cfg, ch, ev)
		},
		DetailedRefusals: cfg.detailedRefusals,
	}.Run(stream)
}

// MaxReasonLen bounds a refusal reason in the log and in the gRPC status (serverkit).
const MaxReasonLen = serverkit.MaxReasonLen

// AgentIDOf is the agent-ID path segment for a set of GPU device identities: the first 16 bytes of SHA-256 over the
// sorted identities. It names the set of cards, so the same cards attest as the same agent wherever they are
// presented from (there is no launch or platform identity without a CPU TEE); spire-server agent ban therefore bans
// this card set.
func AgentIDOf(devices []string) string {
	s := append([]string(nil), devices...)
	sort.Strings(s)
	h := sha256.New()
	h.Write([]byte("spire-nvidia-gpu-attestor/nvidia_gpu/agent-id"))
	for _, d := range s {
		writeLV(h, []byte(d))
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

func writeLV(h io.Writer, b []byte) {
	var l [8]byte
	binary.BigEndian.PutUint64(l[:], uint64(len(b)))
	_, _ = h.Write(l[:])
	_, _ = h.Write(b)
}

func (p *Plugin) appraise(cfg *configured, ch []byte, ev *evidence.GPUOnlyEvidence) (*nodeattestorv1.AgentAttributes, error) {
	g, err := cfg.gpus.AppraiseChallenge(ev.GPUs, cfg.trustDomain, ch)
	if err != nil {
		return nil, err
	}
	var devices []string
	for i, gpu := range g.GPUs {
		d := gpuattest.DeviceSelectorValue(gpu.Facts.DeviceID)
		if d == "" {
			return nil, fmt.Errorf("GPU %d has no device identity", i)
		}
		if cfg.devices != nil && !cfg.devices[d] {
			return nil, fmt.Errorf("GPU %d device %s is not in allowed_gpu_devices", i, d)
		}
		devices = append(devices, d)
	}
	serverkit.LogUncovered(p.logger, g.GPUs)
	serverkit.LogOCSP(p.logger, g.GPUs)
	values := append([]string{"tee:none"}, g.Selectors...) // gpu:device:<serial> per card is among them
	sort.Strings(values)
	return &nodeattestorv1.AgentAttributes{
		SpiffeId:       fmt.Sprintf("spiffe://%s/spire/agent/%s/%s", cfg.trustDomain, PluginName, AgentIDOf(devices)),
		SelectorValues: values,
		CanReattest:    true,
	}, nil
}
