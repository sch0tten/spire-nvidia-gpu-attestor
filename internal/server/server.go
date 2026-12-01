// Package server is the server half of the node attestor: it issues the challenge, verifies the SEV-SNP report and
// every NVIDIA GPU's evidence, appraises each GPU against vendor/owner reference values and returns the agent ID and
// selectors.
package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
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
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/gpuattest"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/refvals"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/snp"
)

// PluginName is the selector type and the agent-ID path segment.
const PluginName = "nvidia_gpu_snp"

var _ pluginsdk.NeedsLogger = (*Plugin)(nil)

// Config is the HCL plugin_data.
type Config struct {
	// Reference values (JSON): vendor values (nvidia/rim/<id>, from NVIDIA's RIM service: cmd/nvgpu-refvals fetch)
	// and owner values (owner/nvidia/rim/<id>, the operator's own enrolment: cmd/nvgpu-refvals enroll).
	ReferenceValues []string `hcl:"reference_values"`
	// AMD certificates (PEM or DER) of the offline VCEK store: one chip and TCB.
	VcekPath string `hcl:"vcek_path"`
	AskPath  string `hcl:"ask_path"`
	ArkPath  string `hcl:"ark_path"`
	// AMD product: milan | genoa | siena | bergamo | turin. Siena/Bergamo need it (see pkg/snp).
	AmdProduct string `hcl:"amd_product"`
	// Minimum number of GPUs (default 1, at most evidence.MaxGPUs). Every GPU present must pass.
	MinGPUs int `hcl:"min_gpus"`
	// SNP launch measurements (96 hex digits) allowed to attest. Required, unless AllowAnySNPMeasurement is set. A
	// measurement names the guest image, and so rules out a relay of GPU evidence by other guest software, only for a
	// measured direct boot with the root filesystem's dm-verity root hash on the measured command line (DESIGN §1).
	AllowedSNPMeasurements []string `hcl:"allowed_snp_measurements"`
	// Accept any launch measurement (it is still emitted as a selector for entries to pin). Logged as a warning.
	AllowAnySNPMeasurement bool `hcl:"allow_any_snp_measurement"`
	// Optional allow-lists for the SNP report's launch identity fields (hex). When a list is set, the report's field must
	// be in it; a zero value, or an empty list, is refused at configuration. These fields are launch inputs supplied by
	// whoever launches the guest: host_data is an arbitrary label, and an ID block shows only that the holder of the
	// pinned ID key signed this measurement. Neither makes the guest image part of the evidence (DESIGN §1).
	AllowedHostData         []string `hcl:"allowed_host_data"`          // 32 bytes
	AllowedIDKeyDigests     []string `hcl:"allowed_id_key_digests"`     // 48 bytes
	AllowedAuthorKeyDigests []string `hcl:"allowed_author_key_digests"` // 48 bytes
	AllowedFamilyIDs        []string `hcl:"allowed_family_ids"`         // 16 bytes
	AllowedImageIDs         []string `hcl:"allowed_image_ids"`          // 16 bytes
	// Send the refusal reason to the attesting agent (lab use). Default: the agent gets a reference, the reason is
	// logged by the server under it (the caller is unauthenticated; reasons disclose the server's policy).
	DetailedRefusals bool `hcl:"detailed_refusals"`
	// What to do with measured non-zero GPU blocks that no reference value covers: "refuse" (default) or "report"
	// (accept, log them at Info and emit gpu:coverage:partial). DESIGN §8, decision 7.
	UncoveredBlocks string `hcl:"uncovered_blocks"`
}

type configured struct {
	trustDomain string
	gpus        *gpuattest.Appraiser
	snp         snp.Verifier
	allowed     map[string]bool            // nil: any (allow_any_snp_measurement)
	identity    map[string]map[string]bool // selector name (host_data, …) -> allowed values; absent: not pinned
	// detailedRefusals sends refusal reasons to the agent (detailed_refusals)
	detailedRefusals bool
}

// identityField is one SNP launch identity field (a launch input, not an image identity): selector name, key, size, value.
type identityField struct {
	name, key string
	size      int
	list      func(c *Config) []string
	value     func(r *snp.Result) string
}

var identityFields = []identityField{
	{"host_data", "allowed_host_data", 32, func(c *Config) []string { return c.AllowedHostData }, func(r *snp.Result) string { return r.HostData }},
	{"id_key_digest", "allowed_id_key_digests", 48, func(c *Config) []string { return c.AllowedIDKeyDigests }, func(r *snp.Result) string { return r.IDKeyDigest }},
	{"author_key_digest", "allowed_author_key_digests", 48, func(c *Config) []string { return c.AllowedAuthorKeyDigests }, func(r *snp.Result) string { return r.AuthorKeyDigest }},
	{"family_id", "allowed_family_ids", 16, func(c *Config) []string { return c.AllowedFamilyIDs }, func(r *snp.Result) string { return r.FamilyID }},
	{"image_id", "allowed_image_ids", 16, func(c *Config) []string { return c.AllowedImageIDs }, func(r *snp.Result) string { return r.ImageID }},
}

// Plugin is the server node attestor.
type Plugin struct {
	nodeattestorv1.UnimplementedNodeAttestorServer
	configv1.UnimplementedConfigServer

	mtx        sync.RWMutex
	cfg        *configured
	logger     hclog.Logger
	warnedBare sync.Map // measurements already noted (report without host_data and ID block)

	// Test hooks. Production: certificates from files, random challenge, wall clock, wire format 2 (evidence.Decode,
	// GPUNonce and SNPReportData with the trust domain). Tests of the M2 recordings swap in format 1.
	newSNP        func(c *Config, now func() time.Time) (snp.Verifier, error)
	decode        func(raw []byte) (*evidence.Evidence, error)
	gpuNonceFor   func(trustDomain string, challenge []byte, gpuIndex int) []byte
	reportDataFor func(trustDomain string, challenge []byte, gpus []nvgpu.Evidence) []byte
	challenge     func() ([]byte, error)
	now           func() time.Time
	// challengeTimeout is how long a challenge stays answerable (DefaultChallengeTimeout).
	challengeTimeout time.Duration
}

// DefaultChallengeTimeout bounds the time between the challenge and its response. Collecting the evidence takes
// ~0.1 s per attestation on the lab's hardware; a minute leaves room for slow NVML initialisation on large nodes.
const DefaultChallengeTimeout = time.Minute

// New returns a plugin with production defaults.
func New() *Plugin {
	return &Plugin{
		logger: hclog.NewNullLogger(),
		newSNP: func(c *Config, now func() time.Time) (snp.Verifier, error) {
			prod, err := snp.ProductByName(c.AmdProduct)
			if err != nil {
				return nil, err
			}
			v, err := snp.NewCertVerifierFromFiles(c.VcekPath, c.AskPath, c.ArkPath, prod)
			if err != nil {
				return nil, err
			}
			v.Clock = now
			return v, nil
		},
		decode:        evidence.Decode,
		gpuNonceFor:   func(td string, ch []byte, _ int) []byte { return evidence.GPUNonce(td, ch) },
		reportDataFor: evidence.SNPReportData,
		challenge: func() ([]byte, error) {
			b := make([]byte, evidence.ChallengeSize)
			_, err := rand.Read(b)
			return b, err
		},
		now:              time.Now,
		challengeTimeout: DefaultChallengeTimeout,
	}
}

// SetLogger is called by the plugin framework.
func (p *Plugin) SetLogger(l hclog.Logger) { p.logger = l }

// build parses and checks a configuration and loads everything it names. Configure and Validate share it.
func (p *Plugin) build(core *configv1.CoreConfiguration, text string) (*configured, []string, error) {
	var warnings []string
	if core == nil || core.TrustDomain == "" || len(core.TrustDomain) > evidence.MaxTrustDomainLen {
		return nil, nil, errors.New("trust domain missing from core configuration")
	}
	c := new(Config)
	present, err := pluginconf.DecodeKeys(text, c)
	if err != nil {
		return nil, nil, fmt.Errorf("plugin_data: %w", err)
	}
	var missing []string
	for k, v := range map[string]string{"vcek_path": c.VcekPath, "ask_path": c.AskPath, "ark_path": c.ArkPath, "amd_product": c.AmdProduct} {
		if v == "" {
			missing = append(missing, k)
		}
	}
	if len(c.ReferenceValues) == 0 {
		missing = append(missing, "reference_values")
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return nil, nil, fmt.Errorf("plugin_data: %s required", strings.Join(missing, ", "))
	}
	switch c.UncoveredBlocks {
	case "", "refuse", "report":
	default:
		return nil, nil, fmt.Errorf("uncovered_blocks = %q: want \"refuse\" (default) or \"report\"", c.UncoveredBlocks)
	}
	if c.MinGPUs < 0 || c.MinGPUs > evidence.MaxGPUs {
		return nil, nil, fmt.Errorf("min_gpus = %d: want 0-%d (0 means 1)", c.MinGPUs, evidence.MaxGPUs)
	}
	var allowed map[string]bool
	switch {
	case len(c.AllowedSNPMeasurements) > 0 && c.AllowAnySNPMeasurement:
		return nil, nil, errors.New("set allowed_snp_measurements or allow_any_snp_measurement, not both")
	case len(c.AllowedSNPMeasurements) > 0:
		allowed = map[string]bool{}
		for _, m := range c.AllowedSNPMeasurements {
			m = strings.ToLower(strings.TrimSpace(m))
			if b, err := hex.DecodeString(m); err != nil || len(b) != 48 {
				return nil, nil, fmt.Errorf("allowed_snp_measurements: %q is not a 48-byte launch measurement in hex", m)
			}
			allowed[m] = true
		}
	case c.AllowAnySNPMeasurement:
		warnings = append(warnings, "allow_any_snp_measurement = true: any SEV-SNP launch can attest; entries must pin "+
			"snp:measurement (of a measured direct boot, to name the guest image), or GPU evidence relayed by untrusted guest "+
			"software is accepted. allowed_id_key_digests then limits launches to measurements the ID key holder signed")
	default:
		return nil, nil, errors.New("allowed_snp_measurements is required (or set allow_any_snp_measurement = true " +
			"and pin snp:measurement in every entry)")
	}
	identity := map[string]map[string]bool{}
	for _, f := range identityFields {
		vals := f.list(c)
		if len(vals) == 0 {
			if present[f.key] {
				// a list rendered from an empty variable must not silently drop the pin
				return nil, nil, fmt.Errorf("%s is present but empty (remove it to leave %s unpinned)", f.key, f.name)
			}
			continue
		}
		identity[f.name] = map[string]bool{}
		for _, v := range vals {
			v = strings.ToLower(strings.TrimSpace(v))
			if b, err := hex.DecodeString(v); err != nil || len(b) != f.size {
				return nil, nil, fmt.Errorf("%s: %q is not %d bytes in hex", f.key, v, f.size)
			}
			if strings.Trim(v, "0") == "" {
				return nil, nil, fmt.Errorf("%s: an all-zero value means the launch did not set %s; it cannot be allowed", f.key, f.name)
			}
			identity[f.name][v] = true
		}
	}
	// Whatever is pinned: the plugin cannot tell from the evidence whether a measurement names the guest image.
	warnings = append(warnings, "the allowed SNP launch measurements identify the guest image only if they are measured "+
		"direct boots (kernel hashes) with the root filesystem's dm-verity root hash on the measured command line; "+
		"otherwise they name the firmware and vCPU configuration, and whoever controls the guest disk controls the software "+
		"that binds GPU evidence to the VM. host_data and an ID block do not change that: the launching host supplies both "+
		"(docs/DESIGN.md §1). The plugin cannot check which kind these measurements are")
	refs, err := refvals.Load(c.ReferenceValues...)
	if err != nil {
		return nil, nil, fmt.Errorf("reference_values: %w", err)
	}
	if len(refs) == 0 {
		return nil, nil, errors.New("reference_values: no reference value in the files")
	}
	sv, err := p.newSNP(c, p.now)
	if err != nil {
		return nil, nil, fmt.Errorf("SNP verifier: %w", err)
	}
	ga, err := gpuattest.New(refs)
	if err != nil {
		return nil, nil, fmt.Errorf("GPU appraiser: %w", err)
	}
	ga.Verifier.Clock = p.now
	if c.MinGPUs > 0 {
		ga.MinGPUs = c.MinGPUs
	}
	ga.AllowUncovered = c.UncoveredBlocks == "report"
	return &configured{core.TrustDomain, ga, sv, allowed, identity, c.DetailedRefusals}, warnings, nil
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

// Attest runs payload -> challenge -> response -> attributes.
func (p *Plugin) Attest(stream nodeattestorv1.NodeAttestor_AttestServer) error {
	cfg, err := p.getConfig()
	if err != nil {
		return err
	}
	req, err := stream.Recv()
	if err != nil {
		return err
	}
	if _, err := evidence.DecodeHello(req.GetPayload()); err != nil {
		return status.Errorf(codes.InvalidArgument, "attestation payload: %s", bounded(err.Error()))
	}
	ch, err := p.challenge()
	if err != nil {
		return status.Errorf(codes.Internal, "challenge: %v", err)
	}
	if err := stream.Send(&nodeattestorv1.AttestResponse{Response: &nodeattestorv1.AttestResponse_Challenge{Challenge: ch}}); err != nil {
		return err
	}
	resp, err := p.recvWithin(stream, p.challengeTimeout)
	if err != nil {
		return err
	}
	ev, err := p.decode(resp.GetChallengeResponse())
	if err != nil {
		reason := bounded(err.Error()) // attacker-chosen bytes (a quoted JSON key) can be in it
		p.logger.Warn("node attestation refused", "reason", reason)
		return status.Errorf(codes.InvalidArgument, "challenge response: %s", reason)
	}
	attrs, err := p.appraise(cfg, ch, ev)
	if err != nil {
		ref := refusalRef()
		reason := bounded(err.Error())
		p.logger.Warn("node attestation refused", "ref", ref, "reason", reason)
		if cfg.detailedRefusals {
			return status.Errorf(codes.PermissionDenied, "attestation refused (ref %s): %s", ref, reason)
		}
		// The caller is not authenticated: the reason (which measurement, block or RIM id failed) stays in the
		// server log, under the reference the agent's log shows (DESIGN §8, decision 8).
		return status.Errorf(codes.PermissionDenied, "attestation refused (ref %s; the reason is in the SPIRE server log)", ref)
	}
	p.logger.Debug("node attested", "agent_id", attrs.SpiffeId, "selectors", strings.Join(attrs.SelectorValues, " "))
	return stream.Send(&nodeattestorv1.AttestResponse{Response: &nodeattestorv1.AttestResponse_AgentAttributes{AgentAttributes: attrs}})
}

// recvWithin receives the challenge response, or gives up after d: a challenge expires.
func (p *Plugin) recvWithin(stream nodeattestorv1.NodeAttestor_AttestServer, d time.Duration) (*nodeattestorv1.AttestRequest, error) {
	type result struct {
		req *nodeattestorv1.AttestRequest
		err error
	}
	c := make(chan result, 1)
	go func() {
		r, err := stream.Recv()
		c <- result{r, err}
	}()
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case r := <-c:
		return r.req, r.err
	case <-t.C:
		// returning ends the RPC; the pending Recv then returns and the goroutine exits
		return nil, status.Errorf(codes.DeadlineExceeded, "no challenge response within %s", d)
	}
}

// MaxReasonLen bounds a refusal reason in the log and in the gRPC status (recheck R3: a 1 MiB response used to make
// a 4 MiB log line).
const MaxReasonLen = 512

func bounded(s string) string {
	if len(s) <= MaxReasonLen {
		return s
	}
	return strings.ToValidUTF8(s[:MaxReasonLen], "") + fmt.Sprintf("… (%d bytes in all)", len(s))
}

func refusalRef() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (p *Plugin) appraise(cfg *configured, ch []byte, ev *evidence.Evidence) (*nodeattestorv1.AgentAttributes, error) {
	// GPU half first (pkg/gpuattest: no CPU-TEE code), then the SNP half, whose report_data must commit to the
	// exact GPU evidence just verified.
	g, err := cfg.gpus.Appraise(ev.GPUs, func(i int) []byte { return p.gpuNonceFor(cfg.trustDomain, ch, i) })
	if err != nil {
		return nil, err
	}
	s, err := cfg.snp.Verify(ev.SNPReport, p.reportDataFor(cfg.trustDomain, ch, ev.GPUs))
	if err != nil {
		return nil, fmt.Errorf("SNP: %w", err)
	}
	if s.Policy.Debug || s.Policy.MigrateMA {
		return nil, errors.New("SNP guest policy allows debug or a migration agent")
	}
	if s.Vmpl != 0 {
		return nil, fmt.Errorf("SNP report requested at VMPL %d, want 0", s.Vmpl)
	}
	if cfg.allowed != nil && !cfg.allowed[s.Measurement] {
		return nil, fmt.Errorf("SNP launch measurement %s is not in allowed_snp_measurements", s.Measurement)
	}
	if strings.Trim(s.ReportID, "0") == "" {
		return nil, errors.New("SNP report has no report ID")
	}
	var idSelectors []string
	for _, f := range identityFields {
		v := f.value(s)
		if allowed, pinned := cfg.identity[f.name]; pinned && !allowed[v] {
			return nil, fmt.Errorf("SNP %s %s is not in %s", f.name, v, f.key)
		}
		if strings.Trim(v, "0") != "" {
			idSelectors = append(idSelectors, "snp:"+f.name+":"+v)
		}
	}
	if s.IdentityZero() {
		if _, noted := p.warnedBare.LoadOrStore(s.Measurement, true); !noted {
			p.logger.Info("SNP report carries no host_data and no ID block (logged once per measurement): no ID key holder "+
				"approved this measurement; whether it names the guest image depends on how it was launched", "measurement", s.Measurement)
		}
	}
	for i, gpu := range g.GPUs {
		if len(gpu.Appraisal.Uncovered) > 0 {
			p.logger.Info("GPU measurements accepted with blocks no reference value covers (uncovered_blocks = report)",
				"report_id", s.ReportID, "gpu", i, "vbios_rim", gpu.Facts.VbiosRimID, "uncovered_blocks", fmt.Sprint(gpu.Appraisal.Uncovered))
		}
	}
	values := append([]string{
		"snp:measurement:" + s.Measurement,
		fmt.Sprintf("snp:policy:%#x", s.PolicyRaw),
	}, g.Selectors...)
	values = append(values, idSelectors...)
	sort.Strings(values)
	return &nodeattestorv1.AgentAttributes{
		SpiffeId:       fmt.Sprintf("spiffe://%s/spire/agent/%s/%s", cfg.trustDomain, PluginName, s.ReportID),
		SelectorValues: values,
		CanReattest:    true,
	}, nil
}
