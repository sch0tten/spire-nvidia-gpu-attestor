// Package server is the server half of the nvidia_gpu_snp node attestor: it issues the challenge, verifies the SEV-SNP report and
// every NVIDIA GPU's evidence, appraises each GPU against vendor/owner reference values and returns the agent ID and
// selectors.
package server

import (
	"context"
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
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/serverkit"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/version"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/gpuattest"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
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
	// AMD's certificate revocation list for the product line (DER or PEM, from cmd/snp-crl fetch). Optional. When set,
	// the list must be signed by the ARK, must be current at every attestation and must not list the ASK; a list past
	// its nextUpdate refuses every attestation until a fresh one is fetched and the server restarted (DESIGN §14).
	AmdCRL string `hcl:"amd_crl"`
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
	// How owner values (owner/nvidia/rim/<VBIOS RIM id>) are used: "fallback" (default: only for a VBIOS NVIDIA
	// publishes no usable value for) or "supplement" (also checked on top of NVIDIA's VBIOS value: every block the
	// owner value lists must match too, blocks only it covers count as covered and give gpu:coverage:supplemented;
	// it never replaces or relaxes a vendor digest). DESIGN §4.
	OwnerValues string `hcl:"owner_values"`
	// Revocation check of the GPU certificate chains with NVIDIA's OCSP responses, which the agent fetches for the
	// attestation and staples (its gpu_ocsp = true): "off" (default), "accept" (verified when stapled; a node
	// without them is admitted without the selector gpu:ocsp:good) or "require". DESIGN §14.
	GPUOCSP string `hcl:"gpu_ocsp"`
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
	newSNP        func(c *Config, now func() time.Time) (v snp.Verifier, warnings []string, err error)
	decode        func(raw []byte) (*evidence.Evidence, error)
	gpuNonceFor   func(trustDomain string, challenge []byte, gpuIndex int) []byte
	reportDataFor func(trustDomain string, challenge []byte, gpus []nvgpu.Evidence) []byte
	challenge     func() ([]byte, error)
	now           func() time.Time
	// challengeTimeout is how long a challenge stays answerable (DefaultChallengeTimeout).
	challengeTimeout time.Duration
}

// DefaultChallengeTimeout bounds the time between the challenge and its response (serverkit).
const DefaultChallengeTimeout = serverkit.DefaultChallengeTimeout

// New returns a plugin with production defaults.
func New() *Plugin {
	return &Plugin{
		logger:           hclog.NewNullLogger(),
		newSNP:           productionVerifier,
		decode:           evidence.Decode,
		gpuNonceFor:      func(td string, ch []byte, _ int) []byte { return evidence.GPUNonce(td, ch) },
		reportDataFor:    evidence.SNPReportData,
		challenge:        serverkit.NewChallenge,
		now:              time.Now,
		challengeTimeout: DefaultChallengeTimeout,
	}
}

// CRLWarnBefore: Configure warns when the AMD CRL stops being current within this time.
const CRLWarnBefore = 7 * 24 * time.Hour

// productionVerifier loads the offline VCEK store and, when amd_crl is set, AMD's revocation list. The list's
// signature is verified here, and a list that already names the configured ASK is a configuration error; whether the
// list is current is checked at every attestation (pkg/snp), so a list that has expired gives a warning here and
// refusals later, like Intel's collateral.
func productionVerifier(c *Config, now func() time.Time) (snp.Verifier, []string, error) {
	prod, err := snp.ProductByName(c.AmdProduct)
	if err != nil {
		return nil, nil, err
	}
	v, err := snp.NewCertVerifierFromFiles(c.VcekPath, c.AskPath, c.ArkPath, prod)
	if err != nil {
		return nil, nil, err
	}
	v.Clock = now
	// The chain the reports are verified against is go-sev-guest's built-in ARK and ASK of amd_product
	// (snp.CRLSubject says why the files alone do not decide it).
	ark, _, chainErr := v.CRLSubject()
	if c.AmdCRL == "" {
		if chainErr != nil {
			// Not an error: a v0.2.0 configuration keeps working, and a report is refused or admitted as before.
			return v, []string{fmt.Sprintf("vcek_path, ask_path and ark_path are not AMD's chain of amd_product %q (%v): reports "+
				"are verified against AMD's ARK and ASK of the product line, which the server carries, and not against "+
				"other certificates in these files", c.AmdProduct, chainErr)}, nil
		}
		return v, nil, nil
	}
	// The list is verified against, and looked up for, that chain: ark_path, ask_path and vcek_path must be it.
	if chainErr != nil {
		return nil, nil, fmt.Errorf("amd_crl needs ark_path, ask_path and vcek_path to be AMD's chain of amd_product %q: %w", c.AmdProduct, chainErr)
	}
	list, err := snp.LoadCRL(c.AmdCRL, ark.Raw)
	if err != nil {
		return nil, nil, fmt.Errorf("amd_crl: %w", err)
	}
	// A list that names the ASK stops the server whether or not the list is still current.
	if err := v.UseCRL(list); err != nil {
		return nil, nil, fmt.Errorf("amd_crl: %w", err)
	}
	at := now()
	if stale := v.CRL.Current(at); stale != nil {
		return v, []string{fmt.Sprintf("amd_crl is not current (%v): every SNP attestation fails until a fresh list is "+
			"fetched (snp-crl fetch) and the server restarted", stale)}, nil
	}
	var warnings []string
	if _, next := v.CRL.Window(); next.Sub(at) < CRLWarnBefore {
		warnings = append(warnings, fmt.Sprintf("amd_crl stops being current in %s (%s): fetch a fresh list before then",
			next.Sub(at).Round(time.Minute), next.UTC().Format(time.RFC3339)))
	}
	return v, warnings, nil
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
	gs := serverkit.GPUSettings{ReferenceValues: c.ReferenceValues, MinGPUs: c.MinGPUs, UncoveredBlocks: c.UncoveredBlocks,
		OwnerValues: c.OwnerValues, OCSP: c.GPUOCSP}
	if err := gs.Check(); err != nil {
		return nil, nil, err
	}
	warnings = append(warnings, gs.Warnings()...)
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
	refs, err := gs.LoadRefs()
	if err != nil {
		return nil, nil, err
	}
	sv, snpWarnings, err := p.newSNP(c, p.now)
	if err != nil {
		return nil, nil, fmt.Errorf("SNP verifier: %w", err)
	}
	warnings = append(warnings, snpWarnings...)
	ga, err := gs.Appraiser(refs, p.now)
	if err != nil {
		return nil, nil, err
	}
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

// Attest runs payload -> challenge -> response -> attributes (serverkit.Exchange).
func (p *Plugin) Attest(stream nodeattestorv1.NodeAttestor_AttestServer) error {
	cfg, err := p.getConfig()
	if err != nil {
		return err
	}
	return serverkit.Exchange[*evidence.Evidence]{
		Name:   PluginName,
		Logger: p.logger,
		CheckHello: func(raw []byte) error {
			_, err := evidence.DecodeHello(raw)
			return err
		},
		Challenge: p.challenge,
		Timeout:   p.challengeTimeout,
		Decode:    p.decode,
		Appraise: func(ch []byte, ev *evidence.Evidence) (*nodeattestorv1.AgentAttributes, error) {
			return p.appraise(cfg, ch, ev)
		},
		DetailedRefusals: cfg.detailedRefusals,
	}.Run(stream)
}

// MaxReasonLen bounds a refusal reason in the log and in the gRPC status (serverkit).
const MaxReasonLen = serverkit.MaxReasonLen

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
	if s.Policy.Debug {
		return nil, fmt.Errorf("SNP guest policy %#x: DEBUG is allowed (the host can read and change the guest)", s.PolicyRaw)
	}
	if s.Policy.MigrateMA {
		return nil, fmt.Errorf("SNP guest policy %#x: MIGRATE_MA is allowed (a migration agent)", s.PolicyRaw)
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
	serverkit.LogUncovered(p.logger, g.GPUs, "report_id", s.ReportID)
	serverkit.LogOCSP(p.logger, g.GPUs, "report_id", s.ReportID)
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
