// Package tdxserver is the server half of the nvidia_gpu_tdx node attestor: the nvidia_gpu_snp model with an Intel
// TDX quote as the CPU evidence. It issues the challenge, verifies the TDX quote (pkg/tdx, Intel collateral from
// files) and every NVIDIA GPU's evidence, appraises each GPU against vendor/owner reference values (pkg/gpuattest,
// unchanged) and returns the agent ID and selectors.
//
// The attestation exchange (hello, challenge, expiry, terse refusals) and the GPU settings are shared with the other
// two server plugins (internal/serverkit).
package tdxserver

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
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
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/tdx"
)

// PluginName is the selector type and the agent-ID path segment.
const PluginName = "nvidia_gpu_tdx"

var _ pluginsdk.NeedsLogger = (*Plugin)(nil)

// Config is the HCL plugin_data.
type Config struct {
	// Reference values (JSON), as for nvidia_gpu_snp.
	ReferenceValues []string `hcl:"reference_values"`
	// Intel collateral files (cmd/tdx-collateral fetch), one per platform family (FMSPC). Read at Configure only, never
	// fetched; attestations are refused once a file's TCB info, QE identity or CRLs pass their nextUpdate, until fresh
	// files are fetched and the server restarted (docs/DESIGN.md §12, refresh procedure).
	IntelCollateral []string `hcl:"intel_collateral"`
	// Minimum number of GPUs (default 1, at most evidence.MaxGPUs). Every GPU present must pass.
	MinGPUs int `hcl:"min_gpus"`
	// MRTD values (96 hex digits) allowed to attest. Required, unless AllowAnyMRTD is set. MRTD covers the TD's
	// initial memory, i.e. the TDVF firmware, not the guest kernel (docs/DESIGN.md §12).
	AllowedMRTDs []string `hcl:"allowed_mrtds"`
	// Accept any MRTD (still emitted as a selector). Logged as a warning.
	AllowAnyMRTD bool `hcl:"allow_any_mrtd"`
	// Optional allow-lists for the run-time measurement registers (hex, 48 bytes; zero allowed: an RTMR nothing
	// extended). With a TDVF that measures the boot, RTMR1 and RTMR2 cover the kernel, initrd and command line: they,
	// not MRTD, name the guest software.
	AllowedRTMR0 []string `hcl:"allowed_rtmr0"`
	AllowedRTMR1 []string `hcl:"allowed_rtmr1"`
	AllowedRTMR2 []string `hcl:"allowed_rtmr2"`
	AllowedRTMR3 []string `hcl:"allowed_rtmr3"`
	// Optional allow-lists for the TD's launch-time identity fields (hex, 48 bytes, non-zero), which whoever creates
	// the TD sets (like SNP host_data: launch inputs, not an image identity).
	AllowedMRConfigIDs    []string `hcl:"allowed_mr_config_ids"`
	AllowedMROwners       []string `hcl:"allowed_mr_owners"`
	AllowedMROwnerConfigs []string `hcl:"allowed_mr_owner_configs"`
	// TCB statuses accepted for the platform, the TDX module and the quoting enclave. Default ["UpToDate"]; must
	// include UpToDate; Revoked is never accepted.
	AllowedTCBStatuses []string `hcl:"allowed_tcb_statuses"`
	// As for nvidia_gpu_snp.
	DetailedRefusals bool   `hcl:"detailed_refusals"`
	UncoveredBlocks  string `hcl:"uncovered_blocks"`
	OwnerValues      string `hcl:"owner_values"`
	GPUOCSP          string `hcl:"gpu_ocsp"`
}

// QuoteVerifier is what the plugin needs from pkg/tdx, so tests can substitute it.
type QuoteVerifier interface {
	Verify(raw, expectedReportData []byte) (*tdx.Result, error)
}

type configured struct {
	trustDomain      string
	gpus             *gpuattest.Appraiser
	tdx              QuoteVerifier
	allowedMRTD      map[string]bool            // nil: any (allow_any_mrtd)
	pins             map[string]map[string]bool // selector name (rtmr0, mr_owner, …) -> allowed values; absent: not pinned
	detailedRefusals bool
}

// pinField is one optional allow-list: selector name, key, whether zero may be allowed, list and value.
type pinField struct {
	name, key string
	zeroOK    bool
	list      func(c *Config) []string
	value     func(r *tdx.Result) string
}

var pinFields = []pinField{
	{"rtmr0", "allowed_rtmr0", true, func(c *Config) []string { return c.AllowedRTMR0 }, func(r *tdx.Result) string { return r.RTMRs[0] }},
	{"rtmr1", "allowed_rtmr1", true, func(c *Config) []string { return c.AllowedRTMR1 }, func(r *tdx.Result) string { return r.RTMRs[1] }},
	{"rtmr2", "allowed_rtmr2", true, func(c *Config) []string { return c.AllowedRTMR2 }, func(r *tdx.Result) string { return r.RTMRs[2] }},
	{"rtmr3", "allowed_rtmr3", true, func(c *Config) []string { return c.AllowedRTMR3 }, func(r *tdx.Result) string { return r.RTMRs[3] }},
	{"mr_config_id", "allowed_mr_config_ids", false, func(c *Config) []string { return c.AllowedMRConfigIDs }, func(r *tdx.Result) string { return r.MRConfigID }},
	{"mr_owner", "allowed_mr_owners", false, func(c *Config) []string { return c.AllowedMROwners }, func(r *tdx.Result) string { return r.MROwner }},
	{"mr_owner_config", "allowed_mr_owner_configs", false, func(c *Config) []string { return c.AllowedMROwnerConfigs }, func(r *tdx.Result) string { return r.MROwnerConfig }},
}

// Plugin is the server node attestor.
type Plugin struct {
	nodeattestorv1.UnimplementedNodeAttestorServer
	configv1.UnimplementedConfigServer

	mtx    sync.RWMutex
	cfg    *configured
	logger hclog.Logger

	// Test hooks. Production: collateral from files with the pinned Intel root, random challenge, wall clock, wire
	// format 2 (evidence.DecodeTDX, GPUNonce, TDXReportData).
	newTDX        func(c *Config, now func() time.Time) (QuoteVerifier, []string, error)
	decode        func(raw []byte) (*evidence.TDXEvidence, error)
	gpuNonceFor   func(trustDomain string, challenge []byte, gpuIndex int) []byte
	reportDataFor func(trustDomain string, challenge []byte, gpus []nvgpu.Evidence) []byte
	challenge     func() ([]byte, error)
	now           func() time.Time
	// challengeTimeout is how long a challenge stays answerable.
	challengeTimeout time.Duration
}

// DefaultChallengeTimeout bounds the time between the challenge and its response (serverkit).
const DefaultChallengeTimeout = serverkit.DefaultChallengeTimeout

// CollateralWarnBefore: Configure warns when stored collateral stops being current within this time.
const CollateralWarnBefore = 7 * 24 * time.Hour

// New returns a plugin with production defaults.
func New() *Plugin {
	return &Plugin{
		logger:           hclog.NewNullLogger(),
		newTDX:           productionVerifier,
		decode:           evidence.DecodeTDX,
		gpuNonceFor:      func(td string, ch []byte, _ int) []byte { return evidence.GPUNonce(td, ch) },
		reportDataFor:    evidence.TDXReportData,
		challenge:        serverkit.NewChallenge,
		now:              time.Now,
		challengeTimeout: DefaultChallengeTimeout,
	}
}

// productionVerifier loads the collateral with the pinned Intel root and returns warnings about its freshness.
func productionVerifier(c *Config, now func() time.Time) (QuoteVerifier, []string, error) {
	roots, err := tdx.IntelRoots()
	if err != nil {
		return nil, nil, err
	}
	store, err := tdx.LoadStore(roots, c.IntelCollateral...)
	if err != nil {
		return nil, nil, err
	}
	v := &tdx.Verifier{Roots: roots, Store: store, Clock: now, Accepted: acceptedStatuses(c)}
	var warnings []string
	if when, what := store.NextUpdate(); !when.IsZero() {
		switch left := when.Sub(now()); {
		case left <= 0:
			warnings = append(warnings, fmt.Sprintf("Intel collateral is not current (%s was due %s): every TDX "+
				"attestation fails until fresh collateral is fetched (tdx-collateral fetch) and the server restarted",
				what, when.UTC().Format(time.RFC3339)))
		case left < CollateralWarnBefore:
			warnings = append(warnings, fmt.Sprintf("Intel collateral stops being current in %s (%s, %s): fetch fresh "+
				"collateral before then", left.Round(time.Minute), what, when.UTC().Format(time.RFC3339)))
		}
	}
	return v, warnings, nil
}

func acceptedStatuses(c *Config) map[string]bool {
	m := map[string]bool{}
	for _, s := range c.AllowedTCBStatuses {
		m[strings.TrimSpace(s)] = true
	}
	if len(m) == 0 {
		m[tdx.StatusUpToDate] = true
	}
	return m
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

func hex48(key, v string, zeroOK bool) (string, error) {
	v = strings.ToLower(strings.TrimSpace(v))
	if b, err := hex.DecodeString(v); err != nil || len(b) != 48 {
		return "", fmt.Errorf("%s: %q is not 48 bytes in hex", key, v)
	}
	if !zeroOK && strings.Trim(v, "0") == "" {
		return "", fmt.Errorf("%s: an all-zero value means the TD's creator did not set it; it cannot be allowed", key)
	}
	return v, nil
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
	if len(c.ReferenceValues) == 0 {
		missing = append(missing, "reference_values")
	}
	if len(c.IntelCollateral) == 0 {
		missing = append(missing, "intel_collateral")
	}
	if len(missing) > 0 {
		return nil, nil, fmt.Errorf("plugin_data: %s required", strings.Join(missing, ", "))
	}
	gs := serverkit.GPUSettings{ReferenceValues: c.ReferenceValues, MinGPUs: c.MinGPUs, UncoveredBlocks: c.UncoveredBlocks,
		OwnerValues: c.OwnerValues, OCSP: c.GPUOCSP}
	if err := gs.Check(); err != nil {
		return nil, nil, err
	}
	warnings = append(warnings, gs.Warnings()...)
	var allowedMRTD map[string]bool
	switch {
	case len(c.AllowedMRTDs) > 0 && c.AllowAnyMRTD:
		return nil, nil, errors.New("set allowed_mrtds or allow_any_mrtd, not both")
	case len(c.AllowedMRTDs) > 0:
		allowedMRTD = map[string]bool{}
		for _, m := range c.AllowedMRTDs {
			v, err := hex48("allowed_mrtds", m, false)
			if err != nil {
				return nil, nil, err
			}
			allowedMRTD[v] = true
		}
	case c.AllowAnyMRTD:
		warnings = append(warnings, "allow_any_mrtd = true: any TD firmware can attest; entries must pin tdx:mrtd and the "+
			"RTMRs that name the guest software, or GPU evidence relayed by untrusted guest software is accepted")
	default:
		if present["allowed_mrtds"] {
			return nil, nil, errors.New("allowed_mrtds is present but empty (remove it and set allow_any_mrtd = true to accept any MRTD)")
		}
		return nil, nil, errors.New("allowed_mrtds is required (or set allow_any_mrtd = true and pin tdx:mrtd in every entry)")
	}
	pins := map[string]map[string]bool{}
	for _, f := range pinFields {
		vals := f.list(c)
		if len(vals) == 0 {
			if present[f.key] {
				return nil, nil, fmt.Errorf("%s is present but empty (remove it to leave %s unpinned)", f.key, f.name)
			}
			continue
		}
		pins[f.name] = map[string]bool{}
		for _, raw := range vals {
			v, err := hex48(f.key, raw, f.zeroOK)
			if err != nil {
				return nil, nil, err
			}
			pins[f.name][v] = true
		}
	}
	if len(c.AllowedTCBStatuses) == 0 && present["allowed_tcb_statuses"] {
		return nil, nil, errors.New("allowed_tcb_statuses is present but empty (remove it for the default, UpToDate only)")
	}
	acc := acceptedStatuses(c)
	for s := range acc {
		if err := tdx.CheckAcceptable(s); err != nil {
			return nil, nil, fmt.Errorf("allowed_tcb_statuses: %w", err)
		}
	}
	if !acc[tdx.StatusUpToDate] {
		return nil, nil, errors.New("allowed_tcb_statuses must include UpToDate")
	}
	if len(acc) > 1 {
		var extra []string
		for s := range acc {
			if s != tdx.StatusUpToDate {
				extra = append(extra, s)
			}
		}
		sort.Strings(extra)
		warnings = append(warnings, fmt.Sprintf("allowed_tcb_statuses accepts %v besides UpToDate: platforms with known, "+
			"unmitigated Intel advisories can attest (the statuses are selectors, tdx:tcb_status etc.; entries can require UpToDate)", extra))
	}
	// Whatever is pinned: the plugin cannot tell from the evidence whether the RTMRs name the guest software.
	_, rtmrPinned := pins["rtmr1"]
	_, rtmr2Pinned := pins["rtmr2"]
	note := "MRTD names the TD firmware (TDVF) only; the guest kernel, initrd and command line reach the evidence only " +
		"through RTMR1/RTMR2, which the firmware extends when it measures the boot. The plugin does not replay the event " +
		"log and cannot tell what an RTMR value stands for: pin RTMR0-2 (allowed_rtmrN, or tdx:rtmrN selectors in every entry) " +
		"to values predicted for an image whose root filesystem is integrity-protected from a measured command line (docs/DESIGN.md §12)"
	if !rtmrPinned || !rtmr2Pinned {
		note += "; allowed_rtmr1 and allowed_rtmr2 are not both set"
	}
	warnings = append(warnings, note)
	refs, err := gs.LoadRefs()
	if err != nil {
		return nil, nil, err
	}
	tv, tw, err := p.newTDX(c, p.now)
	if err != nil {
		return nil, nil, fmt.Errorf("intel_collateral: %w", err)
	}
	warnings = append(warnings, tw...)
	ga, err := gs.Appraiser(refs, p.now)
	if err != nil {
		return nil, nil, err
	}
	return &configured{core.TrustDomain, ga, tv, allowedMRTD, pins, c.DetailedRefusals}, warnings, nil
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
	return serverkit.Exchange[*evidence.TDXEvidence]{
		Name:   PluginName,
		Logger: p.logger,
		CheckHello: func(raw []byte) error {
			_, err := evidence.DecodeHello(raw)
			return err
		},
		Challenge: p.challenge,
		Timeout:   p.challengeTimeout,
		Decode:    p.decode,
		Appraise: func(ch []byte, ev *evidence.TDXEvidence) (*nodeattestorv1.AgentAttributes, error) {
			return p.appraise(cfg, ch, ev)
		},
		DetailedRefusals: cfg.detailedRefusals,
	}.Run(stream)
}

// MaxReasonLen bounds a refusal reason in the log and in the gRPC status (serverkit).
const MaxReasonLen = serverkit.MaxReasonLen

const agentIDDomain = "spire-nvidia-gpu-attestor/v2/tdx-agent-id"

// AgentIDPart is the agent ID's last path segment: SHA-256 over the platform's PPID (from the Intel-signed PCK
// certificate) and the device identities of its GPUs (from their NVIDIA-signed chains), sorted. TDX has no
// hardware-made per-launch ID like SNP's report_id, and an ID the guest chose would let it choose its identity; this
// one names "these GPUs in a TD on this platform": stable across renewals and relaunches, different for another host
// or another GPU set, so `spire-server agent ban` on it refuses every later TD on that host with exactly those GPUs
// until the agent is evicted (docs/DESIGN.md §12).
func AgentIDPart(ppid string, deviceIDs []string) string {
	ids := append([]string(nil), deviceIDs...)
	sort.Strings(ids)
	h := sha256.New()
	h.Write([]byte(agentIDDomain))
	lv := func(b []byte) {
		var l [8]byte
		binary.BigEndian.PutUint64(l[:], uint64(len(b)))
		h.Write(l[:])
		h.Write(b)
	}
	lv([]byte(strings.ToLower(ppid)))
	for _, id := range ids {
		lv([]byte(id))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (p *Plugin) appraise(cfg *configured, ch []byte, ev *evidence.TDXEvidence) (*nodeattestorv1.AgentAttributes, error) {
	// GPU half first (pkg/gpuattest), then the TDX quote, whose report_data must commit to the exact GPU evidence.
	g, err := cfg.gpus.Appraise(ev.GPUs, func(i int) []byte { return p.gpuNonceFor(cfg.trustDomain, ch, i) })
	if err != nil {
		return nil, err
	}
	r, err := cfg.tdx.Verify(ev.TDXQuote, p.reportDataFor(cfg.trustDomain, ch, ev.GPUs))
	if err != nil {
		return nil, fmt.Errorf("TDX: %w", err)
	}
	if cfg.allowedMRTD != nil && !cfg.allowedMRTD[r.MRTD] {
		return nil, fmt.Errorf("TDX MRTD %s is not in allowed_mrtds", r.MRTD)
	}
	for _, f := range pinFields {
		if allowed, pinned := cfg.pins[f.name]; pinned && !allowed[f.value(r)] {
			return nil, fmt.Errorf("TDX %s %s is not in %s", f.name, f.value(r), f.key)
		}
	}
	if r.PPID == "" {
		return nil, errors.New("TDX quote: no platform identity (PPID)")
	}
	var devices []string
	for _, gpu := range g.GPUs {
		devices = append(devices, gpu.Facts.DeviceID)
	}
	serverkit.LogUncovered(p.logger, g.GPUs)
	serverkit.LogOCSP(p.logger, g.GPUs)
	if st := r.Statuses(); r.TCBStatus != tdx.StatusUpToDate || r.QETCBStatus != tdx.StatusUpToDate ||
		(r.TDXModuleTCBStatus != "" && r.TDXModuleTCBStatus != tdx.StatusUpToDate) {
		p.logger.Info("TDX platform accepted with a TCB status other than UpToDate (allowed_tcb_statuses)",
			"statuses", fmt.Sprint(st), "advisories", strings.Join(r.AdvisoryIDs, ","), "fmspc", r.FMSPC)
	}
	values := append([]string{
		"tdx:mrtd:" + r.MRTD,
		fmt.Sprintf("tdx:td_attributes:0x%016x", r.TDAttributes),
		fmt.Sprintf("tdx:xfam:0x%016x", r.XFAM),
		"tdx:fmspc:" + r.FMSPC,
	}, g.Selectors...)
	for i, v := range r.RTMRs {
		values = append(values, fmt.Sprintf("tdx:rtmr%d:%s", i, v))
	}
	for _, f := range []struct{ name, v string }{{"mr_config_id", r.MRConfigID}, {"mr_owner", r.MROwner}, {"mr_owner_config", r.MROwnerConfig}} {
		if strings.Trim(f.v, "0") != "" {
			values = append(values, "tdx:"+f.name+":"+f.v)
		}
	}
	for name, s := range r.Statuses() {
		values = append(values, "tdx:"+name+":"+s)
	}
	sort.Strings(values)
	return &nodeattestorv1.AgentAttributes{
		SpiffeId:       fmt.Sprintf("spiffe://%s/spire/agent/%s/%s", cfg.trustDomain, PluginName, AgentIDPart(r.PPID, devices)),
		SelectorValues: values,
		CanReattest:    true,
	}, nil
}
