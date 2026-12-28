package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-sev-guest/abi"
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
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/snp"
)

// These tests use the standalone GPU captures (testdata/fixtures/gpu), which were requested with lab nonces, not
// with GPUNonce(trust domain, challenge): the hook gpuNonceFor returns each capture's nonce, and the SNP report is a stub that
// passes only if the agent committed exactly the expected report_data (at its real offset, 0x50). Everything else
// (GPU signature, chain, FWID, appraisal, binding) runs as in production. e2e_test.go runs the same plugin on
// end-to-end captures with no hook but the challenge and the clock.

const measurement = "856813ce45ac9c6bfd4d496070a7099b4148c270d9d7c7721da8cc3deca4a094d4bc78d9fcc6a6782b88fde972fee55e"

const reportDataOffset = 0x50

type gpuFixture struct {
	ev    nvgpu.Evidence
	nonce []byte
}

func gpu(t *testing.T, name string) gpuFixture {
	t.Helper()
	rep, chain, n := fixtures.GPU(t, name)
	return gpuFixture{nvgpu.Evidence{Report: rep, CertChain: chain}, n}
}

// stubSNP accepts a full-size "report" whose report_data field equals the expected binding value.
type stubSNP struct{ res snp.Result }

func stubReport(rd []byte) []byte {
	r := make([]byte, abi.ReportSize)
	copy(r[reportDataOffset:], rd)
	return r
}

func (s stubSNP) Verify(raw, expected []byte) (*snp.Result, error) {
	if !bytes.Equal(raw[reportDataOffset:reportDataOffset+64], expected) {
		return nil, errors.New("SNP report_data does not match the expected binding value")
	}
	r := s.res
	return &r, nil
}

func goodSNP() snp.Result {
	pol, _ := abi.ParseSnpPolicy(0x30000)
	return snp.Result{Measurement: measurement, Policy: pol, PolicyRaw: 0x30000, ReportID: strings.Repeat("ab", 32)}
}

var challenge = bytes.Repeat([]byte{0x5a}, evidence.ChallengeSize)

const allowM = `allowed_snp_measurements = ["` + measurement + `"]`

// baseHCL names files the stub never opens; build() only requires them to be set.
// detailed_refusals = true: these tests assert the refusal reasons, which the default keeps in the server log.
const baseHCL = `vcek_path = "unused" ask_path = "unused" ark_path = "unused" amd_product = "siena" detailed_refusals = true` + "\n"

type harness struct {
	client nodeattestorv1.NodeAttestorPluginClient
	config configv1.ConfigServiceClient
	td     string // trust domain the plugin was configured with (the test agent binds its evidence to it)
}

// configure configures the served plugin for trust domain td and remembers td for the test agent.
func (h *harness) configure(t *testing.T, td, hcl string) {
	t.Helper()
	h.td = td
	if _, err := h.config.Configure(context.Background(), &configv1.ConfigureRequest{
		CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: td}, HclConfiguration: hcl}); err != nil {
		t.Fatalf("configure: %v", err)
	}
}

func serve(t *testing.T, p *Plugin) *harness {
	t.Helper()
	h := &harness{}
	na := new(nodeattestorv1.NodeAttestorPluginClient)
	cfg := new(configv1.ConfigServiceClient)
	plugintest.ServeInBackground(t, plugintest.Config{
		PluginServer:   nodeattestorv1.NodeAttestorPluginServer(p),
		PluginClient:   na,
		ServiceServers: []pluginsdk.ServiceServer{configv1.ConfigServiceServer(p)},
		ServiceClients: []pluginsdk.ServiceClient{cfg},
	})
	h.client, h.config = *na, *cfg
	return h
}

func stubbed(gpus []gpuFixture, res snp.Result) *Plugin {
	p := New()
	p.newSNP = func(*Config, func() time.Time) (snp.Verifier, []string, error) { return stubSNP{res}, nil, nil }
	p.challenge = func() ([]byte, error) { return challenge, nil }
	p.gpuNonceFor = func(_ string, _ []byte, i int) []byte {
		if i < len(gpus) {
			return gpus[i].nonce
		}
		return nil
	}
	return p
}

// refsHCL writes the synthetic vendor values (internal/testrefs) and, with owner, our Max-Q enrolment extended to
// every non-zero block (testrefs.OwnerFull).
func refsHCL(t *testing.T, owner bool) string {
	t.Helper()
	paths := []string{`"` + testrefs.VendorFile(t) + `"`}
	if owner {
		paths = append(paths, `"`+testrefs.OwnerFullFile(t)+`"`)
	}
	return `reference_values = [` + strings.Join(paths, ",") + `]` + "\n"
}

func start(t *testing.T, owner bool, gpus []gpuFixture, extraHCL string) *harness {
	t.Helper()
	h := serve(t, stubbed(gpus, goodSNP()))
	h.configure(t, "example.org", baseHCL+refsHCL(t, owner)+extraHCL)
	return h
}

// ended reports whether a Send failed only because the server had already ended the stream. A server may refuse
// before it reads a message (a plugin that is not configured does). gRPC then makes Send return io.EOF and hands the
// server's status to the next Recv, so that io.EOF is not a failure of the test: on a busy machine the refusal can
// arrive before the first Send.
func ended(err error) bool { return errors.Is(err, io.EOF) }

// attestRaw plays the agent side of the stream with a given challenge response (built from the challenge).
func (h *harness) attestRaw(t *testing.T, payload []byte, respond func(ch []byte) []byte) (*nodeattestorv1.AgentAttributes, error) {
	t.Helper()
	stream, err := h.client.Attest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&nodeattestorv1.AttestRequest{Request: &nodeattestorv1.AttestRequest_Payload{Payload: payload}}); err != nil && !ended(err) {
		t.Fatal(err)
	}
	r, err := stream.Recv()
	if err != nil {
		return nil, err
	}
	if err := stream.Send(&nodeattestorv1.AttestRequest{Request: &nodeattestorv1.AttestRequest_ChallengeResponse{ChallengeResponse: respond(r.GetChallenge())}}); err != nil && !ended(err) {
		t.Fatal(err)
	}
	r, err = stream.Recv()
	if err != nil {
		return nil, err
	}
	return r.GetAgentAttributes(), nil
}

func hello() []byte {
	b, _ := json.Marshal(evidence.Hello{Version: evidence.Version})
	return b
}

// attest plays an honest agent: the SNP report_data commits to the GPU evidence it sends, unless snpGPUs overrides it.
func (h *harness) attest(t *testing.T, gpus []gpuFixture, snpGPUs []gpuFixture, noSNP bool) (*nodeattestorv1.AgentAttributes, error) {
	t.Helper()
	return h.attestRaw(t, hello(), func(ch []byte) []byte {
		ev := evidence.Evidence{Version: evidence.Version}
		for _, g := range gpus {
			ev.GPUs = append(ev.GPUs, g.ev)
		}
		committed := ev.GPUs
		if snpGPUs != nil {
			committed = nil
			for _, g := range snpGPUs {
				committed = append(committed, g.ev)
			}
		}
		if !noSNP {
			ev.SNPReport = stubReport(evidence.SNPReportData(h.td, ch, committed))
		}
		raw, _ := json.Marshal(ev)
		return raw
	})
}

func mustHave(t *testing.T, a *nodeattestorv1.AgentAttributes, want ...string) {
	t.Helper()
	for _, w := range want {
		if !slices.Contains(a.SelectorValues, w) {
			t.Errorf("missing selector %q in %v", w, a.SelectorValues)
		}
	}
}

func refused(t *testing.T, err error, code codes.Code, why, reason string) {
	t.Helper()
	if status.Code(err) != code {
		t.Fatalf("%s: want %v, got %v", why, code, err)
	}
	if !strings.Contains(status.Convert(err).Message(), reason) {
		t.Fatalf("%s: refused for the wrong reason: %v (want %q)", why, err, reason)
	}
}

func denied(t *testing.T, err error, why, reason string) {
	t.Helper()
	refused(t, err, codes.PermissionDenied, why, reason)
}

func TestServerEditionVendor(t *testing.T) {
	gs := []gpuFixture{gpu(t, "se-c01")}
	h := start(t, true, gs, allowM)
	a, err := h.attest(t, gs, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	mustHave(t, a, "gpu:endorser:vendor", "gpu:endorsers:vendor", "gpu:arch:blackwell", "gpu:count:1",
		"gpu:vbios_rim:NV_GPU_VBIOS_G153_0210_895_98028D0001", "gpu:driver_rim:NV_GPU_CC_DRIVER_GB202_615.71.09",
		"gpu:vbios:98.02.8d.00.01", "snp:measurement:"+measurement, "snp:policy:0x30000")
	if a.SpiffeId != "spiffe://example.org/spire/agent/nvidia_gpu_snp/"+strings.Repeat("ab", 32) || !a.CanReattest {
		t.Errorf("agent id %q reattest %v", a.SpiffeId, a.CanReattest)
	}
	if !slices.IsSorted(a.SelectorValues) {
		t.Errorf("selectors not sorted: %v", a.SelectorValues)
	}
}

func TestMaxQOwner(t *testing.T) {
	gs := []gpuFixture{gpu(t, "maxq-c01")}
	h := start(t, true, gs, allowM)
	a, err := h.attest(t, gs, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	mustHave(t, a, "gpu:endorser:owner", "gpu:endorsers:owner", "gpu:vbios_rim:NV_GPU_VBIOS_G153_0520_865_98026A0003")
	if slices.Contains(a.SelectorValues, "gpu:endorser:vendor") {
		t.Errorf("vendor endorser on an owner-only node: %v", a.SelectorValues)
	}
}

func TestTwoGPUsSelectorsNotPositional(t *testing.T) {
	gs := []gpuFixture{gpu(t, "maxq-c01"), gpu(t, "se-c01")}
	h := start(t, true, gs, allowM)
	a, err := h.attest(t, gs, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	mustHave(t, a, "gpu:count:2", "gpu:endorser:owner", "gpu:endorser:vendor", "gpu:endorsers:owner+vendor")
	for _, s := range a.SelectorValues {
		if strings.Contains(s, "gpu0") || strings.Contains(s, "gpu1") {
			t.Errorf("positional selector %q", s)
		}
	}
}

func TestMaxQWithoutOwnerEnrolmentDenied(t *testing.T) {
	gs := []gpuFixture{gpu(t, "maxq-c01")}
	h := start(t, false, gs, allowM)
	_, err := h.attest(t, gs, nil, false)
	denied(t, err, "no owner enrolment", "no usable VBIOS reference value")
}

func TestOneBadGPUDeniesAll(t *testing.T) {
	gs := []gpuFixture{gpu(t, "se-c01"), gpu(t, "maxq-c01")}
	h := start(t, false, gs, allowM) // the Max-Q has no reference value here
	_, err := h.attest(t, gs, nil, false)
	denied(t, err, "one GPU without reference values", "GPU 1")
}

func TestSameGPUTwiceDenied(t *testing.T) {
	// Two genuine reports of one card (S2b c01 and S2a c09: same Max-Q, two hosts) must not count as two GPUs.
	gs := []gpuFixture{gpu(t, "maxq-c01"), gpu(t, "maxq-xeon-c09")}
	h := start(t, true, gs, allowM)
	_, err := h.attest(t, gs, nil, false)
	denied(t, err, "one card presented twice", "same device as GPU 0")
}

func TestGPUWithoutSNPRefused(t *testing.T) {
	// S2a capture: the Max-Q in a plain KVM guest on a Xeon (CC forced, no CPU TEE). Valid GPU evidence alone must
	// not yield an identity.
	gs := []gpuFixture{gpu(t, "maxq-xeon-c09")}
	h := start(t, true, gs, allowM)
	_, err := h.attest(t, gs, nil, true)
	refused(t, err, codes.InvalidArgument, "GPU evidence without SNP evidence", "SNP report is 0 bytes")
}

func TestSNPCommittedToOtherGPUEvidence(t *testing.T) {
	// The SNP report vouches for the Server Edition only; the agent then also sends the Max-Q.
	se, mq := gpu(t, "se-c01"), gpu(t, "maxq-c01")
	gs := []gpuFixture{se, mq}
	h := start(t, true, gs, allowM)
	_, err := h.attest(t, gs, []gpuFixture{se}, false)
	denied(t, err, "SNP report_data not covering every GPU", "binding value")
}

func TestNoGPUDenied(t *testing.T) {
	h := start(t, false, nil, allowM)
	_, err := h.attest(t, nil, nil, false)
	denied(t, err, "zero GPUs", "0 GPUs")
}

func TestMinGPUs(t *testing.T) {
	gs := []gpuFixture{gpu(t, "se-c01")}
	h := start(t, false, gs, allowM+"\nmin_gpus = 2")
	_, err := h.attest(t, gs, nil, false)
	denied(t, err, "fewer GPUs than min_gpus", "at least 2 required")
}

func TestMeasurementNotAllowed(t *testing.T) {
	gs := []gpuFixture{gpu(t, "se-c01")}
	h := start(t, false, gs, `allowed_snp_measurements = ["`+strings.Repeat("0", 96)+`"]`)
	_, err := h.attest(t, gs, nil, false)
	denied(t, err, "SNP measurement not in the allow-list", "not in allowed_snp_measurements")
}

func TestAllowAnyMeasurement(t *testing.T) {
	gs := []gpuFixture{gpu(t, "se-c01")}
	h := start(t, false, gs, `allow_any_snp_measurement = true`)
	a, err := h.attest(t, gs, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	mustHave(t, a, "snp:measurement:"+measurement)
}

func TestSNPPolicyChecks(t *testing.T) {
	gs := []gpuFixture{gpu(t, "se-c01")}
	debug, _ := abi.ParseSnpPolicy(0x30000 | 1<<19)
	ma, _ := abi.ParseSnpPolicy(0x30000 | 1<<18)
	for name, tc := range map[string]struct {
		mut  func(*snp.Result)
		want string
	}{
		"debug":        {func(r *snp.Result) { r.Policy = debug }, "SNP guest policy 0x30000: DEBUG is allowed"},
		"migration":    {func(r *snp.Result) { r.Policy = ma }, "SNP guest policy 0x30000: MIGRATE_MA is allowed"},
		"vmpl 1":       {func(r *snp.Result) { r.Vmpl = 1 }, "VMPL 1"},
		"no report id": {func(r *snp.Result) { r.ReportID = strings.Repeat("0", 64) }, "no report ID"},
	} {
		t.Run(name, func(t *testing.T) {
			res := goodSNP()
			tc.mut(&res)
			h := serve(t, stubbed(gs, res))
			h.configure(t, "td", baseHCL+refsHCL(t, false)+allowM)
			_, err := h.attest(t, gs, nil, false)
			denied(t, err, name, tc.want)
		})
	}
}

func TestConfiguration(t *testing.T) {
	gs := []gpuFixture{gpu(t, "se-c01")}
	refs := refsHCL(t, false)
	core := &configv1.CoreConfiguration{TrustDomain: "td"}
	for name, tc := range map[string]struct {
		core *configv1.CoreConfiguration
		hcl  string
		want string // "" = valid
	}{
		"valid":                 {core, baseHCL + refs + allowM, ""},
		"valid allow any":       {core, baseHCL + refs + "allow_any_snp_measurement = true", ""},
		"no allow-list":         {core, baseHCL + refs, "allowed_snp_measurements is required"},
		"both":                  {core, baseHCL + refs + allowM + "\nallow_any_snp_measurement = true", "not both"},
		"short measurement":     {core, baseHCL + refs + `allowed_snp_measurements = ["856813ce"]`, "not a 48-byte"},
		"non-hex measurement":   {core, baseHCL + refs + `allowed_snp_measurements = ["` + strings.Repeat("g", 96) + `"]`, "not a 48-byte"},
		"no reference values":   {core, baseHCL + allowM, "reference_values required"},
		"missing ref file":      {core, baseHCL + `reference_values = ["/nonexistent.json"]` + "\n" + allowM, "no such file"},
		"no vcek":               {core, refs + allowM + `ask_path = "a" ark_path = "a" amd_product = "siena"`, "vcek_path required"},
		"typo key":              {core, baseHCL + refs + `allowed_snp_measurement = ["` + measurement + `"]`, `unknown configuration key(s) "allowed_snp_measurement"`},
		"bad hcl":               {core, `reference_values = [`, "plugin_data"},
		"negative min_gpus":     {core, baseHCL + refs + allowM + "\nmin_gpus = -1", "min_gpus = -1"},
		"too many min_gpus":     {core, baseHCL + refs + allowM + "\nmin_gpus = 17", "min_gpus = 17"},
		"no trust domain":       {&configv1.CoreConfiguration{}, baseHCL + refs + allowM, "trust domain"},
		"short host_data":       {core, baseHCL + refs + allowM + "\nallowed_host_data = [\"abcd\"]", "allowed_host_data"},
		"id key of 32 bytes":    {core, baseHCL + refs + allowM + "\nallowed_id_key_digests = [\"" + strings.Repeat("ab", 32) + "\"]", "allowed_id_key_digests"},
		"bad uncovered_blocks":  {core, baseHCL + refs + allowM + "\nuncovered_blocks = \"ignore\"", "uncovered_blocks"},
		"valid report mode":     {core, baseHCL + refs + allowM + "\nuncovered_blocks = \"report\"", ""},
		"no core configuration": {nil, baseHCL + refs + allowM, "trust domain"},
	} {
		t.Run(name, func(t *testing.T) {
			h := serve(t, stubbed(gs, goodSNP()))
			_, err := h.config.Configure(context.Background(), &configv1.ConfigureRequest{CoreConfiguration: tc.core, HclConfiguration: tc.hcl})
			v, verr := h.config.Validate(context.Background(), &configv1.ValidateRequest{CoreConfiguration: tc.core, HclConfiguration: tc.hcl})
			if verr != nil {
				t.Fatalf("Validate RPC error: %v", verr)
			}
			if tc.want == "" {
				if err != nil || !v.Valid {
					t.Fatalf("configure %v, validate %+v", err, v)
				}
				return
			}
			refused(t, err, codes.InvalidArgument, name, tc.want)
			if v.Valid || len(v.Notes) == 0 || !strings.Contains(v.Notes[0], tc.want) {
				t.Fatalf("validate: %+v", v)
			}
		})
	}
	// allow_any gives a warning note.
	h := serve(t, stubbed(gs, goodSNP()))
	v, _ := h.config.Validate(context.Background(), &configv1.ValidateRequest{CoreConfiguration: core, HclConfiguration: baseHCL + refs + "allow_any_snp_measurement = true"})
	if !v.Valid || len(v.Notes) != 2 || !strings.Contains(v.Notes[0], "any SEV-SNP launch") || !strings.Contains(v.Notes[1], "measured direct boots") {
		t.Fatalf("allow_any note: %+v", v)
	}
}

func TestNotConfigured(t *testing.T) {
	h := serve(t, New())
	_, err := h.attestRaw(t, hello(), func([]byte) []byte { return nil })
	refused(t, err, codes.FailedPrecondition, "not configured", "not configured")
}

func TestPayloadRefused(t *testing.T) {
	h := start(t, false, nil, allowM)
	for name, tc := range map[string]struct{ payload, want string }{
		"empty":         {``, "hello"},
		"garbage":       {`{`, "hello"},
		"version 1":     {`{"version":1}`, "version 1"},
		"unknown field": {`{"version":2,"x":1}`, "unexpected key"},
		"trailing":      {`{"version":2}{}`, "trailing data"},
		"oversized":     {`{"version":2,"pad":"` + strings.Repeat("x", 2048) + `"}`, "limit"},
	} {
		_, err := h.attestRaw(t, []byte(tc.payload), func([]byte) []byte { return nil })
		refused(t, err, codes.InvalidArgument, name, tc.want)
	}
}

// SNP image/owner identity (battle-test F1): selectors only for non-zero fields; allow-lists refuse a missing or other
// value; pinning one silences the bare-measurement warning.
func TestSNPIdentity(t *testing.T) {
	gs := []gpuFixture{gpu(t, "se-c01")}
	hd, idk, ak := strings.Repeat("11", 32), strings.Repeat("22", 48), strings.Repeat("33", 48)
	fam, img := strings.Repeat("44", 16), strings.Repeat("55", 16)
	withID := goodSNP()
	withID.HostData, withID.IDKeyDigest, withID.AuthorKeyDigest, withID.FamilyID, withID.ImageID = hd, idk, ak, fam, img
	zero := goodSNP()
	zero.HostData, zero.IDKeyDigest, zero.AuthorKeyDigest = strings.Repeat("0", 64), strings.Repeat("0", 96), strings.Repeat("0", 96)
	zero.FamilyID, zero.ImageID = strings.Repeat("0", 32), strings.Repeat("0", 32)
	for name, tc := range map[string]struct {
		res  snp.Result
		hcl  string
		want string // "" = attested
		sel  []string
		none []string
	}{
		"identity fields become selectors": {withID, "", "", []string{"snp:host_data:" + hd, "snp:id_key_digest:" + idk,
			"snp:author_key_digest:" + ak, "snp:family_id:" + fam, "snp:image_id:" + img}, nil},
		"zero fields give no selector": {zero, "", "", nil, []string{"snp:host_data:", "snp:id_key_digest:", "snp:image_id:"}},
		"host_data pinned and equal":   {withID, `allowed_host_data = ["` + hd + `"]`, "", []string{"snp:host_data:" + hd}, nil},
		"host_data pinned, other":      {withID, `allowed_host_data = ["` + strings.Repeat("99", 32) + `"]`, "host_data " + hd + " is not in allowed_host_data", nil, nil},
		"host_data pinned, zero":       {zero, `allowed_host_data = ["` + hd + `"]`, "is not in allowed_host_data", nil, nil},
		"ID key pinned, other":         {withID, `allowed_id_key_digests = ["` + strings.Repeat("aa", 48) + `"]`, "is not in allowed_id_key_digests", nil, nil},
		"image id pinned, upper case":  {withID, `allowed_image_ids = ["` + strings.ToUpper(img) + `"]`, "", nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			h := serve(t, stubbed(gs, tc.res))
			h.configure(t, "td", baseHCL+refsHCL(t, false)+allowM+"\n"+tc.hcl)
			a, err := h.attest(t, gs, nil, false)
			if tc.want != "" {
				denied(t, err, name, tc.want)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			mustHave(t, a, tc.sel...)
			for _, prefix := range tc.none {
				for _, s := range a.SelectorValues {
					if strings.HasPrefix(s, prefix) {
						t.Errorf("selector %s for a zero field", s)
					}
				}
			}
		})
	}
	// pinning an identity does not remove the Configure statement about the measurements (recheck R1)
	h := serve(t, stubbed(gs, withID))
	v, _ := h.config.Validate(context.Background(), &configv1.ValidateRequest{CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: "td"},
		HclConfiguration: baseHCL + refsHCL(t, false) + allowM + "\n" + `allowed_host_data = ["` + hd + `"]`})
	if !v.Valid || len(v.Notes) != 1 || !strings.Contains(v.Notes[0], "host_data and an ID block do not change that") {
		t.Fatalf("notes with an identity pinned: %+v", v)
	}
}
