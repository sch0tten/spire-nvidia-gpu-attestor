package tdxserver

// The TDX quotes in this file are SYNTHETIC (internal/tdxtest: a stand-in Intel PKI with our own keys), for what real
// evidence cannot show (other TCB statuses, DEBUG TDs, chosen RTMR values); the GPU evidence is real
// (testdata/fixtures/gpu, standalone captures requested with lab nonces, so the hook gpuNonceFor returns each
// capture's nonce, as in internal/server's tests). Everything else runs as in production: the GPU verification and
// appraisal, the binding, pkg/tdx's verification with go-tdx-guest (against the synthetic root and synthetic
// collateral), the policy and the selectors. Real TDX quotes, replayed as recorded, are in gcp_test.go.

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

	"github.com/spiffe/spire-plugin-sdk/pluginsdk"
	"github.com/spiffe/spire-plugin-sdk/plugintest"
	nodeattestorv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/nodeattestor/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/tdxtest"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/testrefs"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/tdx"
)

// now is the synthetic collateral's clock; the GPU captures' certificates are valid then.
var now = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

var challenge = bytes.Repeat([]byte{0x5a}, evidence.ChallengeSize)

type gpuFixture struct {
	ev    nvgpu.Evidence
	nonce []byte
}

func gpu(t testing.TB, name string) gpuFixture {
	t.Helper()
	rep, chain, n := fixtures.GPU(t, name)
	return gpuFixture{nvgpu.Evidence{Report: rep, CertChain: chain}, n}
}

func evs(gs []gpuFixture) []nvgpu.Evidence {
	var out []nvgpu.Evidence
	for _, g := range gs {
		out = append(out, g.ev)
	}
	return out
}

type harness struct {
	t      *testing.T
	client nodeattestorv1.NodeAttestorPluginClient
	config configv1.ConfigServiceClient
	pki    *tdxtest.PKI
	td     string
}

// world is the synthetic platform: its PKI and the collateral the server loads.
type world struct {
	pki *tdxtest.PKI
	col tdxtest.Collateral
}

func newWorld(t testing.TB) *world {
	t.Helper()
	return &world{pki: tdxtest.NewPKI(t), col: tdxtest.Collateral{Now: now}}
}

// plugin returns the production plugin with the synthetic root and collateral, the fixed challenge and clock, and
// the GPU captures' own nonces.
func (w *world) plugin(t testing.TB, gpus []gpuFixture) *Plugin {
	t.Helper()
	p := New()
	b := w.pki.Bundle(t, w.col)
	p.newTDX = func(c *Config, clock func() time.Time) (QuoteVerifier, []string, error) {
		v := w.pki.Verifier(t, now, b)
		v.Accepted = acceptedStatuses(c)
		return v, nil, nil
	}
	p.challenge = func() ([]byte, error) { return challenge, nil }
	p.now = func() time.Time { return now }
	p.gpuNonceFor = func(_ string, _ []byte, i int) []byte {
		if i < len(gpus) {
			return gpus[i].nonce
		}
		return nil
	}
	return p
}

func serve(t *testing.T, p *Plugin, pki *tdxtest.PKI) *harness {
	t.Helper()
	h := &harness{t: t, pki: pki}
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

func (h *harness) configure(td, hcl string) error {
	h.td = td
	_, err := h.config.Configure(context.Background(), &configv1.ConfigureRequest{
		CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: td}, HclConfiguration: hcl})
	return err
}

func refsHCL(t testing.TB) string {
	t.Helper()
	return `reference_values = ["` + testrefs.VendorFile(t) + `", "` + testrefs.OwnerFullFile(t) + `"]` + "\n"
}

// baseHCL: the collateral path is unused by the hooked verifier but required by the configuration.
func baseHCL(t testing.TB) string {
	t.Helper()
	return refsHCL(t) + `intel_collateral = ["unused"]` + "\ndetailed_refusals = true\n"
}

func allowMRTD(t testing.TB) string { return `allowed_mrtds = ["` + tdxtest.MRTD(t) + `"]` + "\n" }

func start(t *testing.T, w *world, gpus []gpuFixture, extra string) *harness {
	t.Helper()
	h := serve(t, w.plugin(t, gpus), w.pki)
	if err := h.configure("example.org", baseHCL(t)+allowMRTD(t)+extra); err != nil {
		t.Fatalf("configure: %v", err)
	}
	return h
}

func hello() []byte {
	b, _ := json.Marshal(evidence.Hello{Version: evidence.Version})
	return b
}

// ended reports whether a Send failed only because the server had already ended the stream. A server may refuse
// before it reads a message (a plugin that is not configured does). gRPC then makes Send return io.EOF and hands the
// server's status to the next Recv, so that io.EOF is not a failure of the test: on a busy machine the refusal can
// arrive before the first Send.
func ended(err error) bool { return errors.Is(err, io.EOF) }

func (h *harness) attestRaw(payload []byte, respond func(ch []byte) []byte) (*nodeattestorv1.AgentAttributes, error) {
	h.t.Helper()
	stream, err := h.client.Attest(context.Background())
	if err != nil {
		h.t.Fatal(err)
	}
	if err := stream.Send(&nodeattestorv1.AttestRequest{Request: &nodeattestorv1.AttestRequest_Payload{Payload: payload}}); err != nil && !ended(err) {
		h.t.Fatal(err)
	}
	r, err := stream.Recv()
	if err != nil {
		return nil, err
	}
	if err := stream.Send(&nodeattestorv1.AttestRequest{Request: &nodeattestorv1.AttestRequest_ChallengeResponse{ChallengeResponse: respond(r.GetChallenge())}}); err != nil && !ended(err) {
		h.t.Fatal(err)
	}
	r, err = stream.Recv()
	if err != nil {
		return nil, err
	}
	return r.GetAgentAttributes(), nil
}

// agent says how the test agent builds its answer.
type agent struct {
	gpus      []gpuFixture
	committed []gpuFixture // GPUs the quote commits to (default: gpus)
	td        string       // trust domain bound (default: the server's)
	body      tdxtest.Body // quote body; ReportData is set from the binding unless given
}

func (h *harness) attest(a agent) (*nodeattestorv1.AgentAttributes, error) {
	h.t.Helper()
	return h.attestRaw(hello(), func(ch []byte) []byte {
		td := a.td
		if td == "" {
			td = h.td
		}
		committed := a.committed
		if committed == nil {
			committed = a.gpus
		}
		body := a.body
		if body.ReportData == nil {
			body.ReportData = evidence.TDXReportData(td, ch, evs(committed))
		}
		raw, _ := json.Marshal(evidence.TDXEvidence{Version: evidence.Version, TDXQuote: h.pki.Quote(h.t, body), GPUs: evs(a.gpus)})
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

func ppid(t *testing.T) string {
	t.Helper()
	w := newWorld(t)
	v := w.pki.Verifier(t, now, w.pki.Bundle(t, w.col))
	rd := make([]byte, 64)
	r, err := v.Verify(w.pki.Quote(t, tdxtest.Body{ReportData: rd}), rd)
	if err != nil {
		t.Fatal(err)
	}
	return r.PPID
}

func TestPassServerEdition(t *testing.T) {
	gs := []gpuFixture{gpu(t, "se-c01")}
	w := newWorld(t)
	h := start(t, w, gs, "")
	a, err := h.attest(agent{gpus: gs})
	if err != nil {
		t.Fatal(err)
	}
	m := tdxtest.MRTD(t)
	mustHave(t, a, "tdx:mrtd:"+m, "tdx:td_attributes:0x0000000010000000", "tdx:fmspc:"+tdxtest.SampleFMSPC,
		"tdx:tcb_status:UpToDate", "tdx:qe_tcb_status:UpToDate", "tdx:rtmr3:"+strings.Repeat("0", 96),
		"gpu:endorser:vendor", "gpu:endorsers:vendor", "gpu:count:1", "gpu:coverage:full", "gpu:arch:blackwell")
	for _, s := range a.SelectorValues {
		if strings.HasPrefix(s, "tdx:mr_owner") || strings.HasPrefix(s, "tdx:mr_config_id") || strings.HasPrefix(s, "tdx:tdx_module") || strings.HasPrefix(s, "snp:") {
			t.Errorf("unexpected selector %s", s)
		}
	}
	if !slices.IsSorted(a.SelectorValues) || !a.CanReattest {
		t.Errorf("selectors sorted %v, reattest %v", slices.IsSorted(a.SelectorValues), a.CanReattest)
	}
	dev := gpuDeviceID(t, "se-c01")
	if want := "spiffe://example.org/spire/agent/nvidia_gpu_tdx/" + AgentIDPart(ppid(t), []string{dev}); a.SpiffeId != want {
		t.Errorf("agent ID %s, want %s", a.SpiffeId, want)
	}
}

func gpuDeviceID(t *testing.T, name string) string {
	t.Helper()
	return testrefs.Facts(t, name).DeviceID
}

// TestAgentIDStable: the agent ID is the same for every attestation of the same platform and GPU set, whatever the
// GPU order, and changes with the GPU set.
func TestAgentIDStable(t *testing.T) {
	mq, se := gpu(t, "maxq-c01"), gpu(t, "se-c01")
	w := newWorld(t)
	ids := map[string]bool{}
	for _, gs := range [][]gpuFixture{{mq, se}, {se, mq}} {
		h := start(t, w, gs, "")
		a, err := h.attest(agent{gpus: gs})
		if err != nil {
			t.Fatal(err)
		}
		mustHave(t, a, "gpu:count:2", "gpu:endorsers:owner+vendor")
		ids[a.SpiffeId] = true
	}
	h := start(t, w, []gpuFixture{se}, "")
	a, err := h.attest(agent{gpus: []gpuFixture{se}})
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 1 || ids[a.SpiffeId] {
		t.Fatalf("agent IDs %v, one GPU %s", ids, a.SpiffeId)
	}
	if AgentIDPart("AB", []string{"x", "y"}) != AgentIDPart("ab", []string{"y", "x"}) ||
		AgentIDPart("ab", []string{"x"}) == AgentIDPart("ac", []string{"x"}) ||
		AgentIDPart("ab", []string{"xy"}) == AgentIDPart("ab", []string{"x", "y"}) {
		t.Fatal("AgentIDPart")
	}
}

func TestRefusals(t *testing.T) {
	se, mq := gpu(t, "se-c01"), gpu(t, "maxq-c01")
	one := []gpuFixture{se}
	w := newWorld(t)
	h := start(t, w, []gpuFixture{se, mq}, "")
	cases := []struct {
		name   string
		a      agent
		reason string
	}{
		{"other trust domain", agent{gpus: one, td: "example.com"}, "report_data does not match"},
		{"quote commits to fewer GPUs", agent{gpus: []gpuFixture{se, mq}, committed: one}, "report_data does not match"},
		{"quote commits to other order", agent{gpus: []gpuFixture{se, mq}, committed: []gpuFixture{mq, se}}, "report_data does not match"},
		{"debug TD", agent{gpus: one, body: tdxtest.Body{TDAttributes: tdx.AttrDebug | tdx.AttrSeptVEDisable}}, "DEBUG bit is set"},
		{"SEPT_VE_DISABLE clear", agent{gpus: one, body: tdxtest.Body{TDAttributes: 1 << 30}}, "SEPT_VE_DISABLE is clear"},
		{"MRTD not allowed", agent{gpus: one, body: tdxtest.Body{MRTD: bytes.Repeat([]byte{1}, 48)}}, "is not in allowed_mrtds"},
		{"no GPU", agent{gpus: nil}, "0 GPUs, at least 1 required"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := h.attest(c.a)
			denied(t, err, c.name, c.reason)
		})
	}
	t.Run("same card twice", func(t *testing.T) {
		h2 := start(t, w, []gpuFixture{se, se}, "")
		_, err := h2.attest(agent{gpus: []gpuFixture{se, se}})
		denied(t, err, "same card twice", "same device as GPU 0")
	})
	t.Run("replayed evidence", func(t *testing.T) {
		old := bytes.Repeat([]byte{1}, evidence.ChallengeSize)
		_, err := h.attest(agent{gpus: one, body: tdxtest.Body{ReportData: evidence.TDXReportData("example.org", old, evs(one))}})
		denied(t, err, "replay", "report_data does not match")
	})
	t.Run("SNP evidence", func(t *testing.T) {
		_, err := h.attestRaw(hello(), func([]byte) []byte {
			raw, _ := json.Marshal(evidence.Evidence{Version: evidence.Version, SNPReport: make([]byte, 1184), GPUs: evs(one)})
			return raw
		})
		refused(t, err, codes.InvalidArgument, "SNP evidence at the TDX server", "unexpected key \"snp_report\"")
	})
	t.Run("truncated quote", func(t *testing.T) {
		_, err := h.attestRaw(hello(), func(ch []byte) []byte {
			q := w.pki.Quote(t, tdxtest.Body{ReportData: evidence.TDXReportData("example.org", ch, evs(one))})
			raw, _ := json.Marshal(evidence.TDXEvidence{Version: evidence.Version, TDXQuote: q[:2000], GPUs: evs(one)})
			return raw
		})
		denied(t, err, "truncated quote", "parse TDX quote")
	})
	t.Run("hello version 1", func(t *testing.T) {
		_, err := h.attestRaw([]byte(`{"version":1}`), func([]byte) []byte { return nil })
		refused(t, err, codes.InvalidArgument, "old hello", "version 1")
	})
}

func TestPins(t *testing.T) {
	gs := []gpuFixture{gpu(t, "se-c01")}
	w := newWorld(t)
	r1 := bytes.Repeat([]byte{0x11}, 48)
	owner := bytes.Repeat([]byte{0x22}, 48)
	hx := func(b []byte) string { return strings.ToLower(hexs(b)) }
	h := start(t, w, gs, `allowed_rtmr1 = ["`+hx(r1)+`"]`+"\n"+`allowed_mr_owners = ["`+hx(owner)+`"]`+"\n"+
		`allowed_rtmr3 = ["`+strings.Repeat("0", 96)+`"]`)
	rtmrs := [][]byte{make([]byte, 48), r1, make([]byte, 48), make([]byte, 48)}
	a, err := h.attest(agent{gpus: gs, body: tdxtest.Body{RTMRs: rtmrs, MROwner: owner}})
	if err != nil {
		t.Fatal(err)
	}
	mustHave(t, a, "tdx:rtmr1:"+hx(r1), "tdx:mr_owner:"+hx(owner))
	_, err = h.attest(agent{gpus: gs, body: tdxtest.Body{MROwner: owner}})
	denied(t, err, "RTMR1 not pinned value", "TDX rtmr1 ")
	_, err = h.attest(agent{gpus: gs, body: tdxtest.Body{RTMRs: rtmrs}})
	denied(t, err, "MR_OWNER unset", "is not in allowed_mr_owners")
	rtmrs3 := [][]byte{make([]byte, 48), r1, make([]byte, 48), bytes.Repeat([]byte{3}, 48)}
	_, err = h.attest(agent{gpus: gs, body: tdxtest.Body{RTMRs: rtmrs3, MROwner: owner}})
	denied(t, err, "RTMR3 extended", "is not in allowed_rtmr3")
}

func TestTCBStatusPolicy(t *testing.T) {
	gs := []gpuFixture{gpu(t, "se-c01")}
	w := newWorld(t)
	w.col.Levels = []tdxtest.Level{{Status: tdx.StatusOutOfDate, Advisory: []string{"INTEL-SA-00000"}}}
	h := start(t, w, gs, "")
	_, err := h.attest(agent{gpus: gs})
	denied(t, err, "OutOfDate by default", "failed TCB status check")
	h = start(t, w, gs, `allowed_tcb_statuses = ["UpToDate", "OutOfDate"]`)
	a, err := h.attest(agent{gpus: gs})
	if err != nil {
		t.Fatal(err)
	}
	mustHave(t, a, "tdx:tcb_status:OutOfDate", "tdx:qe_tcb_status:UpToDate")
}

func TestTerseRefusalByDefault(t *testing.T) {
	gs := []gpuFixture{gpu(t, "se-c01")}
	w := newWorld(t)
	h := serve(t, w.plugin(t, gs), w.pki)
	if err := h.configure("example.org", refsHCL(t)+`intel_collateral = ["unused"]`+"\n"+`allowed_mrtds = ["`+strings.Repeat("ab", 48)+`"]`); err != nil {
		t.Fatal(err)
	}
	_, err := h.attest(agent{gpus: gs})
	denied(t, err, "terse", "the reason is in the SPIRE server log")
	if strings.Contains(status.Convert(err).Message(), "MRTD") {
		t.Fatalf("reason leaked: %v", err)
	}
}

func TestChallengeExpires(t *testing.T) {
	gs := []gpuFixture{gpu(t, "se-c01")}
	w := newWorld(t)
	p := w.plugin(t, gs)
	p.challengeTimeout = 50 * time.Millisecond
	h := serve(t, p, w.pki)
	if err := h.configure("example.org", baseHCL(t)+allowMRTD(t)); err != nil {
		t.Fatal(err)
	}
	stream, err := h.client.Attest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&nodeattestorv1.AttestRequest{Request: &nodeattestorv1.AttestRequest_Payload{Payload: hello()}}); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); status.Code(err) != codes.DeadlineExceeded {
		t.Fatalf("unanswered challenge: want DeadlineExceeded, got %v", err)
	}
	// a timely answer still attests
	if _, err := h.attest(agent{gpus: gs}); err != nil {
		t.Fatalf("control: %v", err)
	}
}

func TestNotConfigured(t *testing.T) {
	w := newWorld(t)
	h := serve(t, w.plugin(t, nil), w.pki)
	_, err := h.attestRaw(hello(), func([]byte) []byte { return nil })
	refused(t, err, codes.FailedPrecondition, "unconfigured", "not configured")
}

func hexs(b []byte) string {
	const d = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, d[c>>4], d[c&15])
	}
	return string(out)
}
