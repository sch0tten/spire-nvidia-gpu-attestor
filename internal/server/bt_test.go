package server

// Battle-test cases (independent review, 2026-11-30): see pkg/gpuattest/bt_test.go for the Regression / INFO / HOLDS
// convention.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-sev-guest/abi"
	"github.com/hashicorp/go-hclog"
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

// FACT behind battle-test F1 (high, claim/deployment; fixed in the documentation and by the identity selectors and
// warnings, not by the fixtures): in the three live attestations the launch measurement does not identify the
// guest software. Three different guests (cvm-ot-snp, cvm-l3snp, cvm-ot-2gpu: different report IDs, different GPU
// sets, two different disks) carry the SAME measurement, and every other field of the SNP report that could name an
// image or its owner (host_data, id_key_digest, author_key_digest, family_id, image_id) is zero. The lab's domain XML
// says why: "firmware boots the disk (measurement covers the firmware only)". DESIGN §1 rests the no-relay argument
// on "pinning the SNP launch measurement of a trusted image"; with this measurement the pin names the OVMF build
// and vCPU count, not the image, so whoever controls the guest disk (the host operator SNP is meant to exclude)
// controls what the "attested guest software" does.
//
// The M2 recordings (format 1) keep showing it. The measured-boot recordings (e2e-v2) are the fix in deployment:
// TestE2EV2ImageIdentity checks that they carry host_data and an ID block and a measurement other than this one.
func TestBT_FixturesShareOneMeasurementAndNameNoImage(t *testing.T) {
	caps := e2eV1(t)
	if len(caps) < 3 {
		t.Fatalf("want the three live captures, have %d", len(caps))
	}
	ids, counts := map[string]bool{}, map[int]bool{}
	for _, c := range caps {
		r, err := abi.ReportToProto(c.ev.SNPReport)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.ToLower(hexs(r.Measurement)); got != measurement {
			t.Fatalf("%s: measurement %s (finding changed: the guests now differ)", c.name, got)
		}
		for name, f := range map[string][]byte{"host_data": r.HostData, "id_key_digest": r.IdKeyDigest,
			"author_key_digest": r.AuthorKeyDigest, "family_id": r.FamilyId, "image_id": r.ImageId} {
			if len(bytes.Trim(f, "\x00")) != 0 {
				t.Fatalf("%s: %s is set: the report now names an image or owner", c.name, name)
			}
		}
		ids[hexs(r.ReportId)] = true
		counts[len(c.ev.GPUs)] = true
	}
	if len(ids) != len(caps) || len(counts) < 2 {
		t.Fatalf("captures are not distinct guest launches: %d report IDs, GPU counts %v", len(ids), counts)
	}
	t.Logf("%d guest launches, %d distinct GPU counts, one measurement %s…, no image/owner field set", len(ids), len(counts), measurement[:16])
}

func hexs(b []byte) string {
	const d = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, x := range b {
		out = append(out, d[x>>4], d[x&15])
	}
	return string(out)
}

// Regression (battle-test F2): the server used to report uncovered non-zero blocks nowhere. With the 2026-11-09
// enrolment (blocks 16 and 44 uncovered) the live Max-Q attestation is now refused by default; with
// uncovered_blocks = "report" it is accepted, the blocks are logged at Info and gpu:coverage:partial is emitted.
func TestBT_UncoveredBlocksReportedByTheServer(t *testing.T) {
	for _, c := range e2eCaptures(t) {
		if c.name != "e2e/maxq-snp-01" {
			continue
		}
		partialHCL := strings.Replace(realHCL(t, false, allowM), `reference_values = ["`,
			`reference_values = ["`+fixtures.Refvals(t, testrefs.Owner)[0]+`", "`, 1)
		run := func(extra string) (*nodeattestorv1.AgentAttributes, string, error) {
			var log bytes.Buffer
			p := realPlugin(t, c)
			// call the plugin directly (no go-plugin harness, which installs its own logger) so the log is ours
			p.SetLogger(hclog.New(&hclog.LoggerOptions{Output: &syncWriter{w: &log}, Level: hclog.Info}))
			if _, err := p.Configure(context.Background(), &configv1.ConfigureRequest{
				CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: e2eTrustDomain}, HclConfiguration: partialHCL + extra}); err != nil {
				t.Fatal(err)
			}
			fs := &fakeStream{in: []*nodeattestorv1.AttestRequest{
				{Request: &nodeattestorv1.AttestRequest_Payload{Payload: hello()}},
				{Request: &nodeattestorv1.AttestRequest_ChallengeResponse{ChallengeResponse: c.raw}},
			}}
			err := p.Attest(fs)
			if err != nil {
				return nil, log.String(), err
			}
			return fs.out[len(fs.out)-1].GetAgentAttributes(), log.String(), nil
		}
		if _, log, err := run(""); err == nil || !strings.Contains(log, "[16 44] are covered by no reference value") {
			t.Fatalf("default: want a refusal naming blocks 16 and 44 in the server log, got %v\n%s", err, log)
		}
		a, log, err := run("\nuncovered_blocks = \"report\"")
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(a.SelectorValues, "gpu:coverage:partial") || slices.Contains(a.SelectorValues, "gpu:coverage:full") {
			t.Fatalf("selectors %v", a.SelectorValues)
		}
		if !strings.Contains(log, "uncovered_blocks=\"[16 44]\"") || !strings.Contains(log, "[INFO]") {
			t.Fatalf("no Info line naming the blocks:\n%s", log)
		}
		return
	}
	t.Fatal("e2e/maxq-snp-01 capture missing")
}

// fakeStream plays the SPIRE side of Attest in-process.
type fakeStream struct {
	nodeattestorv1.NodeAttestor_AttestServer
	in  []*nodeattestorv1.AttestRequest
	out []*nodeattestorv1.AttestResponse
}

func (f *fakeStream) Recv() (*nodeattestorv1.AttestRequest, error) {
	r := f.in[0]
	f.in = f.in[1:]
	return r, nil
}
func (f *fakeStream) Send(r *nodeattestorv1.AttestResponse) error {
	f.out = append(f.out, r)
	return nil
}
func (f *fakeStream) Context() context.Context { return context.Background() }

type syncWriter struct {
	mu sync.Mutex
	w  *bytes.Buffer
}

func (s *syncWriter) Write(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(b)
}

// Regression (battle-test F4): repeated keys used to be merged (lists) or last-wins (scalars), so a later line could
// silently widen the policy (allow_any false then true; a second allow-list; a second amd_product). Now refused by
// Configure and Validate alike.
func TestBT_RepeatedConfigKeysRefused(t *testing.T) {
	gs := []gpuFixture{gpu(t, "se-c01")}
	core := &configv1.CoreConfiguration{TrustDomain: "td"}
	other := strings.Repeat("11", 48)
	for name, hcl := range map[string]string{
		"allow_any false then true":   baseHCL + refsHCL(t, false) + "allow_any_snp_measurement = false\nallow_any_snp_measurement = true\n",
		"two allow-lists":             baseHCL + refsHCL(t, false) + `allowed_snp_measurements = ["` + other + `"]` + "\n" + allowM,
		"amd_product twice":           `vcek_path = "unused" ask_path = "unused" ark_path = "unused" amd_product = "nonsense"` + "\n" + `amd_product = "siena"` + "\n" + refsHCL(t, false) + allowM,
		"min_gpus as a quoted number": baseHCL + refsHCL(t, false) + allowM + "\nmin_gpus = \"2\"",
	} {
		t.Run(name, func(t *testing.T) {
			h := serve(t, stubbed(gs, goodSNP()))
			_, err := h.config.Configure(context.Background(), &configv1.ConfigureRequest{CoreConfiguration: core, HclConfiguration: hcl})
			if status.Code(err) != codes.InvalidArgument {
				t.Fatalf("want InvalidArgument, got %v", err)
			}
			v, err := h.config.Validate(context.Background(), &configv1.ValidateRequest{CoreConfiguration: core, HclConfiguration: hcl})
			if err != nil || v.Valid {
				t.Fatalf("validate: %+v %v", v, err)
			}
		})
	}
}

// Regression (battle-test info item): encoding/json matches field names case-insensitively and lets the last
// duplicate win, so one evidence used to have many accepted spellings and an earlier decoy "gpus" was ignored (a proxy
// or audit log parsing differently could see other GPUs than the server appraises). The decoder now accepts only the
// exact key spellings, each once per object.
func TestBT_EvidenceJSONDuplicateAndCaseVariantKeysRefused(t *testing.T) {
	c := e2eCaptures(t)[0]
	h := startReal(t, c, true, allowM)
	var m map[string]json.RawMessage
	if err := json.Unmarshal(c.raw, &m); err != nil {
		t.Fatal(err)
	}
	for name, doc := range map[string]string{
		"decoy gpus first":  `{"gpus":[],"version":1,"gpus":` + string(m["gpus"]) + `,"snp_report":` + string(m["snp_report"]) + `}`,
		"case variant keys": `{"VERSION":1,"Gpus":` + string(m["gpus"]) + `,"snp_report":` + string(m["snp_report"]) + `}`,
		"case duplicate":    `{"version":1,"gpus":` + string(m["gpus"]) + `,"GPUS":[],"snp_report":` + string(m["snp_report"]) + `}`,
	} {
		_, err := h.send(t, []byte(doc))
		refused(t, err, codes.InvalidArgument, name, "challenge response")
	}
	if _, err := h.send(t, c.raw); err != nil {
		t.Fatalf("control: %v", err)
	}
}

// Regression (battle-test info item): refusal reasons used to reach the unauthenticated caller verbatim (which
// measurement, which blocks, which RIM id), so a caller with one genuine device could enumerate the server's policy.
// By default the agent now gets a reference and the server logs the reason under it; detailed_refusals = true (lab
// use) restores the reasons.
func TestBT_RefusalReasonsStayInTheServerLog(t *testing.T) {
	for _, c := range e2eCaptures(t) {
		if c.name != "e2e/maxq-snp-01" {
			continue
		}
		_, err := serveWithRefs(t, c, tamperedOwner(t), false).send(t, c.raw)
		msg := status.Convert(err).Message()
		if status.Code(err) != codes.PermissionDenied || strings.Contains(msg, "blocks") || strings.Contains(msg, "NV_GPU") ||
			strings.Contains(msg, measurement) || !strings.Contains(msg, "ref ") {
			t.Fatalf("default refusal discloses or lacks the reference: %v", err)
		}
		_, err = serveWithRefs(t, c, tamperedOwner(t), true).send(t, c.raw)
		refused(t, err, codes.PermissionDenied, "detailed", "measurement mismatch in blocks [2]")
		// and the reason is in the server log, under the same reference
		var log bytes.Buffer
		p := realPlugin(t, c)
		p.SetLogger(hclog.New(&hclog.LoggerOptions{Output: &syncWriter{w: &log}, Level: hclog.Info}))
		if _, err := p.Configure(context.Background(), &configv1.ConfigureRequest{
			CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: e2eTrustDomain},
			HclConfiguration:  refsOnlyHCL(t, tamperedOwner(t), false)}); err != nil {
			t.Fatal(err)
		}
		fs := &fakeStream{in: []*nodeattestorv1.AttestRequest{
			{Request: &nodeattestorv1.AttestRequest_Payload{Payload: hello()}},
			{Request: &nodeattestorv1.AttestRequest_ChallengeResponse{ChallengeResponse: c.raw}},
		}}
		err = p.Attest(fs)
		ref := strings.Fields(strings.SplitN(status.Convert(err).Message(), "ref ", 2)[1])[0]
		ref = strings.TrimSuffix(ref, ";")
		if !strings.Contains(log.String(), "ref="+ref) || !strings.Contains(log.String(), "measurement mismatch in blocks [2]") {
			t.Fatalf("server log lacks the reason under ref %s:\n%s", ref, log.String())
		}
	}
}

func refsOnlyHCL(t *testing.T, ownerPath string, detailed bool) string {
	t.Helper()
	return "vcek_path = \"" + fixtures.Path(t, "snp", "vcek.pem") + "\"\nask_path = \"" + fixtures.Path(t, "snp", "ask.pem") +
		"\"\nark_path = \"" + fixtures.Path(t, "snp", "ark.pem") + "\"\namd_product = \"siena\"\n" +
		`reference_values = ["` + testrefs.VendorFile(t) + `", "` + ownerPath + `"]` + "\n" + allowM +
		fmt.Sprintf("\ndetailed_refusals = %v", detailed)
}

func serveWithRefs(t *testing.T, c e2eCapture, ownerPath string, detailed bool) *harness {
	t.Helper()
	h := serve(t, realPlugin(t, c))
	h.configure(t, e2eTrustDomain, refsOnlyHCL(t, ownerPath, detailed))
	return h
}

// Regression (battle-test info item): a challenge used to stay answerable for as long as the caller kept the RPC
// open, each idle attestation holding a plugin goroutine. A challenge now expires (DefaultChallengeTimeout, a minute;
// shortened here): the idle stream ends with DeadlineExceeded and its goroutines are released.
func TestBT_ChallengeExpires(t *testing.T) {
	gs := []gpuFixture{gpu(t, "se-c01")}
	p := stubbed(gs, goodSNP())
	p.challengeTimeout = 200 * time.Millisecond
	h := serve(t, p)
	h.configure(t, "td", baseHCL+refsHCL(t, false)+allowM)
	before := runtime.NumGoroutine()
	const n = 32
	var streams []nodeattestorv1.NodeAttestor_AttestClient
	for i := 0; i < n; i++ {
		s, err := h.client.Attest(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Send(&nodeattestorv1.AttestRequest{Request: &nodeattestorv1.AttestRequest_Payload{Payload: hello()}}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Recv(); err != nil {
			t.Fatal(err)
		}
		streams = append(streams, s)
	}
	for _, s := range streams {
		if _, err := s.Recv(); status.Code(err) != codes.DeadlineExceeded {
			t.Fatalf("idle stream: want DeadlineExceeded, got %v", err)
		}
	}
	// a late answer is not accepted
	ev := evidence.Evidence{Version: evidence.Version, GPUs: []nvgpu.Evidence{gs[0].ev}}
	ev.SNPReport = stubReport(evidence.SNPReportData(h.td, challenge, ev.GPUs))
	raw, _ := json.Marshal(ev)
	_ = streams[0].Send(&nodeattestorv1.AttestRequest{Request: &nodeattestorv1.AttestRequest_ChallengeResponse{ChallengeResponse: raw}})
	if r, err := streams[0].Recv(); err == nil && r.GetAgentAttributes() != nil {
		t.Fatal("a late answer attested")
	}
	time.Sleep(200 * time.Millisecond)
	if held := runtime.NumGoroutine() - before; held > n/2 {
		t.Errorf("%d goroutines still held after expiry", held)
	}
	// a timely answer still works
	if _, err := h.attest(t, gs, nil, false); err != nil {
		t.Fatalf("control: %v", err)
	}
}

// HOLDS: the SNP policy checks. INFO inside: bits the plugin does not look at (SMT, single socket, CXL, AES-256-XTS,
// RAPL, ciphertext hiding, page swap) are accepted and only show in snp:policy, so an entry that does not pin
// snp:policy accepts any of them.
func TestBT_PolicyBitsOnlyDebugAndMigrationRefused(t *testing.T) {
	gs := []gpuFixture{gpu(t, "se-c01")}
	for bit := 16; bit <= 25; bit++ {
		raw := uint64(0x20000) | 1<<uint(bit)
		pol, err := abi.ParseSnpPolicy(raw)
		if err != nil {
			t.Fatalf("bit %d: %v", bit, err)
		}
		res := goodSNP()
		res.Policy, res.PolicyRaw = pol, raw
		h := serve(t, stubbed(gs, res))
		h.configure(t, "td", baseHCL+refsHCL(t, false)+allowM)
		_, err = h.attest(t, gs, nil, false)
		wantRefused := bit == 18 || bit == 19
		if (err != nil) != wantRefused {
			t.Fatalf("policy bit %d: refused=%v, want %v (%v)", bit, err != nil, wantRefused, err)
		}
		want := map[int]string{19: "DEBUG", 18: "MIGRATE_MA"}[bit]
		if wantRefused && !strings.Contains(err.Error(), fmt.Sprintf("SNP guest policy %#x: %s is allowed", raw, want)) {
			t.Fatalf("policy bit %d: refusal does not name the policy: %v", bit, err)
		}
	}
}

// HOLDS: VMPL, measurement allow-list and report-ID checks use the verifier's result; the trust domain cannot be
// influenced by the attester; the agent ID is exactly the report ID.
func TestBT_AgentIDIsReportIDOnly(t *testing.T) {
	gs := []gpuFixture{gpu(t, "se-c01")}
	res := goodSNP()
	res.ReportID = strings.Repeat("cd", 32)
	h := serve(t, stubbed(gs, res))
	h.configure(t, "td", baseHCL+refsHCL(t, false)+allowM)
	a, err := h.attest(t, gs, nil, false)
	if err != nil || a.SpiffeId != "spiffe://td/spire/agent/nvidia_gpu_snp/"+res.ReportID {
		t.Fatalf("%v %v", a, err)
	}
}

var _ = snp.Result{}

// Regression (battle-test F3): wire format 1 bound the evidence to the challenge only, so a recorded live answer for
// one trust domain was accepted unchanged by a server of another trust domain issuing the same challenge
// (a server the agent talks to could relay a live challenge from another deployment). Wire format 2 puts the trust
// domain into the GPU nonce and the report_data. Shown on the stub harness (the live recordings are format 1): the
// test agent binds its evidence to one trust domain, the plugin is configured for another.
func TestBT_EvidenceBoundToTrustDomain(t *testing.T) {
	gs := []gpuFixture{gpu(t, "se-c01")}
	h := serve(t, stubbed(gs, goodSNP()))
	h.configure(t, "acme.example", baseHCL+refsHCL(t, false)+allowM)
	h.td = e2eTrustDomain // the agent answers as for example.org
	_, err := h.attest(t, gs, nil, false)
	denied(t, err, "evidence bound to another trust domain", "binding value")
	h.td = "acme.example"
	if _, err := h.attest(t, gs, nil, false); err != nil {
		t.Fatalf("control (same trust domain): %v", err)
	}
	// Under the format-1 derivation (kept only to replay the M2 recordings) the cross-domain reuse still works, which
	// is why the production plugin no longer speaks it (TestE2EProductionRefusesFormat1).
	c := e2eCaptures(t)[0]
	h1 := serve(t, realPlugin(t, c))
	h1.configure(t, "acme.example", realHCL(t, true, allowM))
	if _, err := h1.send(t, c.raw); err != nil {
		t.Fatalf("format-1 replay at another trust domain: %v", err)
	}
}

// Regression (battle-test F1, reworded after recheck R1): Configure states that the allowed measurements name the
// guest image only for a measured direct boot (whatever identity list is pinned: host_data and an ID block do not
// change that), an attestation whose report carries no host_data and no ID block is noted once per measurement, and
// no snp:host_data / ID-block selector is emitted for zero fields.
func TestBT_BareMeasurementWarnings(t *testing.T) {
	c := e2eCaptures(t)[0]
	var log bytes.Buffer
	p := realPlugin(t, c)
	p.SetLogger(hclog.New(&hclog.LoggerOptions{Output: &syncWriter{w: &log}, Level: hclog.Info}))
	if _, err := p.Configure(context.Background(), &configv1.ConfigureRequest{
		CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: e2eTrustDomain}, HclConfiguration: realHCL(t, true, allowM)}); err != nil {
		t.Fatal(err)
	}
	attest := func() *nodeattestorv1.AgentAttributes {
		fs := &fakeStream{in: []*nodeattestorv1.AttestRequest{
			{Request: &nodeattestorv1.AttestRequest_Payload{Payload: hello()}},
			{Request: &nodeattestorv1.AttestRequest_ChallengeResponse{ChallengeResponse: c.raw}},
		}}
		if err := p.Attest(fs); err != nil {
			t.Fatal(err)
		}
		return fs.out[len(fs.out)-1].GetAgentAttributes()
	}
	a := attest()
	attest()
	out := log.String()
	if !strings.Contains(out, "identify the guest image only if they are measured direct boots") {
		t.Errorf("no Configure statement about the measurements:\n%s", out)
	}
	if n := strings.Count(out, "carries no host_data and no ID block"); n != 1 {
		t.Errorf("attestation note logged %d times, want once per measurement:\n%s", n, out)
	}
	for _, s := range a.SelectorValues {
		for _, f := range []string{"snp:host_data:", "snp:id_key_digest:", "snp:author_key_digest:", "snp:family_id:", "snp:image_id:"} {
			if strings.HasPrefix(s, f) {
				t.Errorf("identity selector %s for a zero field", s)
			}
		}
	}
}
