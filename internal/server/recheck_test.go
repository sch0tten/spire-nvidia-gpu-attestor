package server

// Independent re-check before publication (2026-12-01; findings R1-R7 in docs/REVIEWS.md).
// Convention, as in the battle-test files: "Regression" tests pin a recheck finding that was fixed (R2-R4, R6, R7 and
// the code half of R1); TestRC_INFO_* records a limit stated in docs/DESIGN.md §1; every other TestRC_* asserts a
// defence that held against a variant of an original attack.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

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

// rcZeroIdentity is an SNP result as a disk-boot guest gives it (the M2 recordings): every identity field zero.
func rcZeroIdentity() snp.Result {
	r := goodSNP()
	r.HostData, r.IDKeyDigest, r.AuthorKeyDigest = strings.Repeat("0", 64), strings.Repeat("0", 96), strings.Repeat("0", 96)
	r.FamilyID, r.ImageID = strings.Repeat("0", 32), strings.Repeat("0", 32)
	return r
}

// rcDirect configures a stubbed plugin in-process with a captured logger (no go-plugin harness, which installs its
// own logger) and returns it with the log and the Validate notes.
func rcDirect(t *testing.T, gs []gpuFixture, res snp.Result, td, hcl string) (*Plugin, *bytes.Buffer, []string, error) {
	t.Helper()
	log := new(bytes.Buffer)
	p := stubbed(gs, res)
	p.SetLogger(hclog.New(&hclog.LoggerOptions{Output: &syncWriter{w: log}, Level: hclog.Info}))
	core := &configv1.CoreConfiguration{TrustDomain: td}
	v, err := p.Validate(context.Background(), &configv1.ValidateRequest{CoreConfiguration: core, HclConfiguration: hcl})
	if err != nil {
		t.Fatalf("Validate RPC: %v", err)
	}
	_, err = p.Configure(context.Background(), &configv1.ConfigureRequest{CoreConfiguration: core, HclConfiguration: hcl})
	return p, log, v.Notes, err
}

// rcAttestDirect plays an honest agent against p in-process (stub SNP report committing to the GPUs sent).
func rcAttestDirect(p *Plugin, td string, gs []gpuFixture) (*nodeattestorv1.AgentAttributes, error) {
	ev := evidence.Evidence{Version: evidence.Version}
	for _, g := range gs {
		ev.GPUs = append(ev.GPUs, g.ev)
	}
	ev.SNPReport = stubReport(evidence.SNPReportData(td, challenge, ev.GPUs))
	raw, _ := json.Marshal(ev)
	fs := &fakeStream{in: []*nodeattestorv1.AttestRequest{
		{Request: &nodeattestorv1.AttestRequest_Payload{Payload: hello()}},
		{Request: &nodeattestorv1.AttestRequest_ChallengeResponse{ChallengeResponse: raw}},
	}}
	if err := p.Attest(fs); err != nil {
		return nil, err
	}
	return fs.out[len(fs.out)-1].GetAgentAttributes(), nil
}

// Regression (recheck R2): an all-zero entry used to be accepted in every one of the five identity lists; a report
// with no identity at all (the M2 disk-boot shape) then attested and the per-report note was skipped. A zero value
// means "not set by the launch" and is now refused at Configure and Validate.
func TestRC_ZeroIdentityAllowListEntryRefused(t *testing.T) {
	gs := []gpuFixture{gpu(t, "se-c01")}
	for _, f := range identityFields {
		t.Run(f.key, func(t *testing.T) {
			hcl := baseHCL + refsHCL(t, false) + allowM + "\n" + f.key + ` = ["` + strings.Repeat("00", f.size) + `"]`
			if _, _, _, err := rcDirect(t, gs, rcZeroIdentity(), "td", hcl); err == nil || !strings.Contains(err.Error(), "all-zero") {
				t.Fatalf("an all-zero %s entry: %v", f.key, err)
			}
			// also next to a valid entry
			hcl = baseHCL + refsHCL(t, false) + allowM + "\n" + f.key + ` = ["` + strings.Repeat("ab", f.size) + `", "` + strings.Repeat("0", 2*f.size) + `"]`
			if _, _, _, err := rcDirect(t, gs, rcZeroIdentity(), "td", hcl); err == nil {
				t.Fatalf("a zero entry next to a valid one in %s was accepted", f.key)
			}
		})
	}
}

// Regression (recheck R1, the warning's trigger): any identity list used to silence the Configure warning, including
// family/image ID lists, which carry no authority without a pinned ID key. No list silences it now: the plugin cannot
// tell a measured-boot measurement from a firmware-only one, and host_data / an ID block do not answer that question.
func TestRC_NoIdentityListSilencesTheMeasurementStatement(t *testing.T) {
	gs := []gpuFixture{gpu(t, "se-c01")}
	res := goodSNP()
	res.FamilyID, res.ImageID = strings.Repeat("44", 16), strings.Repeat("55", 16)
	res.IDKeyDigest, res.HostData = strings.Repeat("ee", 48), strings.Repeat("99", 32)
	for _, extra := range []string{
		`allowed_family_ids = ["` + res.FamilyID + `"]`,
		`allowed_image_ids = ["` + res.ImageID + `"]`,
		`allowed_id_key_digests = ["` + res.IDKeyDigest + `"]`,
		`allowed_host_data = ["` + res.HostData + `"]`,
	} {
		p, log, notes, err := rcDirect(t, gs, res, "td", baseHCL+refsHCL(t, false)+allowM+"\n"+extra)
		if err != nil {
			t.Fatal(err)
		}
		if len(notes) != 1 || !strings.Contains(notes[0], "measured direct boots") || !strings.Contains(log.String(), "measured direct boots") {
			t.Fatalf("%s silenced the statement: %v\n%s", extra, notes, log)
		}
		if _, err := rcAttestDirect(p, "td", gs); err != nil {
			t.Fatalf("%s: %v", extra, err)
		}
	}
}

// Regression (recheck R4): an explicitly empty identity allow-list used to mean "not pinned" (fail open), while an
// empty measurement list was refused. A present but empty identity list is now refused too.
func TestRC_EmptyIdentityAllowListRefused(t *testing.T) {
	gs := []gpuFixture{gpu(t, "se-c01")}
	res := goodSNP()
	res.HostData, res.IDKeyDigest = strings.Repeat("99", 32), strings.Repeat("22", 48)
	if _, _, _, err := rcDirect(t, gs, res, "td", baseHCL+refsHCL(t, false)+"allowed_snp_measurements = []"); err == nil ||
		!strings.Contains(err.Error(), "allowed_snp_measurements is required") {
		t.Fatalf("an empty measurement list: %v", err)
	}
	for _, f := range identityFields {
		hcl := baseHCL + refsHCL(t, false) + allowM + "\n" + f.key + " = []\n" + `allowed_id_key_digests = ["` + res.IDKeyDigest + `"]`
		if f.key == "allowed_id_key_digests" {
			hcl = baseHCL + refsHCL(t, false) + allowM + "\n" + f.key + " = []"
		}
		if _, _, _, err := rcDirect(t, gs, res, "td", hcl); err == nil || !strings.Contains(err.Error(), "present but empty") {
			t.Errorf("empty %s: %v", f.key, err)
		}
	}
}

// INFO: the allow-lists are independent sets, so they admit the cross product: with two images allowed, the
// measurement of one with the host_data of the other passes. Pairing is left to registration entries (a node entry
// that pins both selectors). Worth one sentence in DESIGN §1 next to "selectors are sets".
func TestRC_INFO_AllowListsAdmitTheCrossProduct(t *testing.T) {
	gs := []gpuFixture{gpu(t, "se-c01")}
	m2 := strings.Repeat("7c", 48)
	h1, h2 := strings.Repeat("a1", 32), strings.Repeat("b2", 32)
	res := goodSNP()  // measurement of image 1 ...
	res.HostData = h2 // ... with the host_data meant for image 2
	hcl := baseHCL + refsHCL(t, false) + fmt.Sprintf("allowed_snp_measurements = [%q, %q]\nallowed_host_data = [%q, %q]", measurement, m2, h1, h2)
	p, _, _, err := rcDirect(t, gs, res, "td", hcl)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rcAttestDirect(p, "td", gs); err != nil {
		t.Fatalf("the cross pair is now refused (limit changed): %v", err)
	}
}

// Allow-list normalisation holds: entries are matched as lower-case hex of the exact size; upper case and
// surrounding white space are accepted, a 0x prefix, a truncated or over-long value, inner white space and non-hex
// are refused at Configure; a report value differing in one nibble is refused.
func TestRC_IdentityAllowListNormalisation(t *testing.T) {
	gs := []gpuFixture{gpu(t, "se-c01")}
	hd := strings.Repeat("ab", 32)
	res := goodSNP()
	res.HostData = hd
	for name, tc := range map[string]struct {
		entry string
		conf  bool // Configure accepts
		pass  bool
	}{
		"exact":             {hd, true, true},
		"upper case":        {strings.ToUpper(hd), true, true},
		"mixed case":        {"Ab" + hd[2:], true, true},
		"surrounding space": {" " + hd + "\\n", true, true},
		"0x prefix":         {"0x" + hd, false, false},
		"one byte short":    {hd[2:], false, false},
		"one byte long":     {hd + "ab", false, false},
		"odd length":        {hd[1:], false, false},
		"inner space":       {hd[:32] + " " + hd[32:], false, false},
		"non-hex":           {"zz" + hd[2:], false, false},
		"empty string":      {"", false, false},
		"one nibble off":    {"bb" + hd[2:], true, false},
		"prefix + zeros":    {hd[:32] + strings.Repeat("0", 32), true, false},
	} {
		t.Run(name, func(t *testing.T) {
			p, _, _, err := rcDirect(t, gs, res, "td", baseHCL+refsHCL(t, false)+allowM+"\nallowed_host_data = [\""+tc.entry+"\"]")
			if (err == nil) != tc.conf {
				t.Fatalf("Configure: %v, want accepted=%v", err, tc.conf)
			}
			if err != nil {
				return
			}
			_, err = rcAttestDirect(p, "td", gs)
			if (err == nil) != tc.pass {
				t.Fatalf("attest: %v, want pass=%v", err, tc.pass)
			}
		})
	}
}

var rcTerse = regexp.MustCompile(`^attestation refused \(ref [0-9a-f]{8}; the reason is in the SPIRE server log\)$`)

// Terse refusals hold on every appraisal path of the production plugin (real format-2 evidence, default
// detailed_refusals): whatever fails, the caller sees PermissionDenied and the same sentence with a fresh reference,
// and nothing else. The detail-carrying InvalidArgument path is reserved for malformed input.
func TestRC_TerseRefusalOnEveryAppraisalPath(t *testing.T) {
	for _, c := range e2eV2(t) {
		if !strings.Contains(c.name, "maxq") {
			continue
		}
		m, hd, idk := selector(c.selectors, "snp:measurement:"), selector(c.selectors, "snp:host_data:"), selector(c.selectors, "snp:id_key_digest:")
		conf := func(refs, allow, extra string) string {
			return fmt.Sprintf("vcek_path = %q\nask_path = %q\nark_path = %q\namd_product = \"siena\"\n%s\n%s\n%s",
				fixtures.Path(t, "snp", "vcek.pem"), fixtures.Path(t, "snp", "ask.pem"), fixtures.Path(t, "snp", "ark.pem"), refs, allow, extra)
		}
		good := `reference_values = ["` + testrefs.VendorFile(t) + `", "` + testrefs.OwnerFullFile(t) + `"]`
		flipGPU := func(raw []byte) []byte {
			ev := cloneEv(c.ev)
			ev.GPUs[0].Report = flip(ev.GPUs[0].Report, 100)
			return encode(t, ev)
		}
		flipSNP := func(raw []byte) []byte {
			ev := cloneEv(c.ev)
			ev.SNPReport = flip(ev.SNPReport, 0x90) // measurement
			return encode(t, ev)
		}
		same := func(raw []byte) []byte { return raw }
		refs := map[string]bool{}
		for name, tc := range map[string]struct {
			td, hcl string
			mut     func([]byte) []byte
		}{
			"other measurement":   {e2eTrustDomain, conf(good, strings.Replace(c.allow, m, measurement, 1), ""), same},
			"other host_data":     {e2eTrustDomain, conf(good, strings.Replace(c.allow, hd, strings.Repeat("0f", 32), 1), ""), same},
			"other ID key":        {e2eTrustDomain, conf(good, strings.Replace(c.allow, idk, strings.Repeat("0e", 48), 1), ""), same},
			"author key pinned":   {e2eTrustDomain, conf(good, c.allow, `allowed_author_key_digests = ["`+strings.Repeat("0d", 48)+`"]`), same},
			"tampered owner":      {e2eTrustDomain, conf(`reference_values = ["`+testrefs.VendorFile(t)+`", "`+tamperedOwner(t)+`"]`, c.allow, ""), same},
			"no owner enrolment":  {e2eTrustDomain, conf(`reference_values = ["`+testrefs.VendorFile(t)+`"]`, c.allow, ""), same},
			"uncovered blocks":    {e2eTrustDomain, conf(`reference_values = ["`+testrefs.VendorFile(t)+`", "`+fixtures.Refvals(t, testrefs.Owner)[0]+`"]`, c.allow, ""), same},
			"min_gpus 2":          {e2eTrustDomain, conf(good, c.allow, "min_gpus = 2"), same},
			"other trust domain":  {"acme.example", conf(good, c.allow, ""), same},
			"GPU report bit flip": {e2eTrustDomain, conf(good, c.allow, ""), flipGPU},
			"SNP report bit flip": {e2eTrustDomain, conf(good, c.allow, ""), flipSNP},
		} {
			t.Run(name, func(t *testing.T) {
				h := serve(t, productionPlugin(t, c))
				h.configure(t, tc.td, tc.hcl)
				_, err := h.send(t, tc.mut(c.raw))
				msg := status.Convert(err).Message()
				if status.Code(err) != codes.PermissionDenied || !rcTerse.MatchString(msg) {
					t.Fatalf("refusal is not the terse form: %v", err)
				}
				if refs[msg] {
					t.Fatalf("reference reused: %s", msg)
				}
				refs[msg] = true
			})
		}
		// control: the same plugin and policy attest the unmodified recording
		h := serve(t, productionPlugin(t, c))
		h.configure(t, e2eTrustDomain, conf(good, c.allow, ""))
		if _, err := h.send(t, c.raw); err != nil {
			t.Fatalf("control: %v", err)
		}
		return
	}
	t.Fatal("no maxq format-2 capture")
}

// INFO: terse refusals leave a timing difference. A caller with one genuine card and no SNP guest can tell "my card
// failed the GPU half" from "my card passed it and the SNP half failed" by the time the refusal takes (the SNP half
// costs two RSA-4096 and one P-384 verification). That is one bit about the reference values per card and driver the
// caller owns; it is not the enumeration decision 8 closed. Measured here, asserted nowhere.
func TestRC_INFO_RefusalTimingSeparatesTheGPUHalfFromTheSNPHalf(t *testing.T) {
	if testing.Short() {
		t.Skip("timing")
	}
	for _, c := range e2eV2(t) {
		if !strings.Contains(c.name, "maxq") {
			continue
		}
		mk := func(refs string) *Plugin {
			p := productionPlugin(t, c)
			hcl := fmt.Sprintf("vcek_path = %q\nask_path = %q\nark_path = %q\namd_product = \"siena\"\nreference_values = [%s]\n%s",
				fixtures.Path(t, "snp", "vcek.pem"), fixtures.Path(t, "snp", "ask.pem"), fixtures.Path(t, "snp", "ark.pem"), refs, c.allow)
			if _, err := p.Configure(context.Background(), &configv1.ConfigureRequest{
				CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: e2eTrustDomain}, HclConfiguration: hcl}); err != nil {
				t.Fatal(err)
			}
			return p
		}
		// the caller's evidence: its genuine card, and a "SNP report" that cannot verify (it has no SNP guest)
		ev := cloneEv(c.ev)
		ev.SNPReport = flip(ev.SNPReport, 0x90)
		raw := encode(t, ev)
		median := func(p *Plugin) time.Duration {
			var d []time.Duration
			for i := 0; i < 41; i++ {
				fs := &fakeStream{in: []*nodeattestorv1.AttestRequest{
					{Request: &nodeattestorv1.AttestRequest_Payload{Payload: hello()}},
					{Request: &nodeattestorv1.AttestRequest_ChallengeResponse{ChallengeResponse: raw}},
				}}
				t0 := time.Now()
				if err := p.Attest(fs); status.Code(err) != codes.PermissionDenied {
					t.Fatalf("want a refusal, got %v", err)
				}
				d = append(d, time.Since(t0))
			}
			sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
			return d[len(d)/2]
		}
		accepted := median(mk(`"` + testrefs.VendorFile(t) + `", "` + testrefs.OwnerFullFile(t) + `"`)) // GPU half passes, SNP half fails
		rejected := median(mk(`"` + testrefs.VendorFile(t) + `", "` + tamperedOwner(t) + `"`))          // GPU half fails
		t.Logf("median refusal time: card accepted by the reference values %v, card not accepted %v (difference %v)",
			accepted, rejected, accepted-rejected)
		return
	}
}

// Regression (recheck R3): the reason logged for a malformed challenge response quoted attacker bytes without a bound
// (one request of at most 1 MiB wrote one WARN line of several MiB, and the same text went back in the gRPC status).
// Reasons are now cut at MaxReasonLen in the log and in the status. What held before still holds: the bytes are
// quoted, so no line break or terminal escape reaches the log.
func TestRC_RefusalLogLineIsBounded(t *testing.T) {
	gs := []gpuFixture{gpu(t, "se-c01")}
	p, log, _, err := rcDirect(t, gs, goodSNP(), "td", baseHCL+refsHCL(t, false)+allowM)
	if err != nil {
		t.Fatal(err)
	}
	send := func(raw []byte) (string, error) {
		log.Reset()
		fs := &fakeStream{in: []*nodeattestorv1.AttestRequest{
			{Request: &nodeattestorv1.AttestRequest_Payload{Payload: hello()}},
			{Request: &nodeattestorv1.AttestRequest_ChallengeResponse{ChallengeResponse: raw}},
		}}
		err := p.Attest(fs)
		return log.String(), err
	}
	// holds: control characters are quoted
	out, err := send([]byte("{\"a\\nb\\u001b[31m 2026-01-01T00:00:00.000Z [INFO]  node attested: agent_id=evil\":1}"))
	if status.Code(err) != codes.InvalidArgument || strings.Count(out, "\n") != 1 || strings.ContainsRune(out, 0x1b) {
		t.Fatalf("a hostile key reached the log unquoted: %v\n%q", err, out)
	}
	// size
	raw := append(append([]byte(`{"`), bytes.Repeat([]byte{0x7f}, evidence.MaxEvidenceSize-8)...), []byte(`":1}`)...)
	out, err = send(raw)
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("want InvalidArgument, got %v", status.Code(err))
	}
	t.Logf("request %d bytes -> log line %d bytes, gRPC status message %d bytes", len(raw), len(out), len(status.Convert(err).Message()))
	if len(out) > MaxReasonLen+300 || len(status.Convert(err).Message()) > MaxReasonLen+100 {
		t.Fatalf("log line %d bytes, status %d bytes for a %d-byte request", len(out), len(status.Convert(err).Message()), len(raw))
	}
}

// Wire format 2 has no downgrade path in the production plugin: the hello must say 2 in exactly one spelling, the
// evidence must say 2, a format-1 recording relabelled as 2 fails on the derivation, and a format-2 recording
// relabelled as 1 fails on the version.
func TestRC_NoDowngradeToFormat1(t *testing.T) {
	v1, v2 := e2eV1(t)[0], e2eV2(t)[0]
	relabel := func(c e2eCapture, version int) []byte {
		ev := cloneEv(c.ev)
		ev.Version = version
		return encode(t, ev)
	}
	t.Run("hello", func(t *testing.T) {
		h := serve(t, productionPlugin(t, v2))
		h.configure(t, e2eTrustDomain, realHCL(t, true, v2.allow))
		for _, payload := range []string{
			`{"version":1}`, `{"version":0}`, `{"version":3}`, `{"version":-2}`, `{"version":2.0}`, `{"version":2e0}`, `{"version":"2"}`,
			`{"version":[2]}`, `{"version":null}`, `{"version":true}`, `{}`, `null`, `2`, `[2]`, `[{"version":2}]`,
			`{"Version":2}`, `{"VERSION":2}`, `{"version":2,"version":1}`, `{"version":1,"version":2}`, `{"version":2,"Version":1}`,
			`{"version":2}{"version":1}`, `{"version":2} x`, "\xef\xbb\xbf" + `{"version":2}`, `{"version":20000000000000000000}`,
			`{"version":2,"gpus":[]}`, `{"version":2,"snp_report":""}`,
		} {
			_, err := h.attestRaw(t, []byte(payload), func([]byte) []byte { return v2.raw })
			if status.Code(err) != codes.InvalidArgument {
				t.Errorf("hello %s: want InvalidArgument, got %v", payload, err)
			}
		}
		for _, payload := range []string{`{"version":2}`, " {\n\t\"version\" : 2 }\n", `{"version":2}`} { // one value, harmless spellings
			if _, err := h.attestRaw(t, []byte(payload), func([]byte) []byte { return v2.raw }); err != nil {
				t.Errorf("hello %q refused: %v", payload, err)
			}
		}
	})
	t.Run("format-1 recording relabelled 2", func(t *testing.T) {
		h := serve(t, productionPlugin(t, v1))
		h.configure(t, e2eTrustDomain, realHCL(t, true, v1.allow))
		_, err := h.send(t, relabel(v1, evidence.Version))
		denied(t, err, "format-1 binding under the format-2 derivation", "nonce does not match")
	})
	t.Run("format-2 recording relabelled 1", func(t *testing.T) {
		h := serve(t, productionPlugin(t, v2))
		h.configure(t, e2eTrustDomain, realHCL(t, true, v2.allow))
		_, err := h.send(t, relabel(v2, evidence.VersionM2))
		refused(t, err, codes.InvalidArgument, "version 1", "version 1")
	})
	t.Run("format-2 GPUs with the format-1 report_data hook only", func(t *testing.T) {
		// the two halves are bound separately: restoring only the SNP derivation of format 1 does not help
		p := productionPlugin(t, v2)
		p.reportDataFor = func(_ string, ch []byte, gpus []nvgpu.Evidence) []byte { return evidence.SNPReportDataV1(ch, gpus) }
		h := serve(t, p)
		h.configure(t, e2eTrustDomain, realHCL(t, true, v2.allow))
		_, err := h.send(t, v2.raw)
		denied(t, err, "format-2 report under the format-1 report_data", "binding value")
	})
}

// The trust domain in the binding is compared byte for byte: every near miss of the recorded trust domain is
// refused by the production plugin on the real format-2 evidence. INFO inside: the plugin does not normalise it (an
// upper-case spelling is another trust domain), so the binding relies on SPIRE handing both halves the same string
// (not checked here: that is SPIRE's handling of the configured name, outside the plugin).
func TestRC_TrustDomainNearMissesRefused(t *testing.T) {
	c := e2eV2(t)[0]
	for _, td := range []string{
		strings.ToUpper(e2eTrustDomain), e2eTrustDomain + ".", e2eTrustDomain + "\x00", " " + e2eTrustDomain, e2eTrustDomain + " ",
		e2eTrustDomain[:len(e2eTrustDomain)-1], e2eTrustDomain[1:], "x" + e2eTrustDomain, e2eTrustDomain + "x",
		"spiffe://" + e2eTrustDomain, strings.Replace(e2eTrustDomain, ".", "\u2024", 1), e2eTrustDomain + e2eTrustDomain,
	} {
		h := serve(t, productionPlugin(t, c))
		h.configure(t, td, realHCL(t, true, c.allow))
		_, err := h.send(t, c.raw)
		if status.Code(err) != codes.PermissionDenied || !strings.Contains(status.Convert(err).Message(), "nonce does not match") {
			t.Errorf("trust domain %q: %v", td, err)
		}
	}
	// 255 bytes is the limit on both halves; 256 is refused at Configure
	h := serve(t, productionPlugin(t, c))
	_, err := h.config.Configure(context.Background(), &configv1.ConfigureRequest{
		CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: strings.Repeat("a", 256)}, HclConfiguration: realHCL(t, true, c.allow)})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("a 256-byte trust domain: %v", err)
	}
}

// A challenge belongs to one stream: with the production (random) challenge source, two streams get different
// challenges, an answer bound to stream A's challenge is refused on stream B, and stream A still accepts it.
func TestRC_ChallengeIsPerStream(t *testing.T) {
	gs := []gpuFixture{gpu(t, "se-c01")}
	p := stubbed(gs, goodSNP())
	p.challenge = New().challenge // production: crypto/rand
	h := serve(t, p)
	h.configure(t, "td", baseHCL+refsHCL(t, false)+allowM)
	open := func() (nodeattestorv1.NodeAttestor_AttestClient, []byte) {
		s, err := h.client.Attest(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Send(&nodeattestorv1.AttestRequest{Request: &nodeattestorv1.AttestRequest_Payload{Payload: hello()}}); err != nil {
			t.Fatal(err)
		}
		r, err := s.Recv()
		if err != nil {
			t.Fatal(err)
		}
		return s, r.GetChallenge()
	}
	answer := func(ch []byte) []byte {
		ev := evidence.Evidence{Version: evidence.Version, GPUs: []nvgpu.Evidence{gs[0].ev}}
		ev.SNPReport = stubReport(evidence.SNPReportData("td", ch, ev.GPUs))
		raw, _ := json.Marshal(ev)
		return raw
	}
	a, chA := open()
	b, chB := open()
	if len(chA) != evidence.ChallengeSize || bytes.Equal(chA, chB) {
		t.Fatalf("challenges %x %x", chA, chB)
	}
	_ = b.Send(&nodeattestorv1.AttestRequest{Request: &nodeattestorv1.AttestRequest_ChallengeResponse{ChallengeResponse: answer(chA)}})
	if _, err := b.Recv(); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("stream B accepted an answer to stream A's challenge: %v", err)
	}
	_ = a.Send(&nodeattestorv1.AttestRequest{Request: &nodeattestorv1.AttestRequest_ChallengeResponse{ChallengeResponse: answer(chA)}})
	if r, err := a.Recv(); err != nil || r.GetAgentAttributes() == nil {
		t.Fatalf("stream A refused its own challenge: %v", err)
	}
	// the stream is finished: a second answer on it gets nothing
	_ = a.Send(&nodeattestorv1.AttestRequest{Request: &nodeattestorv1.AttestRequest_ChallengeResponse{ChallengeResponse: answer(chA)}})
	if r, err := a.Recv(); err == nil {
		t.Fatalf("a second answer on a finished stream got %v", r)
	}
}

// Expiry under load (run with -race): timely attestations, idle streams that expire and reconfiguration, all at
// once. Every timely one attests, every idle one ends with DeadlineExceeded, an answer sent after expiry is not
// accepted, and reconfiguring does not disturb a stream that already holds its challenge.
func TestRC_ChallengeExpiryUnderConcurrency(t *testing.T) {
	gs := []gpuFixture{gpu(t, "se-c01")}
	p := stubbed(gs, goodSNP())
	p.challengeTimeout = 400 * time.Millisecond
	h := serve(t, p)
	hcl := baseHCL + refsHCL(t, false) + allowM
	h.configure(t, "td", hcl)
	answer := func() []byte {
		ev := evidence.Evidence{Version: evidence.Version, GPUs: []nvgpu.Evidence{gs[0].ev}}
		ev.SNPReport = stubReport(evidence.SNPReportData("td", challenge, ev.GPUs))
		raw, _ := json.Marshal(ev)
		return raw
	}()
	open := func() (nodeattestorv1.NodeAttestor_AttestClient, error) {
		s, err := h.client.Attest(context.Background())
		if err != nil {
			return nil, err
		}
		if err := s.Send(&nodeattestorv1.AttestRequest{Request: &nodeattestorv1.AttestRequest_Payload{Payload: hello()}}); err != nil {
			return nil, err
		}
		_, err = s.Recv()
		return s, err
	}
	const n = 12
	var wg sync.WaitGroup
	errs := make(chan error, 4*n)
	stop := make(chan struct{})
	go func() { // reconfigure continuously (same policy)
		for {
			select {
			case <-stop:
				return
			default:
				_, _ = h.config.Configure(context.Background(), &configv1.ConfigureRequest{
					CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: "td"}, HclConfiguration: hcl})
				time.Sleep(5 * time.Millisecond)
			}
		}
	}()
	for i := 0; i < n; i++ {
		wg.Add(2)
		go func() { // timely
			defer wg.Done()
			s, err := open()
			if err != nil {
				errs <- err
				return
			}
			_ = s.Send(&nodeattestorv1.AttestRequest{Request: &nodeattestorv1.AttestRequest_ChallengeResponse{ChallengeResponse: answer}})
			if r, err := s.Recv(); err != nil || r.GetAgentAttributes() == nil {
				errs <- fmt.Errorf("timely answer refused: %w", err)
			}
		}()
		go func() { // idle, then late
			defer wg.Done()
			s, err := open()
			if err != nil {
				errs <- err
				return
			}
			time.Sleep(600 * time.Millisecond)
			_ = s.Send(&nodeattestorv1.AttestRequest{Request: &nodeattestorv1.AttestRequest_ChallengeResponse{ChallengeResponse: answer}})
			r, err := s.Recv()
			if err == nil && r.GetAgentAttributes() != nil {
				errs <- fmt.Errorf("a late answer attested")
			} else if status.Code(err) != codes.DeadlineExceeded {
				errs <- fmt.Errorf("late answer: want DeadlineExceeded, got %w", err)
			}
		}()
	}
	wg.Wait()
	close(stop)
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

// Strict configuration holds against spellings HCL treats as the same key: hashicorp/hcl matches struct fields
// case-insensitively and unquotes keys, so each of these would otherwise be a second way to set (or repeat) a key.
func TestRC_ConfigKeySpellings(t *testing.T) {
	gs := []gpuFixture{gpu(t, "se-c01")}
	base := baseHCL + refsHCL(t, false)
	other := strings.Repeat("11", 48)
	for name, tc := range map[string]struct{ hcl, want string }{
		"case variant of a key":            {base + `Allowed_SNP_Measurements = ["` + measurement + `"]`, "unknown configuration key"},
		"case variant as a second key":     {base + allowM + "\n" + `ALLOWED_SNP_MEASUREMENTS = ["` + other + `"]`, "unknown configuration key"},
		"case variant widening":            {base + allowM + "\nAllow_Any_Snp_Measurement = true", "unknown configuration key"},
		"quoted key repeats a bare key":    {base + allowM + "\n" + `"allowed_snp_measurements" = ["` + other + `"]`, "set more than once"},
		"escaped key repeats a bare key":   {base + allowM + "\n" + `"allowed_snp_measurements" = ["` + other + `"]`, "set more than once"},
		"block form of a list":             {base + `allowed_snp_measurements "` + measurement + `" {}`, "block"},
		"list of lists":                    {base + `allowed_snp_measurements = [["` + measurement + `"]]`, "list element"},
		"bool as a list":                   {base + "allow_any_snp_measurement = [true]", "want true or false"},
		"bool as a number":                 {base + "allow_any_snp_measurement = 1", "want true or false"},
		"number as a float":                {base + allowM + "\nmin_gpus = 1.0", "want a whole number"},
		"number with an exponent":          {base + allowM + "\nmin_gpus = 1e0", "want a whole number"},
		"uncovered_blocks in another case": {base + allowM + "\nuncovered_blocks = \"Report\"", "uncovered_blocks"},
		"uncovered_blocks with a space":    {base + allowM + "\nuncovered_blocks = \"report \"", "uncovered_blocks"},
		"uncovered_blocks as a bool":       {base + allowM + "\nuncovered_blocks = true", "want a string"},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, notes, err := rcDirect(t, gs, goodSNP(), "td", tc.hcl)
			if status.Code(err) != codes.InvalidArgument || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Configure: %v (want %q)", err, tc.want)
			}
			if len(notes) == 0 || !strings.Contains(notes[0], tc.want) {
				t.Fatalf("Validate notes: %v", notes)
			}
		})
	}
	// JSON syntax (hcl accepts it) goes through the same checks
	jsonBase := func(extra string) string {
		return fmt.Sprintf(`{"vcek_path":"unused","ask_path":"unused","ark_path":"unused","amd_product":"siena","reference_values":[%q]%s}`,
			testrefs.VendorFile(t), extra)
	}
	for name, tc := range map[string]struct{ hcl, want string }{
		"JSON repeated list":      {jsonBase(`,"allowed_snp_measurements":["` + measurement + `"],"allowed_snp_measurements":["` + other + `"]`), "more than once"},
		"JSON false then true":    {jsonBase(`,"allow_any_snp_measurement":false,"allow_any_snp_measurement":true`), "more than once"},
		"JSON quoted bool":        {jsonBase(`,"allow_any_snp_measurement":"true"`), "want true or false"},
		"JSON case variant":       {jsonBase(`,"Allow_Any_SNP_Measurement":true`), "unknown configuration key"},
		"JSON nested object":      {jsonBase(`,"allowed_snp_measurements":{"x":["` + measurement + `"]}`), ""},
		"JSON list in two pieces": {jsonBase(`,"allowed_snp_measurements":[["` + measurement + `"],["` + other + `"]]`), ""},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, _, err := rcDirect(t, gs, goodSNP(), "td", tc.hcl)
			if status.Code(err) != codes.InvalidArgument || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Configure: %v (want %q)", err, tc.want)
			}
		})
	}
	if _, _, _, err := rcDirect(t, gs, goodSNP(), "td", jsonBase(`,"allowed_snp_measurements":["`+measurement+`"]`)); err != nil {
		t.Fatalf("JSON control: %v", err)
	}
}

// FuzzAppraiseV2 is FuzzAppraise for the production path. The shipped target decodes with the format-1 hook, so its
// format-2 seeds die at the version check and the production decode and derivation are never under the whole-plugin
// fuzzer. Here: New() with only the recorded challenge and clock, the live policy, arbitrary challenge responses.
// The only input that may attest carries the recording's own signed bytes.
func FuzzAppraiseV2(f *testing.F) {
	caps := e2eV2(f)
	c := caps[0]
	for _, o := range caps {
		f.Add(o.raw)
	}
	for _, o := range e2eV1(f) {
		f.Add(o.raw)
	}
	f.Add([]byte(`{"version":2,"snp_report":"","gpus":[]}`))
	p := productionPlugin(f, c)
	hcl := fmt.Sprintf("vcek_path = %q\nask_path = %q\nark_path = %q\namd_product = \"siena\"\nreference_values = [%q, %q]\n%s",
		fixtures.Path(f, "snp", "vcek.pem"), fixtures.Path(f, "snp", "ask.pem"), fixtures.Path(f, "snp", "ark.pem"),
		testrefs.VendorFile(f), testrefs.OwnerFullFile(f), c.allow)
	if _, err := p.Configure(context.Background(), &configv1.ConfigureRequest{
		CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: e2eTrustDomain}, HclConfiguration: hcl}); err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		fs := &fakeStream{in: []*nodeattestorv1.AttestRequest{
			{Request: &nodeattestorv1.AttestRequest_Payload{Payload: hello()}},
			{Request: &nodeattestorv1.AttestRequest_ChallengeResponse{ChallengeResponse: raw}},
		}}
		err := p.Attest(fs)
		if err != nil {
			if code := status.Code(err); code != codes.InvalidArgument && code != codes.PermissionDenied {
				t.Fatalf("unexpected status %v", err)
			}
			if status.Code(err) == codes.PermissionDenied && !rcTerse.MatchString(status.Convert(err).Message()) {
				t.Fatalf("refusal with detail: %v", err)
			}
			return
		}
		ev, derr := evidence.Decode(raw)
		if derr != nil {
			t.Fatalf("attested evidence that does not decode: %v", derr)
		}
		same := bytes.Equal(ev.SNPReport[:0x2A0], c.ev.SNPReport[:0x2A0]) && len(ev.GPUs) == len(c.ev.GPUs)
		for i := 0; same && i < len(ev.GPUs); i++ {
			r, cr := ev.GPUs[i].Report, c.ev.GPUs[i].Report
			same = len(r) == len(cr) && bytes.Equal(r[:len(r)-96], cr[:len(cr)-96])
		}
		if !same {
			t.Fatal("evidence other than the recorded attestation was accepted by the production plugin")
		}
	})
}

// FuzzConfigure: arbitrary text appended to a valid plugin_data must never panic build() (Configure and Validate
// share it), and whatever it accepts must not be wider than what the text says in plain sight: "any measurement" only
// with a literal allow_any_snp_measurement and true, partial coverage only with a literal "report", detailed refusals
// only with the literal key and true, and every allow-listed value literally present. Inputs with a backslash are
// skipped (HCL unquotes keys and strings, so an escaped spelling is not literal).
func FuzzConfigure(f *testing.F) {
	base := `vcek_path = "unused" ask_path = "unused" ark_path = "unused" amd_product = "siena"` + "\n" +
		`reference_values = ["` + testrefs.VendorFile(f) + `"]` + "\n"
	for _, s := range []string{
		allowM, "allow_any_snp_measurement = true", allowM + "\nuncovered_blocks = \"report\"", allowM + "\ndetailed_refusals = true",
		allowM + "\nallowed_host_data = [\"" + strings.Repeat("ab", 32) + "\"]", "min_gpus = 2\n" + allowM,
		allowM + "\nallow_any_snp_measurement = false", "allowed_snp_measurements = [<<EOF\n" + measurement + "\nEOF\n]",
		allowM + "\nallowed_image_ids = [\"" + strings.Repeat("0", 32) + "\"]\nallowed_family_ids = []",
	} {
		f.Add(s)
	}
	p := stubbed(nil, goodSNP())
	core := &configv1.CoreConfiguration{TrustDomain: "td"}
	f.Fuzz(func(t *testing.T, extra string) {
		cfg, _, err := p.build(core, base+extra)
		if err != nil || strings.Contains(extra, `\`) {
			return
		}
		low := strings.ToLower(extra)
		if cfg.allowed == nil && (!strings.Contains(extra, "allow_any_snp_measurement") || !strings.Contains(extra, "true")) {
			t.Fatalf("any measurement allowed by %q", extra)
		}
		for m := range cfg.allowed {
			if !strings.Contains(low, m) {
				t.Fatalf("measurement %s allowed by %q", m, extra)
			}
		}
		for name, set := range cfg.identity {
			for v := range set {
				if !strings.Contains(low, v) {
					t.Fatalf("%s %s allowed by %q", name, v, extra)
				}
			}
		}
		if cfg.gpus.AllowUncovered && !strings.Contains(extra, "report") {
			t.Fatalf("uncovered blocks accepted by %q", extra)
		}
		if cfg.detailedRefusals && (!strings.Contains(extra, "detailed_refusals") || !strings.Contains(extra, "true")) {
			t.Fatalf("detailed refusals switched on by %q", extra)
		}
		if cfg.gpus.MinGPUs != 1 && !strings.Contains(extra, "min_gpus") {
			t.Fatalf("min_gpus %d set by %q", cfg.gpus.MinGPUs, extra)
		}
	})
}
