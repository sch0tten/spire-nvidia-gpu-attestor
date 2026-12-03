package tdxserver

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	nodeattestorv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/nodeattestor/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"google.golang.org/grpc/codes"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/testrefs"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
)

// Real TDX + H100 recordings (testdata/fixtures/e2e-gcp, 2026-12-02): GCP a3-highgpu-1g Confidential VMs answering a
// live nvidia_gpu_tdx server's challenge for example.org. They are replayed through the production plugin, byte for
// byte, with only the challenge (the recorded one) and the clock (the recording time) hooked: the real quote is
// verified by pkg/tdx against Intel's real collateral (intel/00806f050000.json) under the pinned Intel root, and the
// policy is the live server's own (server.conf: allowed_mrtds, allowed_rtmr0-2, uncovered_blocks, detailed_refusals).
//
// Reference values: the live server used NVIDIA's RIMs, which left one block uncovered (gpu:coverage:partial); these
// tests use SYNTHETIC Hopper vendor values (testrefs.Hopper), which cover every block (gpu:coverage:full). That is the
// only selector that depends on the values' content; the tdx:* selectors and every other gpu:* selector are compared
// exactly.

const gcpTD = "example.org"

type gcpRecording struct {
	dir       string
	challenge []byte
	raw       []byte // evidence.json as sent
	at        time.Time
	spiffeID  string   // live agent ID ("" for recorder output)
	sels      []string // live selectors, type prefix stripped, sorted (nil for recorder output)
}

func gcpRecord(t *testing.T, dir string) gcpRecording {
	t.Helper()
	g := fixtures.GroupOf(t, dir)
	r := gcpRecording{dir: dir, at: g.Time(t), raw: fixtures.Read(t, dir, "evidence.json")}
	var err error
	if r.challenge, err = hex.DecodeString(strings.TrimSpace(string(fixtures.Read(t, dir, "challenge.hex")))); err != nil {
		t.Fatal(err)
	}
	if g.Kind != "e2e-gcp-tdx" {
		return r
	}
	var res struct {
		SpiffeID string `json:"spiffe_id"`
		Refused  bool   `json:"refused"`
	}
	if err := json.Unmarshal(fixtures.Read(t, dir, "result.json"), &res); err != nil || res.Refused || res.SpiffeID == "" {
		t.Fatalf("%s result.json: %+v %v", dir, res, err)
	}
	r.spiffeID = res.SpiffeID
	for _, l := range strings.Split(strings.TrimSpace(string(fixtures.Read(t, dir, "selectors.txt"))), "\n") {
		s, ok := strings.CutPrefix(strings.TrimSpace(l), PluginName+":")
		if !ok {
			t.Fatalf("%s: selector %q is not of type %s", dir, l, PluginName)
		}
		r.sels = append(r.sels, s)
	}
	slices.Sort(r.sels)
	return r
}

// livePolicy returns the nvidia_gpu_tdx plugin_data of a recording's server.conf without the two file lists, whose
// paths were the VM's (reference_values: NVIDIA's RIM files; intel_collateral: the collateral the test passes).
func livePolicy(t *testing.T, dir string) string {
	t.Helper()
	conf := string(fixtures.Read(t, dir, "server.conf"))
	_, block, ok := strings.Cut(conf, `NodeAttestor "`+PluginName+`"`)
	if !ok {
		t.Fatalf("%s/server.conf has no %s block", dir, PluginName)
	}
	_, block, _ = strings.Cut(block, "plugin_data {")
	block, _, _ = strings.Cut(block, "}")
	var out []string
	for _, l := range strings.Split(block, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "reference_values") || strings.HasPrefix(l, "intel_collateral") {
			continue
		}
		out = append(out, l)
	}
	for _, k := range []string{"allowed_mrtds", "allowed_rtmr0", "allowed_rtmr1", "allowed_rtmr2"} {
		if !strings.Contains(strings.Join(out, "\n"), k+" = ") {
			t.Fatalf("%s/server.conf: no %s", dir, k)
		}
	}
	return strings.Join(out, "\n") + "\n"
}

// gcpServer serves the production plugin with the given challenge and clock, configured with the synthetic Hopper
// values, the real Intel collateral and the policy of the recording policyDir.
func gcpServer(t *testing.T, challenge []byte, at time.Time, td, refs, policyDir string) (*harness, error) {
	t.Helper()
	p := New()
	p.challenge = func() ([]byte, error) { return bytes.Clone(challenge), nil }
	p.now = func() time.Time { return at }
	h := serve(t, p, nil)
	hcl := `reference_values = ["` + refs + `"]` + "\n" + `intel_collateral = ["` + fixtures.Path(t, "intel", "00806f050000.json") + `"]` + "\n" +
		livePolicy(t, policyDir)
	return h, h.configure(td, hcl)
}

func (h *harness) replay(hello, resp []byte) (*nodeattestorv1.AgentAttributes, error) {
	h.t.Helper()
	return h.attestRaw(hello, func([]byte) []byte { return resp })
}

func split(sels []string) (tdxSels, gpuSels []string) {
	for _, s := range sels {
		switch {
		case strings.HasPrefix(s, "tdx:"):
			tdxSels = append(tdxSels, s)
		case !strings.HasPrefix(s, "gpu:coverage:"):
			gpuSels = append(gpuSels, s)
		}
	}
	return tdxSels, gpuSels
}

func gcpAttest(t *testing.T, r gcpRecording, policyDir string) *nodeattestorv1.AgentAttributes {
	t.Helper()
	h, err := gcpServer(t, r.challenge, r.at, gcpTD, testrefs.HopperFile(t), policyDir)
	if err != nil {
		t.Fatalf("configure with the live policy of %s: %v", policyDir, err)
	}
	a, err := h.replay(hello(), r.raw)
	if err != nil {
		t.Fatalf("%s under the policy of %s: %v", r.dir, policyDir, err)
	}
	return a
}

// TestGCPRecordingsAttest: each live recording attests under its own server's policy; the agent ID is the one the
// live server issued, the tdx:* selectors are the live server's exactly, the gpu:* selectors too apart from coverage
// (full with the synthetic values, partial live with NVIDIA's).
func TestGCPRecordingsAttest(t *testing.T) {
	for _, g := range fixtures.Groups(t, "e2e-gcp-tdx") {
		t.Run(g.Dir, func(t *testing.T) {
			r := gcpRecord(t, g.Dir)
			a := gcpAttest(t, r, g.Dir)
			if a.SpiffeId != r.spiffeID || !a.CanReattest {
				t.Errorf("agent ID %s (reattest %v), live %s", a.SpiffeId, a.CanReattest, r.spiffeID)
			}
			gotT, gotG := split(a.SelectorValues)
			wantT, wantG := split(r.sels)
			// the live server predates gpu:device (v0.2.0: every attestor emits one per card)
			ev, err := evidence.DecodeTDX(r.raw)
			if err != nil {
				t.Fatal(err)
			}
			wantG = append(wantG, testrefs.DeviceSelectors(t, ev.GPUs)...)
			slices.Sort(wantG)
			if !slices.Equal(gotT, wantT) {
				t.Errorf("tdx selectors differ from the live server's:\n got  %v\n live %v", gotT, wantT)
			}
			if !slices.Equal(gotG, wantG) {
				t.Errorf("gpu selectors differ from the live server's (coverage aside):\n got  %v\n live %v", gotG, wantG)
			}
			mustHave(t, a, "gpu:coverage:full", "tdx:tcb_status:UpToDate", "tdx:tdx_module_tcb_status:UpToDate",
				"tdx:qe_tcb_status:UpToDate", "tdx:fmspc:00806f050000", "gpu:arch:hopper")
			if !slices.Contains(r.sels, "gpu:coverage:partial") {
				t.Errorf("live selectors %v: want gpu:coverage:partial (NVIDIA's RIMs)", r.sels)
			}
		})
	}
}

// TestGCPRTMR1AfterFirstBoot: on these images RTMR1 changes between the first and the second boot (the measured GPT
// changes when the root partition is grown to the disk) and then stays: the first boot's pins refuse boot 2 (as live),
// boot 2's pins admit boot 3 (recorder output) with the same agent ID and selectors as boot 2.
func TestGCPRTMR1AfterFirstBoot(t *testing.T) {
	boot1, boot2, boot3 := gcpRecord(t, "e2e-gcp/a580-tdx-01"), gcpRecord(t, "e2e-gcp/a580-reboot-tdx-01"), gcpRecord(t, "e2e-gcp/a580-boot3-tdx-01")
	rtmr1 := func(r gcpRecording) string {
		for _, s := range r.sels {
			if v, ok := strings.CutPrefix(s, "tdx:rtmr1:"); ok {
				return v
			}
		}
		t.Fatalf("%s: no rtmr1 selector", r.dir)
		return ""
	}
	t.Run("boot 1 pins, boot 2", func(t *testing.T) {
		h, err := gcpServer(t, boot2.challenge, boot2.at, gcpTD, testrefs.HopperFile(t), boot1.dir)
		if err != nil {
			t.Fatal(err)
		}
		_, err = h.replay(hello(), boot2.raw)
		denied(t, err, "boot-1 pins on boot 2", "TDX rtmr1 "+rtmr1(boot2)+" is not in allowed_rtmr1")
	})
	t.Run("boot 2 pins, boot 1", func(t *testing.T) {
		h, err := gcpServer(t, boot1.challenge, boot1.at, gcpTD, testrefs.HopperFile(t), boot2.dir)
		if err != nil {
			t.Fatal(err)
		}
		_, err = h.replay(hello(), boot1.raw)
		denied(t, err, "boot-2 pins on boot 1", "TDX rtmr1 "+rtmr1(boot1)+" is not in allowed_rtmr1")
	})
	t.Run("boot 2 pins, boot 3", func(t *testing.T) {
		a := gcpAttest(t, boot3, boot2.dir)
		ref := gcpAttest(t, boot2, boot2.dir)
		if a.SpiffeId != boot2.spiffeID || a.SpiffeId != boot1.spiffeID {
			t.Errorf("boot 3 agent ID %s, boots 1 and 2 (live) %s, %s", a.SpiffeId, boot1.spiffeID, boot2.spiffeID)
		}
		if !slices.Equal(a.SelectorValues, ref.SelectorValues) {
			t.Errorf("boot 3 selectors differ from boot 2's:\n %v\n %v", a.SelectorValues, ref.SelectorValues)
		}
	})
}

// TestGCPRefusals: the real recordings under refusals the live server showed (lab neg/ directory) and the ones only
// a replay can show (another host's pins, expired collateral).
func TestGCPRefusals(t *testing.T) {
	a580, b595 := gcpRecord(t, "e2e-gcp/a580-tdx-01"), gcpRecord(t, "e2e-gcp/b595-tdx-01")
	refs := testrefs.HopperFile(t)
	start := func(t *testing.T, challenge []byte, at time.Time, td, policyDir string) *harness {
		t.Helper()
		h, err := gcpServer(t, challenge, at, td, refs, policyDir)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	t.Run("replay to a new challenge", func(t *testing.T) {
		_, err := start(t, bytes.Repeat([]byte{0x42}, evidence.ChallengeSize), a580.at, gcpTD, a580.dir).replay(hello(), a580.raw)
		denied(t, err, "replay", "GPU 0: report nonce does not match")
	})
	t.Run("another trust domain issued the same challenge", func(t *testing.T) {
		_, err := start(t, a580.challenge, a580.at, "acme.example", a580.dir).replay(hello(), a580.raw)
		denied(t, err, "other trust domain", "GPU 0: report nonce does not match")
	})
	t.Run("another host's image pins", func(t *testing.T) {
		_, err := start(t, a580.challenge, a580.at, gcpTD, b595.dir).replay(hello(), a580.raw)
		denied(t, err, "VM B's pins on VM A", "is not in allowed_rtmr0") // same MRTD, other RTMR0-2
	})
	t.Run("expired collateral", func(t *testing.T) {
		late := time.Date(2027, 1, 1, 18, 41, 8, 0, time.UTC) // a second after the QE identity's nextUpdate
		h := start(t, a580.challenge, late, gcpTD, a580.dir)
		_, err := h.replay(hello(), a580.raw)
		denied(t, err, "expired collateral", "Intel collateral for FMSPC 00806f050000 is not current: qe_identity.nextUpdate was due 2027-01-01T18:41:07Z")
		v, err := h.config.Validate(context.Background(), &configv1.ValidateRequest{
			CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: gcpTD},
			HclConfiguration: `reference_values = ["` + refs + `"]` + "\n" + `intel_collateral = ["` +
				fixtures.Path(t, "intel", "00806f050000.json") + `"]` + "\n" + livePolicy(t, a580.dir)})
		if err != nil || !v.Valid || !strings.Contains(strings.Join(v.Notes, "\n"), "Intel collateral is not current") {
			t.Errorf("Validate with expired collateral: %v %v", v, err)
		}
	})
	gpuOnly := fixtures.Read(t, "e2e-gcp", "a580-gpu-01", "evidence.json")
	t.Run("GPU-only evidence", func(t *testing.T) {
		_, err := start(t, a580.challenge, a580.at, gcpTD, a580.dir).replay(hello(), gpuOnly)
		refused(t, err, codes.InvalidArgument, "nvidia_gpu evidence at the TDX server", "evidence: version 1, this server speaks 2")
	})
	t.Run("GPU-only hello", func(t *testing.T) {
		hello1, _ := json.Marshal(evidence.GPUOnlyHello{Version: evidence.GPUOnlyVersion, TEE: evidence.TEENone})
		_, err := start(t, a580.challenge, a580.at, gcpTD, a580.dir).replay(hello1, gpuOnly)
		refused(t, err, codes.InvalidArgument, "nvidia_gpu hello at the TDX server", `hello: unexpected key "tee"`)
	})
}
