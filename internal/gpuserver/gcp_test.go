package gpuserver

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/testrefs"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
)

// The GCP recordings (testdata/fixtures/e2e-gcp/*-gpu-01, 2026-12-02): a real H100 SXM5 in an Intel TDX Confidential
// VM, GPU CC mode on, ready state not set, answering a live nvidia_gpu server's challenge for example.org; one VM with
// driver 580.178.04, one with 595.91.07. They are replayed through the production plugin, byte for byte, with only the
// challenge (the recorded one) and the clock (the recording time) hooked.
//
// Reference values: the live server used NVIDIA's RIMs with uncovered_blocks = "report", and NVIDIA's RIMs left one
// block uncovered, so it returned gpu:coverage:partial. These tests use SYNTHETIC Hopper vendor values
// (testrefs.Hopper), which cover every block: gpu:coverage:full. That is the only selector that depends on the
// values' content (both name the vendor as endorser); every other selector is compared exactly.

type gcpCapture struct {
	name      string
	challenge []byte
	raw       []byte // evidence.json, exactly as the live server received it
	spiffeID  string // agent ID the live server issued
	sels      []string
	at        time.Time
}

func gcpCaptures(t *testing.T) []gcpCapture {
	t.Helper()
	var out []gcpCapture
	for _, g := range fixtures.Groups(t, "e2e-gcp-gpu") {
		c := gcpCapture{name: g.Dir, at: g.Time(t), raw: fixtures.Read(t, g.Dir, "evidence.json")}
		var err error
		if c.challenge, err = hex.DecodeString(strings.TrimSpace(string(fixtures.Read(t, g.Dir, "challenge.hex")))); err != nil {
			t.Fatal(err)
		}
		var res struct {
			SpiffeID string `json:"spiffe_id"`
			Refused  bool   `json:"refused"`
		}
		if err := json.Unmarshal(fixtures.Read(t, g.Dir, "result.json"), &res); err != nil || res.Refused || res.SpiffeID == "" {
			t.Fatalf("%s result.json: %+v %v", g.Dir, res, err)
		}
		c.spiffeID = res.SpiffeID
		for _, l := range strings.Split(strings.TrimSpace(string(fixtures.Read(t, g.Dir, "selectors.txt"))), "\n") {
			s, ok := strings.CutPrefix(strings.TrimSpace(l), PluginName+":")
			if !ok {
				t.Fatalf("%s: selector %q is not of type %s", g.Dir, l, PluginName)
			}
			c.sels = append(c.sels, s)
		}
		slices.Sort(c.sels)
		out = append(out, c)
	}
	if len(out) != 2 {
		t.Fatalf("%d e2e-gcp GPU-only recordings, want 2 (driver 580 and 595)", len(out))
	}
	return out
}

func gcpPlugin(c gcpCapture, challenge []byte) *Plugin {
	p := New()
	p.challenge = func() ([]byte, error) { return bytes.Clone(challenge), nil }
	p.now = func() time.Time { return c.at }
	return p
}

// gcpStart serves the plugin for c with the given challenge, trust domain, reference values and extra HCL.
func gcpStart(t *testing.T, c gcpCapture, challenge []byte, trustDomain, refs, extra string) *harness {
	t.Helper()
	h := serve(t, gcpPlugin(c, challenge))
	if err := h.configure(t, trustDomain, `reference_values = ["`+refs+`"]`+"\ndetailed_refusals = true\n"+extra); err != nil {
		t.Fatal(err)
	}
	return h
}

func withoutCoverage(sels []string) []string {
	return slices.DeleteFunc(slices.Clone(sels), func(s string) bool { return strings.HasPrefix(s, "gpu:coverage:") })
}

// deviceOf is the card's device identity, from its standalone capture's verified chain.
func deviceOf(t *testing.T, c gcpCapture) string {
	t.Helper()
	name := testrefs.H100B595
	if strings.Contains(c.name, "a580") {
		name = testrefs.H100A580
	}
	return testrefs.Facts(t, name).DeviceID
}

// TestGCPRecordingsAttest: each real H100 recording attests; the agent ID is the one the live server issued, the
// selectors are the live server's (tee:none and gpu:device:<serial> included) apart from gpu:coverage, which is full
// with the synthetic values and was partial live with NVIDIA's.
func TestGCPRecordingsAttest(t *testing.T) {
	refs := testrefs.HopperFile(t)
	for _, c := range gcpCaptures(t) {
		t.Run(c.name, func(t *testing.T) {
			a, err := gcpStart(t, c, c.challenge, td, refs, "").attest(t, helloRaw(), c.raw)
			if err != nil {
				t.Fatalf("real H100 recording refused: %v", err)
			}
			if a.SpiffeId != c.spiffeID || !a.CanReattest {
				t.Errorf("agent ID %s (reattest %v), live %s", a.SpiffeId, a.CanReattest, c.spiffeID)
			}
			if got, want := withoutCoverage(a.SelectorValues), withoutCoverage(c.sels); !slices.Equal(got, want) {
				t.Errorf("selectors differ from the live server's (gpu:coverage aside):\n got  %v\n live %v", got, want)
			}
			if !slices.Contains(a.SelectorValues, "gpu:coverage:full") || !slices.Contains(c.sels, "gpu:coverage:partial") {
				t.Errorf("coverage: got %v, live %v (want full with synthetic values, partial live)", a.SelectorValues, c.sels)
			}
			for _, s := range []string{"tee:none", "gpu:device:" + deviceOf(t, c), "gpu:arch:hopper", "gpu:endorser:vendor"} {
				if !slices.Contains(a.SelectorValues, s) {
					t.Errorf("no selector %s in %v", s, a.SelectorValues)
				}
			}
		})
	}
}

// TestGCPUncoveredBlocks: with one non-zero block left out of the synthetic VBIOS value (an arbitrary block), the
// default refuses and names it; uncovered_blocks = "report" attests as gpu:coverage:partial, and the selectors then
// equal the live server's exactly (live, NVIDIA's RIMs left another block uncovered).
func TestGCPUncoveredBlocks(t *testing.T) {
	refs, blk := testrefs.HopperUncoveredFile(t)
	for _, c := range gcpCaptures(t) {
		t.Run(c.name+"/refuse", func(t *testing.T) {
			_, err := gcpStart(t, c, c.challenge, td, refs, "").attest(t, helloRaw(), c.raw)
			refused(t, err, codes.PermissionDenied, "uncovered block, default policy",
				"measured non-zero blocks ["+strconv.Itoa(blk)+"] are covered by no reference value")
		})
		t.Run(c.name+"/report", func(t *testing.T) {
			a, err := gcpStart(t, c, c.challenge, td, refs, "uncovered_blocks = \"report\"\n").attest(t, helloRaw(), c.raw)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(a.SelectorValues, c.sels) || a.SpiffeId != c.spiffeID {
				t.Errorf("got %s %v,\nlive %s %v", a.SpiffeId, a.SelectorValues, c.spiffeID, c.sels)
			}
		})
	}
}

// TestGCPRefusals: the real recordings under the refusals the live server showed (lab neg/ directory): replay to a
// new challenge, a server of another trust domain issuing the same challenge, a card outside allowed_gpu_devices, and
// the TDX attestor's evidence.
func TestGCPRefusals(t *testing.T) {
	refs := testrefs.HopperFile(t)
	cs := gcpCaptures(t)
	other := bytes.Repeat([]byte{0x42}, evidence.ChallengeSize)
	tdxRaw := fixtures.Read(t, "e2e-gcp", "a580-tdx-01", "evidence.json")
	for i, c := range cs {
		t.Run(c.name+"/replay to a new challenge", func(t *testing.T) {
			_, err := gcpStart(t, c, other, td, refs, "").attest(t, helloRaw(), c.raw)
			refused(t, err, codes.PermissionDenied, "replay", "GPU 0: report nonce does not match the expected nonce (got ")
		})
		t.Run(c.name+"/another trust domain", func(t *testing.T) {
			_, err := gcpStart(t, c, c.challenge, "acme.example", refs, "").attest(t, helloRaw(), c.raw)
			refused(t, err, codes.PermissionDenied, "other trust domain", "GPU 0: report nonce does not match")
		})
		t.Run(c.name+"/device not allowed", func(t *testing.T) {
			mine, theirs := deviceOf(t, c), deviceOf(t, cs[1-i])
			_, err := gcpStart(t, c, c.challenge, td, refs, `allowed_gpu_devices = ["`+theirs+`"]`+"\n").attest(t, helloRaw(), c.raw)
			refused(t, err, codes.PermissionDenied, "other card allowed", "GPU 0 device "+mine+" is not in allowed_gpu_devices")
			if _, err := gcpStart(t, c, c.challenge, td, refs, `allowed_gpu_devices = ["`+mine+`"]`+"\n").attest(t, helloRaw(), c.raw); err != nil {
				t.Errorf("own card allowed, refused: %v", err)
			}
		})
		t.Run(c.name+"/TDX evidence", func(t *testing.T) {
			_, err := gcpStart(t, c, c.challenge, td, refs, "").attest(t, helloRaw(), tdxRaw)
			refused(t, err, codes.InvalidArgument, "nvidia_gpu_tdx evidence", `unexpected key "tdx_quote"`)
		})
	}
}
