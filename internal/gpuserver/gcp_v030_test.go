package gpuserver

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/testrefs"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/gpuattest"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/refvals"
)

// The GPU-only recordings of the v0.3.0 live run (testdata/fixtures/e2e-gcp/c595-gpu-*, 2026-12-28): a third H100,
// driver 595.112.07, against live nvidia_gpu servers built from the v0.3.0 sources. The responses in them were
// fetched from NVIDIA's responder at attestation time, by the code path an agent with gpu_ocsp = true runs, and a
// live server with gpu_ocsp = "require" admitted them.
//
// They are replayed through the production plugin, byte for byte, with only the challenge (the recorded one) and the
// clock (the recording time) hooked, under the live server's own policy (the nvidia_gpu block of server.conf).
// Reference values: SYNTHETIC values that leave block 10 uncovered, as NVIDIA's RIMs did live
// (testrefs.HopperCLiveFile), so the selectors are compared with the live server's without exception.

const (
	v030Stapled = "e2e-gcp/c595-gpu-ocsp-01"     // admitted live under gpu_ocsp = "require"
	v030Plain   = "e2e-gcp/c595-gpu-plain-01"    // no responses; admitted live under gpu_ocsp = "accept"
	v030Old     = "e2e-gcp/c595-gpu-ocsp-old-01" // fresh evidence with an earlier attestation's responses; refused live
)

type v030Recording struct {
	dir       string
	challenge []byte
	raw       []byte // evidence.json, exactly as the live server received it
	at        time.Time
	spiffeID  string   // agent ID the live server issued
	sels      []string // the live server's selectors, sorted
	refusal   string   // the live server's reason, when it refused
}

// v030Reason is the reason of a refusal message, without the reference the server draws for each refusal:
// "... attestation refused (ref 738dcd76): <reason>".
func v030Reason(t *testing.T, msg string) string {
	t.Helper()
	_, rest, ok := strings.Cut(msg, "attestation refused (ref ")
	if ref, reason, ok2 := strings.Cut(rest, "): "); ok && ok2 && len(ref) == 8 && reason != "" {
		return reason
	}
	t.Fatalf("not a detailed refusal: %q", msg)
	return ""
}

func v030Record(t *testing.T, dir string) v030Recording {
	t.Helper()
	g := fixtures.GroupOf(t, dir)
	r := v030Recording{dir: dir, at: g.Time(t), raw: fixtures.Read(t, dir, "evidence.json")}
	var err error
	if r.challenge, err = hex.DecodeString(strings.TrimSpace(string(fixtures.Read(t, dir, "challenge.hex")))); err != nil {
		t.Fatal(err)
	}
	var res struct {
		SpiffeID string `json:"spiffe_id"`
		Refused  bool   `json:"refused"`
		Error    string `json:"error"`
		Code     string `json:"code"`
	}
	if err := json.Unmarshal(fixtures.Read(t, dir, "result.json"), &res); err != nil {
		t.Fatal(err)
	}
	if res.Refused {
		if res.Code != "PermissionDenied" {
			t.Fatalf("%s: refused live with %s", dir, res.Code)
		}
		r.refusal = v030Reason(t, res.Error)
		return r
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
	if r.spiffeID == "" || len(r.sels) == 0 {
		t.Fatalf("%s: no agent ID or no selectors", dir)
	}
	return r
}

// v030Policy returns the nvidia_gpu plugin_data of a recording's server.conf without reference_values, whose paths
// were the VM's (NVIDIA's RIM files).
func v030Policy(t *testing.T, dir string) string {
	t.Helper()
	_, block, ok := strings.Cut(string(fixtures.Read(t, dir, "server.conf")), `NodeAttestor "`+PluginName+`" {`)
	if !ok {
		t.Fatalf("%s/server.conf has no %s block", dir, PluginName)
	}
	_, block, _ = strings.Cut(block, "plugin_data {")
	block, _, _ = strings.Cut(block, "}")
	var out []string
	for _, l := range strings.Split(block, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "reference_values") {
			out = append(out, l)
		}
	}
	policy := strings.Join(out, "\n") + "\n"
	for _, k := range []string{"gpu_ocsp = ", `uncovered_blocks = "report"`, "detailed_refusals = true"} {
		if strings.Count(policy, k) != 1 {
			t.Fatalf("%s/server.conf: want %q once in the %s policy:\n%s", dir, k, PluginName, policy)
		}
	}
	return policy
}

// v030Attest replays raw for r's challenge at time at, on a plugin configured for trustDomain with the synthetic
// stand-in for the live reference values and the given policy.
func v030Attest(t *testing.T, r v030Recording, at time.Time, trustDomain, policy string, raw []byte) (agentID string, sels []string, err error) {
	t.Helper()
	p := New()
	p.challenge = func() ([]byte, error) { return bytes.Clone(r.challenge), nil }
	p.now = func() time.Time { return at }
	h := serve(t, p)
	if err := h.configure(t, trustDomain, `reference_values = ["`+testrefs.HopperCLiveFile(t)+`"]`+"\n"+policy); err != nil {
		t.Fatalf("configure with the live policy: %v", err)
	}
	a, err := h.attest(t, helloRaw(), raw)
	if err != nil {
		return "", nil, err
	}
	return a.SpiffeId, a.SelectorValues, nil
}

func v030Mode(t *testing.T, policy, mode string) string {
	t.Helper()
	const live = `gpu_ocsp = "require"`
	if !strings.Contains(policy, live) {
		t.Fatalf("the live policy of %s does not set %s:\n%s", v030Stapled, live, policy)
	}
	return strings.Replace(policy, live, `gpu_ocsp = "`+mode+`"`, 1)
}

// Each admitted recording attests under its own server's policy with the agent ID the live server issued and
// exactly the live server's selectors. The check adds one selector, gpu:ocsp:good, and nothing else.
func TestV030RecordingsAttestWithTheLiveSelectors(t *testing.T) {
	gs := fixtures.Groups(t, "e2e-gcp-gpu-ocsp")
	if len(gs) != 2 {
		t.Fatalf("%d e2e-gcp-gpu-ocsp recordings, want 2 (stapled under require, plain under accept)", len(gs))
	}
	for _, g := range gs {
		t.Run(g.Dir, func(t *testing.T) {
			r := v030Record(t, g.Dir)
			id, sels, err := v030Attest(t, r, r.at, td, v030Policy(t, g.Dir), r.raw)
			if err != nil {
				t.Fatal(err)
			}
			if id != r.spiffeID {
				t.Errorf("agent ID %s, live %s", id, r.spiffeID)
			}
			if !slices.Equal(sels, r.sels) {
				t.Errorf("selectors differ from the live server's:\n got  %v\n live %v", sels, r.sels)
			}
		})
	}
	stapled, plain := v030Record(t, v030Stapled), v030Record(t, v030Plain)
	if stapled.spiffeID != plain.spiffeID {
		t.Errorf("agent IDs %s and %s: stapling changed the agent ID", stapled.spiffeID, plain.spiffeID)
	}
	want := append(slices.Clone(plain.sels), gpuattest.OCSPSelector)
	slices.Sort(want)
	if !slices.Equal(stapled.sels, want) {
		t.Errorf("live selectors with stapling:\n %v\nwant the plain recording's and %s:\n %v", stapled.sels, gpuattest.OCSPSelector, want)
	}
	device := testrefs.Facts(t, testrefs.H100C595).DeviceID
	for _, s := range []string{"tee:none", "gpu:device:" + device, "gpu:coverage:partial", "gpu:driver_rim:NV_GPU_DRIVER_GH100_595.112.07"} {
		if !slices.Contains(stapled.sels, s) {
			t.Errorf("no %s in the live selectors %v", s, stapled.sels)
		}
	}
}

// The three modes on the two recordings: what the live servers of the run showed, replayed.
func TestV030ModesOnTheLiveRecordings(t *testing.T) {
	stapled, plain := v030Record(t, v030Stapled), v030Record(t, v030Plain)
	policy := v030Policy(t, v030Stapled)
	device := testrefs.Facts(t, testrefs.H100C595).DeviceID
	for _, tc := range []struct {
		mode string
		r    v030Recording
		want []string // nil: refused
	}{
		{"require", stapled, stapled.sels},
		{"accept", stapled, stapled.sels},
		{"off", stapled, plain.sels},
		{"accept", plain, plain.sels},
		{"off", plain, plain.sels},
		{"require", plain, nil},
	} {
		name := "gpu_ocsp " + tc.mode + ", " + tc.r.dir
		id, sels, err := v030Attest(t, tc.r, tc.r.at, td, v030Mode(t, policy, tc.mode), tc.r.raw)
		if tc.want == nil {
			// as the live server said to the probe without -ocsp
			refused(t, err, codes.PermissionDenied, name,
				"GPU 0 (device "+device+`): the evidence carries no OCSP responses and gpu_ocsp = "require" requires them`)
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !slices.Equal(sels, tc.want) || id != tc.r.spiffeID {
			t.Errorf("%s: agent %s, selectors %v\nwant agent %s, selectors %v", name, id, sels, tc.r.spiffeID, tc.want)
		}
	}
}

// What the live server refused is refused in the replay for the same reason, word for word.
func TestV030LiveRefusalsReplay(t *testing.T) {
	gs := fixtures.Groups(t, "e2e-gcp-gpu-ocsp-refused")
	if len(gs) != 1 {
		t.Fatalf("%d e2e-gcp-gpu-ocsp-refused recordings, want 1", len(gs))
	}
	policy := v030Policy(t, v030Stapled)
	for _, g := range gs {
		t.Run(g.Dir, func(t *testing.T) {
			r := v030Record(t, g.Dir)
			_, _, err := v030Attest(t, r, r.at, td, policy, r.raw)
			refused(t, err, codes.PermissionDenied, g.Dir, r.refusal)
			if got := v030Reason(t, status.Convert(err).Message()); got != r.refusal {
				t.Errorf("refused with\n %s\nlive:\n %s", got, r.refusal)
			}
			if !strings.Contains(r.refusal, "the response's nonce is not the one of this attestation") {
				t.Errorf("live refusal %q: want the nonce of another attestation", r.refusal)
			}
			// the evidence itself is good: a server that does not look at responses admits it
			if _, _, err := v030Attest(t, r, r.at, td, v030Mode(t, policy, "off"), r.raw); err != nil {
				t.Errorf("with gpu_ocsp off: %v", err)
			}
		})
	}
}

// A node whose driver was updated, at a server that still holds the values of the earlier drivers: the third card
// runs driver 595.112.07, the synthetic values of the 2026-12-02 cards cover 580.178.04 and 595.91.07. The server
// refuses and names the reference value it lacks. With a value for the new driver that takes the earlier VBIOS
// value as it is, it refuses too and names the block: block 35 has another digest under the new driver.
func TestV030EarlierReferenceValuesDoNotAdmitTheNewDriver(t *testing.T) {
	r := v030Record(t, v030Stapled)
	c := testrefs.Facts(t, testrefs.H100C595)
	attest := func(refs string) error {
		p := New()
		p.challenge = func() ([]byte, error) { return bytes.Clone(r.challenge), nil }
		p.now = func() time.Time { return r.at }
		h := serve(t, p)
		if err := h.configure(t, td, `reference_values = ["`+refs+`"]`+"\n"+v030Policy(t, v030Stapled)); err != nil {
			t.Fatal(err)
		}
		_, err := h.attest(t, helloRaw(), r.raw)
		return err
	}
	refused(t, attest(testrefs.HopperFile(t)), codes.PermissionDenied, "the values of the earlier drivers",
		"no usable vendor driver reference value for "+c.DriverRimID)

	// the earlier VBIOS value, and a driver value of the card's blocks that it does not name
	earlier := testrefs.Hopper(t)
	vbios := earlier[refvals.VendorPrefix+c.VbiosRimID]
	driver := refvals.Value{}
	for idx, d := range c.Measurements {
		if _, ok := vbios[idx]; !ok && strings.Trim(d, "0") != "" {
			driver[idx] = []string{d}
		}
	}
	naive := refvals.Store{refvals.VendorPrefix + c.VbiosRimID: vbios, refvals.VendorPrefix + c.DriverRimID: driver}
	refused(t, attest(testrefs.WriteNamed(t, naive, "earlier-vbios-value.json")), codes.PermissionDenied, "the earlier VBIOS value",
		"measurement mismatch in blocks [35]")
	if vbios[35] == nil || vbios[35][0] == c.Measurements[35] {
		t.Errorf("block 35: earlier VBIOS value %v, the third card measures %s: want two digests", vbios[35], c.Measurements[35])
	}
	// with the values made for the card (testrefs.HopperC) it attests: TestV030RecordingsAttestWithTheLiveSelectors
}

// The responses of an attestation serve that attestation only, for a day.
func TestV030StapledRecordingRefusals(t *testing.T) {
	r := v030Record(t, v030Stapled)
	policy := v030Policy(t, v030Stapled)
	if _, _, err := v030Attest(t, r, r.at, td, policy, r.raw); err != nil {
		t.Fatalf("control: %v", err)
	}
	if _, _, err := v030Attest(t, r, r.at.Add(23*time.Hour), td, policy, r.raw); err != nil {
		t.Errorf("23 hours later: %v", err)
	}
	_, _, err := v030Attest(t, r, r.at.Add(25*time.Hour), td, policy, r.raw)
	refused(t, err, codes.PermissionDenied, "25 hours later", "the response expired")
	_, _, err = v030Attest(t, r, r.at.Add(-time.Hour), td, policy, r.raw)
	refused(t, err, codes.PermissionDenied, "an hour before the responses were produced", "revocation check: OCSP response 0, for")

	other := r
	other.challenge = bytes.Repeat([]byte{0x42}, evidence.ChallengeSize)
	_, _, err = v030Attest(t, other, r.at, td, policy, r.raw)
	refused(t, err, codes.PermissionDenied, "replay to a new challenge", "GPU 0: report nonce does not match")
	_, _, err = v030Attest(t, r, r.at, "acme.example", policy, r.raw)
	refused(t, err, codes.PermissionDenied, "another trust domain", "GPU 0: report nonce does not match")

	// the card of the run is the only one allowed, and then not
	device := testrefs.Facts(t, testrefs.H100C595).DeviceID
	if _, _, err := v030Attest(t, r, r.at, td, policy+`allowed_gpu_devices = ["`+device+`"]`+"\n", r.raw); err != nil {
		t.Errorf("own card allowed, refused: %v", err)
	}
	theirs := testrefs.Facts(t, testrefs.H100B595).DeviceID
	_, _, err = v030Attest(t, r, r.at, td, policy+`allowed_gpu_devices = ["`+theirs+`"]`+"\n", r.raw)
	refused(t, err, codes.PermissionDenied, "another card allowed", "GPU 0 device "+device+" is not in allowed_gpu_devices")
}
