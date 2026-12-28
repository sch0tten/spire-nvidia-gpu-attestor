package tdxserver

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/status"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/testrefs"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/gpuattest"
)

// The recordings of the v0.3.0 live run (testdata/fixtures/e2e-gcp/c595-*, 2026-12-28): a third H100 in a GCP TDX
// Confidential VM, driver 595.112.07, against live nvidia_gpu_tdx servers built from the v0.3.0 sources. Unlike the
// 2026-12-02 recordings, the responses in them were fetched from NVIDIA's responder at attestation time, by the code
// path an agent with gpu_ocsp = true runs, and a live server with gpu_ocsp = "require" admitted them.
//
// They are replayed through the production plugin, byte for byte, with only the challenge (the recorded one) and the
// clock (the recording time) hooked, under the live server's own policy (server.conf) and the Intel collateral it
// loaded (intel-2026-12-28). Reference values: SYNTHETIC values that leave block 10 uncovered, as NVIDIA's RIMs did
// live (testrefs.HopperCLiveFile), so the selectors are compared with the live server's without exception.

const (
	v030Stapled = "e2e-gcp/c595-tdx-ocsp-01"     // admitted live under gpu_ocsp = "require"
	v030Plain   = "e2e-gcp/c595-tdx-plain-01"    // no responses; admitted live under gpu_ocsp = "accept"
	v030Old     = "e2e-gcp/c595-tdx-ocsp-old-01" // fresh evidence with an earlier attestation's responses; refused live
	v030Device  = "411BD76F072D8A0922"
)

type v030Recording struct {
	gcpRecording
	refusal string // the live server's reason, when it refused
}

func v030Record(t *testing.T, dir string) v030Recording {
	t.Helper()
	r := v030Recording{gcpRecording: gcpRecord(t, dir)} // challenge, evidence and time; the rest is read here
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

// v030Reason is the reason of a refusal message, without the reference the server draws for each refusal:
// "... attestation refused (ref 46d06123): <reason>".
func v030Reason(t *testing.T, msg string) string {
	t.Helper()
	_, rest, ok := strings.Cut(msg, "attestation refused (ref ")
	if ref, reason, ok2 := strings.Cut(rest, "): "); ok && ok2 && len(ref) == 8 && reason != "" {
		return reason
	}
	t.Fatalf("not a detailed refusal: %q", msg)
	return ""
}

// v030Server serves the production plugin for r's challenge at time at, with the synthetic stand-in for the live
// reference values, the given Intel collateral, and the nvidia_gpu_tdx policy of policyDir's server.conf; edit, when
// not nil, changes that policy first.
func v030Server(t *testing.T, r v030Recording, at time.Time, collateral, policyDir string, edit func(string) string) *harness {
	t.Helper()
	p := New()
	p.challenge = func() ([]byte, error) { return bytes.Clone(r.challenge), nil }
	p.now = func() time.Time { return at }
	h := serve(t, p, nil)
	policy := livePolicy(t, policyDir)
	if edit != nil {
		policy = edit(policy)
	}
	hcl := `reference_values = ["` + testrefs.HopperCLiveFile(t) + `"]` + "\n" + `intel_collateral = ["` + collateral + `"]` + "\n" + policy
	if err := h.configure(gcpTD, hcl); err != nil {
		t.Fatalf("configure with the live policy of %s: %v", policyDir, err)
	}
	return h
}

func v030Collateral(t *testing.T) string {
	t.Helper()
	return fixtures.Path(t, "intel-2026-12-28", "00806f050000.json")
}

// Each admitted recording attests under its own server's policy with the agent ID the live server issued and
// exactly the live server's selectors. The check adds one selector, gpu:ocsp:good, and nothing else: the two
// recordings (the same boot of the same VM, three seconds apart) differ in it alone.
func TestV030RecordingsAttestWithTheLiveSelectors(t *testing.T) {
	gs := fixtures.Groups(t, "e2e-gcp-tdx-ocsp")
	if len(gs) != 2 {
		t.Fatalf("%d e2e-gcp-tdx-ocsp recordings, want 2 (stapled under require, plain under accept)", len(gs))
	}
	for _, g := range gs {
		t.Run(g.Dir, func(t *testing.T) {
			r := v030Record(t, g.Dir)
			for name, collateral := range map[string]string{
				"the collateral the live server loaded": v030Collateral(t),
				"the collateral of 2026-12-02":          fixtures.Path(t, "intel", "00806f050000.json"),
			} {
				a, err := v030Server(t, r, r.at, collateral, g.Dir, nil).replay(hello(), r.raw)
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if a.SpiffeId != r.spiffeID || !a.CanReattest {
					t.Errorf("%s: agent ID %s (reattest %v), live %s", name, a.SpiffeId, a.CanReattest, r.spiffeID)
				}
				if !slices.Equal(a.SelectorValues, r.sels) {
					t.Errorf("%s: selectors differ from the live server's:\n got  %v\n live %v", name, a.SelectorValues, r.sels)
				}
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
	for _, s := range []string{"gpu:device:" + v030Device, "gpu:coverage:partial", "gpu:driver_rim:NV_GPU_DRIVER_GH100_595.112.07",
		"tdx:tcb_status:UpToDate", "tdx:fmspc:00806f050000"} {
		if !slices.Contains(stapled.sels, s) {
			t.Errorf("no %s in the live selectors %v", s, stapled.sels)
		}
	}
}

// The three modes on the two recordings: what the live servers of the run showed (require refuses evidence without
// responses, accept admits it without the selector, off does not look at responses), replayed.
func TestV030ModesOnTheLiveRecordings(t *testing.T) {
	stapled, plain := v030Record(t, v030Stapled), v030Record(t, v030Plain)
	mode := func(m string) func(string) string {
		return func(policy string) string {
			const live = `gpu_ocsp = "require"`
			if strings.Count(policy, "gpu_ocsp") != 1 || !strings.Contains(policy, live) {
				t.Fatalf("the live policy of %s does not set %s once:\n%s", v030Stapled, live, policy)
			}
			return strings.Replace(policy, live, `gpu_ocsp = "`+m+`"`, 1)
		}
	}
	base := plain.sels
	for _, tc := range []struct {
		mode string
		r    v030Recording
		want []string // nil: refused
	}{
		{"require", stapled, stapled.sels},
		{"accept", stapled, stapled.sels},
		{"off", stapled, base},
		{"accept", plain, base},
		{"off", plain, base},
		{"require", plain, nil},
	} {
		name := "gpu_ocsp " + tc.mode + ", " + tc.r.dir
		a, err := v030Server(t, tc.r, tc.r.at, v030Collateral(t), v030Stapled, mode(tc.mode)).replay(hello(), tc.r.raw)
		if tc.want == nil {
			// as the live server said to the probe without -ocsp
			denied(t, err, name, "GPU 0 (device "+v030Device+`): the evidence carries no OCSP responses and gpu_ocsp = "require" requires them`)
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !slices.Equal(a.SelectorValues, tc.want) || a.SpiffeId != tc.r.spiffeID {
			t.Errorf("%s: agent %s, selectors %v\nwant agent %s, selectors %v", name, a.SpiffeId, a.SelectorValues, tc.r.spiffeID, tc.want)
		}
	}
}

// What the live server refused is refused in the replay for the same reason, word for word.
func TestV030LiveRefusalsReplay(t *testing.T) {
	gs := fixtures.Groups(t, "e2e-gcp-tdx-ocsp-refused")
	if len(gs) != 1 {
		t.Fatalf("%d e2e-gcp-tdx-ocsp-refused recordings, want 1", len(gs))
	}
	for _, g := range gs {
		t.Run(g.Dir, func(t *testing.T) {
			r := v030Record(t, g.Dir)
			_, err := v030Server(t, r, r.at, v030Collateral(t), v030Stapled, nil).replay(hello(), r.raw)
			denied(t, err, g.Dir, r.refusal)
			if got := v030Reason(t, status.Convert(err).Message()); got != r.refusal {
				t.Errorf("refused with\n %s\nlive:\n %s", got, r.refusal)
			}
			if !strings.Contains(r.refusal, "the response's nonce is not the one of this attestation") {
				t.Errorf("live refusal %q: want the nonce of another attestation", r.refusal)
			}
			// the evidence itself is good: a server that does not look at responses admits it
			off := func(policy string) string {
				return strings.Replace(policy, `gpu_ocsp = "require"`, `gpu_ocsp = "off"`, 1)
			}
			if _, err := v030Server(t, r, r.at, v030Collateral(t), v030Stapled, off).replay(hello(), r.raw); err != nil {
				t.Errorf("with gpu_ocsp off: %v", err)
			}
		})
	}
}

// Google's TD firmware changed between the runs: the MRTD of 2026-12-28 is not the one the three VMs of 2026-12-02
// had in common, so a server still pinned to the earlier value refuses the new VM (DESIGN §12: an MRTD pin in a
// cloud follows the provider's firmware releases).
func TestV030EarlierMRTDPinRefusesTheNewFirmware(t *testing.T) {
	r := v030Record(t, v030Stapled)
	mrtd := func(sels []string) string {
		for _, s := range sels {
			if v, ok := strings.CutPrefix(s, "tdx:mrtd:"); ok {
				return v
			}
		}
		t.Fatalf("no tdx:mrtd selector in %v", sels)
		return ""
	}
	earlier := gcpRecord(t, "e2e-gcp/b595-tdx-01")
	if mrtd(earlier.sels) != mrtd(gcpRecord(t, "e2e-gcp/a580-tdx-01").sels) || mrtd(earlier.sels) == mrtd(r.sels) {
		t.Fatalf("MRTDs: want one value on 2026-12-02 and another on 2026-12-28")
	}
	_, err := v030Server(t, r, r.at, v030Collateral(t), earlier.dir, nil).replay(hello(), r.raw)
	denied(t, err, "the MRTD pin of 2026-12-02", "TDX MRTD "+mrtd(r.sels)+" is not in allowed_mrtds")
}

// The responses of an attestation serve that attestation only, for a day: not another challenge, not the next day,
// not another trust domain, and not a moment before NVIDIA produced them (beyond the clock skew allowed).
func TestV030StapledRecordingRefusals(t *testing.T) {
	r, old := v030Record(t, v030Stapled), v030Record(t, v030Old)
	at := func(d time.Duration) *harness {
		return v030Server(t, r, r.at.Add(d), v030Collateral(t), v030Stapled, nil)
	}
	if _, err := at(0).replay(hello(), r.raw); err != nil {
		t.Fatalf("control: %v", err)
	}
	// NVIDIA's responses of this run are valid for 24 hours
	if _, err := at(23*time.Hour).replay(hello(), r.raw); err != nil {
		t.Errorf("23 hours later: %v", err)
	}
	_, err := at(25*time.Hour).replay(hello(), r.raw)
	denied(t, err, "25 hours later", "the response expired")
	_, err = at(-time.Hour).replay(hello(), r.raw)
	denied(t, err, "an hour before the responses were produced", "revocation check: OCSP response 0, for")

	other := r
	other.challenge = bytes.Repeat([]byte{0x42}, evidence.ChallengeSize)
	_, err = v030Server(t, other, r.at, v030Collateral(t), v030Stapled, nil).replay(hello(), r.raw)
	denied(t, err, "replay to a new challenge", "GPU 0: report nonce does not match")

	// the responses of this attestation on the evidence of another (the reverse of the live refusal): the report is
	// the right one for the challenge, the responses are NVIDIA's and a few seconds old, the nonce is not this one's
	var from, to map[string]json.RawMessage
	if err := json.Unmarshal(r.raw, &from); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(old.raw, &to); err != nil {
		t.Fatal(err)
	}
	var fromGPUs, toGPUs []map[string]json.RawMessage
	if err := json.Unmarshal(from["gpus"], &fromGPUs); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(to["gpus"], &toGPUs); err != nil {
		t.Fatal(err)
	}
	if len(fromGPUs) != 1 || len(toGPUs) != 1 || fromGPUs[0]["ocsp"] == nil || toGPUs[0]["ocsp"] == nil {
		t.Fatalf("recordings: %d and %d GPUs, or no stapled responses", len(fromGPUs), len(toGPUs))
	}
	if bytes.Equal(fromGPUs[0]["ocsp"], toGPUs[0]["ocsp"]) {
		t.Fatal("the two recordings carry the same responses")
	}
	toGPUs[0]["ocsp"] = fromGPUs[0]["ocsp"]
	gpus, err := json.Marshal(toGPUs)
	if err != nil {
		t.Fatal(err)
	}
	to["gpus"] = gpus
	mixed, err := json.Marshal(to)
	if err != nil {
		t.Fatal(err)
	}
	_, err = v030Server(t, old, old.at, v030Collateral(t), v030Stapled, nil).replay(hello(), mixed)
	denied(t, err, "another attestation's responses", "the response's nonce is not the one of this attestation")
}
