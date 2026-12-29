package server

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	nodeattestorv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/nodeattestor/v1"
	"google.golang.org/grpc/status"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/testrefs"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/gpuattest"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/refvals"
)

// The recordings of the v0.3.0 live run on SEV-SNP (testdata/fixtures/e2e-snp-v030, 2026-12-29): the published
// release binaries, an EPYC 8124P host, the two RTX PRO 6000 Blackwell boards alone and together, in the
// measured-boot guest (driver 615.71.09) and in a disk-boot guest under driver 620.70.10. The live servers ran with
// AMD's revocation list (amd_crl) and the three gpu_ocsp modes; the OCSP responses in the recordings were fetched
// from NVIDIA's responder at attestation time by the code path an agent with gpu_ocsp = true runs.
//
// They are replayed through the production plugin, byte for byte, with only the challenge (the recorded one) and the
// clock (the recording time) hooked, under the live server's own policy: the nvidia_gpu_snp block of the recording's
// server.conf, with the file paths of that host replaced by the repository's copies (AMD's certificates and list,
// byte-identical to the live server's) and, for reference_values, by one SYNTHETIC stand-in per file the live server
// loaded (NVIDIA's RIM content is not in this repository; internal/testrefs). Real SNP verification against AMD's
// roots, real GPU verification, real OCSP verification: no stub.

const (
	liveKind        = "e2e-snp-v030"
	liveRefusedKind = "e2e-snp-v030-refused"
	liveDir         = "e2e-snp-v030/"

	liveBothStapled = liveDir + "both-ocsp-01"  // two cards, six responses, gpu_ocsp = "require"
	liveBothPlain   = liveDir + "both-plain-01" // two cards, no responses, gpu_ocsp = "accept"
)

type liveRec struct {
	dir       string
	challenge []byte
	raw       []byte // evidence.json, exactly as the live server received it
	at        time.Time
	spiffeID  string   // agent ID the live server issued
	sels      []string // the live server's selectors, sorted, without the type prefix
	refusal   string   // the live server's reason, when it refused
}

// liveReason is the reason of a detailed refusal, without the reference the server draws for each refusal.
func liveReason(t *testing.T, msg string) string {
	t.Helper()
	_, rest, ok := strings.Cut(msg, "attestation refused (ref ")
	if ref, reason, ok2 := strings.Cut(rest, "): "); ok && ok2 && len(ref) == 8 && reason != "" {
		return reason
	}
	t.Fatalf("not a detailed refusal: %q", msg)
	return ""
}

func liveRecord(t *testing.T, dir string) liveRec {
	t.Helper()
	g := fixtures.GroupOf(t, dir)
	r := liveRec{dir: dir, at: g.Time(t), raw: fixtures.Read(t, dir, "evidence.json")}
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
		r.refusal = liveReason(t, res.Error)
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

// liveStandIn returns the synthetic stand-in for one reference-value file of the live server, by its name there.
func liveStandIn(t *testing.T, name string) refvals.Store {
	t.Helper()
	se := testrefs.Facts(t, "se-c01")
	only := func(s refvals.Store, id string) refvals.Store {
		v, ok := s[id]
		if !ok {
			t.Fatalf("%s: no synthetic value %s", name, id)
		}
		return refvals.Store{id: v}
	}
	switch name {
	case "vendor-vbios-se.json": // NVIDIA's VBIOS RIM of the Server Edition
		return only(testrefs.Vendor(t), refvals.VendorPrefix+se.VbiosRimID)
	case "vendor-driver-615.71.09.json": // NVIDIA's driver RIM
		return only(testrefs.Vendor(t), refvals.VendorPrefix+se.DriverRimID)
	case "vendor-driver-620.70.10.json": // NVIDIA's driver RIM
		return only(testrefs.CaptureStore(t, testrefs.SEDrv620), refvals.VendorPrefix+testrefs.Facts(t, testrefs.SEDrv620).DriverRimID)
	case "owner-full.json": // the Max-Q's enrolment, made under driver 615.71.09
		return testrefs.OwnerFull(t)
	case "owner-maxq-drv620.json": // the Max-Q's enrolment, made under driver 620.70.10 during the run
		return testrefs.OwnerFullDrv620(t)
	}
	t.Fatalf("no synthetic stand-in for the live server's %s", name)
	return nil
}

// livePolicy returns the nvidia_gpu_snp plugin_data of a recording's server.conf with the live host's paths replaced:
// AMD's files by the repository's copies, each reference-value file by its synthetic stand-in.
func livePolicy(t *testing.T, dir string) string {
	t.Helper()
	_, block, ok := strings.Cut(string(fixtures.Read(t, dir, "server.conf")), `NodeAttestor "`+PluginName+`" {`)
	if !ok {
		t.Fatalf("%s/server.conf has no %s block", dir, PluginName)
	}
	_, block, _ = strings.Cut(block, "plugin_data {")
	block, _, _ = strings.Cut(block, "}")
	amd := map[string]string{"vcek_path": "snp", "ask_path": "snp", "ark_path": "snp", "amd_crl": "amd-crl"}
	var out []string
	seen := map[string]int{}
	for _, l := range strings.Split(block, "\n") {
		if l = strings.TrimSpace(l); l == "" {
			continue
		}
		key, val, _ := strings.Cut(l, " = ")
		seen[key]++
		switch {
		case key == "reference_values":
			var files []string
			if err := json.Unmarshal([]byte(val), &files); err != nil {
				t.Fatalf("%s/server.conf: reference_values %s: %v", dir, val, err)
			}
			for i, f := range files {
				name := filepath.Base(f)
				files[i] = `"` + testrefs.WriteNamed(t, liveStandIn(t, name), name) + `"`
			}
			l = "reference_values = [" + strings.Join(files, ", ") + "]"
		case amd[key] != "":
			l = key + ` = "` + fixtures.Path(t, amd[key], filepath.Base(strings.Trim(val, `"`))) + `"`
		}
		out = append(out, l)
	}
	for _, k := range []string{"reference_values", "vcek_path", "ask_path", "ark_path", "amd_crl", "amd_product", "allowed_snp_measurements", "gpu_ocsp", "uncovered_blocks", "detailed_refusals"} {
		if seen[k] != 1 {
			t.Fatalf("%s/server.conf: %q is set %d times in the %s policy, want once", dir, k, seen[k], PluginName)
		}
	}
	return strings.Join(out, "\n") + "\n"
}

// liveMode returns policy with another gpu_ocsp mode.
func liveMode(t *testing.T, policy, mode string) string {
	t.Helper()
	for _, m := range []string{"off", "accept", "require"} {
		if live := `gpu_ocsp = "` + m + `"`; strings.Contains(policy, live) {
			return strings.Replace(policy, live, `gpu_ocsp = "`+mode+`"`, 1)
		}
	}
	t.Fatalf("no gpu_ocsp in the policy:\n%s", policy)
	return ""
}

// liveAttest replays r's evidence for r's challenge at time at, on a plugin of trust domain td with the given policy.
func liveAttest(t *testing.T, r liveRec, at time.Time, td, policy string) (*nodeattestorv1.AgentAttributes, error) {
	t.Helper()
	p := New()
	p.challenge = func() ([]byte, error) { return bytes.Clone(r.challenge), nil }
	p.now = func() time.Time { return at }
	h := serve(t, p)
	h.configure(t, td, policy)
	return h.send(t, r.raw)
}

// Each admitted recording attests under its own server's policy with the agent ID the live server issued and
// exactly the live server's selectors.
func TestLiveV030RecordingsAttestWithTheLiveSelectors(t *testing.T) {
	gs := fixtures.Groups(t, liveKind)
	if len(gs) != 9 {
		t.Fatalf("%d %s recordings, want 9", len(gs), liveKind)
	}
	for _, g := range gs {
		t.Run(g.Dir, func(t *testing.T) {
			r := liveRecord(t, g.Dir)
			a, err := liveAttest(t, r, r.at, e2eTrustDomain, livePolicy(t, g.Dir))
			if err != nil {
				t.Fatal(err)
			}
			if a.SpiffeId != r.spiffeID || !a.CanReattest {
				t.Errorf("agent ID %s (reattest %v), live %s", a.SpiffeId, a.CanReattest, r.spiffeID)
			}
			if !slices.Equal(a.SelectorValues, r.sels) {
				t.Errorf("selectors differ from the live server's:\n got  %v\n live %v", a.SelectorValues, r.sels)
			}
		})
	}
}

// What the live selectors say about each guest: the card set, who endorsed it, and that stapling adds gpu:ocsp:good
// and nothing else, to the same agent ID.
func TestLiveV030Selectors(t *testing.T) {
	se, mq := testrefs.Facts(t, "se-c01"), testrefs.Facts(t, "maxq-c01")
	drv620 := "gpu:driver_rim:" + testrefs.Facts(t, testrefs.SEDrv620).DriverRimID
	for _, tc := range []struct {
		stapled, plain string
		want           []string
		measured       bool // the measured-boot image: host_data and an ID block
	}{
		{"se-ocsp-01", "se-plain-01", []string{"gpu:count:1", "gpu:endorsers:vendor", "gpu:device:" + se.DeviceID, "gpu:driver_rim:" + se.DriverRimID}, true},
		{"maxq-ocsp-01", "maxq-plain-01", []string{"gpu:count:1", "gpu:endorsers:owner", "gpu:device:" + mq.DeviceID}, true},
		{"both-ocsp-01", "both-plain-01", []string{"gpu:count:2", "gpu:endorsers:owner+vendor", "gpu:device:" + se.DeviceID, "gpu:device:" + mq.DeviceID}, true},
		{"se-drv620-ocsp-01", "", []string{"gpu:count:1", "gpu:endorsers:vendor", "gpu:device:" + se.DeviceID, drv620}, false},
		{"both-drv620-ocsp-01", "both-drv620-plain-01", []string{"gpu:count:2", "gpu:endorsers:owner+vendor", "gpu:device:" + se.DeviceID, "gpu:device:" + mq.DeviceID, drv620}, false},
	} {
		stapled := liveRecord(t, liveDir+tc.stapled)
		for _, s := range append(tc.want, "gpu:arch:blackwell", "gpu:coverage:full", gpuattest.OCSPSelector) {
			if !slices.Contains(stapled.sels, s) {
				t.Errorf("%s: no %s in the live selectors %v", tc.stapled, s, stapled.sels)
			}
		}
		if got := selector(stapled.sels, "snp:host_data:") != "" && selector(stapled.sels, "snp:id_key_digest:") != ""; got != tc.measured {
			t.Errorf("%s: host_data and ID key selectors %v, want %v", tc.stapled, got, tc.measured)
		}
		if tc.plain == "" {
			continue
		}
		plain := liveRecord(t, liveDir+tc.plain)
		if stapled.spiffeID != plain.spiffeID {
			t.Errorf("agent IDs %s and %s: stapling changed the agent ID", stapled.spiffeID, plain.spiffeID)
		}
		want := append(slices.Clone(plain.sels), gpuattest.OCSPSelector)
		slices.Sort(want)
		if !slices.Equal(stapled.sels, want) {
			t.Errorf("%s: live selectors with stapling:\n %v\nwant the plain recording's and %s:\n %v", tc.stapled, stapled.sels, gpuattest.OCSPSelector, want)
		}
	}
}

// What the live server refused is refused in the replay for the same reason, word for word.
func TestLiveV030RefusalsReplay(t *testing.T) {
	gs := fixtures.Groups(t, liveRefusedKind)
	if len(gs) != 4 {
		t.Fatalf("%d %s recordings, want 4", len(gs), liveRefusedKind)
	}
	want := map[string]string{
		liveDir + "both-ocsp-old-01":        "the response's nonce is not the one of this attestation",
		liveDir + "both-ocsp-partial-01":    `the evidence carries no OCSP responses and gpu_ocsp = "require" requires them`,
		liveDir + "both-drv620-owner615-01": "measurement mismatch in blocks [44]",
		liveDir + "se-drv620-norim-01":      "no usable vendor driver reference value for " + testrefs.Facts(t, testrefs.SEDrv620).DriverRimID,
	}
	for _, g := range gs {
		t.Run(g.Dir, func(t *testing.T) {
			r := liveRecord(t, g.Dir)
			if want[g.Dir] == "" || !strings.Contains(r.refusal, want[g.Dir]) {
				t.Fatalf("live refusal %q: want %q", r.refusal, want[g.Dir])
			}
			_, err := liveAttest(t, r, r.at, e2eTrustDomain, livePolicy(t, g.Dir))
			denied(t, err, g.Dir, r.refusal)
			if got := liveReason(t, status.Convert(err).Message()); got != r.refusal {
				t.Errorf("refused with\n %s\nlive:\n %s", got, r.refusal)
			}
		})
	}
	// the evidence under stale or missing responses is good in itself: a server that does not look at responses admits it
	for _, d := range []string{"both-ocsp-old-01", "both-ocsp-partial-01"} {
		r := liveRecord(t, liveDir+d)
		if _, err := liveAttest(t, r, r.at, e2eTrustDomain, liveMode(t, livePolicy(t, r.dir), "off")); err != nil {
			t.Errorf("%s with gpu_ocsp off: %v", d, err)
		}
	}
}

// The three modes on the two-card recordings: what the live servers of the run showed, replayed.
func TestLiveV030ModesOnTheTwoCardRecordings(t *testing.T) {
	stapled, plain := liveRecord(t, liveBothStapled), liveRecord(t, liveBothPlain)
	policy := livePolicy(t, liveBothStapled)
	for _, tc := range []struct {
		mode string
		r    liveRec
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
		a, err := liveAttest(t, tc.r, tc.r.at, e2eTrustDomain, liveMode(t, policy, tc.mode))
		if tc.want == nil {
			denied(t, err, name, `the evidence carries no OCSP responses and gpu_ocsp = "require" requires them`)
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

// The responses of an attestation serve that attestation only, for a day; the evidence serves one challenge of one
// trust domain.
func TestLiveV030StapledRecordingBounds(t *testing.T) {
	r := liveRecord(t, liveBothStapled)
	policy := livePolicy(t, liveBothStapled)
	if _, err := liveAttest(t, r, r.at.Add(23*time.Hour), e2eTrustDomain, policy); err != nil {
		t.Errorf("23 hours later: %v", err)
	}
	_, err := liveAttest(t, r, r.at.Add(25*time.Hour), e2eTrustDomain, policy)
	denied(t, err, "25 hours later", "the response expired")
	_, err = liveAttest(t, r, r.at.Add(-time.Hour), e2eTrustDomain, policy)
	denied(t, err, "an hour before the responses were produced", "revocation check: OCSP response 0, for")

	other := r
	other.challenge = bytes.Repeat([]byte{0x42}, evidence.ChallengeSize)
	_, err = liveAttest(t, other, r.at, e2eTrustDomain, policy)
	denied(t, err, "replay to a new challenge", "nonce does not match")
	_, err = liveAttest(t, r, r.at, "acme.example", policy)
	denied(t, err, "another trust domain", "nonce does not match")
}

// The live servers ran with AMD's revocation list: past the list's nextUpdate the same evidence is refused, and
// without the setting it is admitted at that time.
func TestLiveV030RevocationListInForce(t *testing.T) {
	r := liveRecord(t, liveBothPlain)
	policy := livePolicy(t, liveBothPlain)
	late := crlExpires.Add(time.Minute)
	_, err := liveAttest(t, r, late, e2eTrustDomain, policy)
	denied(t, err, "past the list's nextUpdate", "AMD's CRL is not current")
	var without []string
	for _, l := range strings.Split(policy, "\n") {
		if !strings.HasPrefix(l, "amd_crl") {
			without = append(without, l)
		}
	}
	if _, err := liveAttest(t, r, late, e2eTrustDomain, strings.Join(without, "\n")); err != nil {
		t.Errorf("without amd_crl at that time: %v", err)
	}
}

// The image identity the live server pinned: the measured-boot recording is refused when a pin names something
// else, and the disk-boot guest of the driver run is refused where the measured image's measurement is pinned.
func TestLiveV030ImageIdentity(t *testing.T) {
	r := liveRecord(t, liveBothStapled)
	policy := livePolicy(t, liveBothStapled)
	m, hd, idk := selector(r.sels, "snp:measurement:"), selector(r.sels, "snp:host_data:"), selector(r.sels, "snp:id_key_digest:")
	for _, tc := range []struct{ name, from, to, reason string }{
		{"another launch measurement", m, strings.Repeat("0a", 48), "not in allowed_snp_measurements"},
		{"other host_data", hd, strings.Repeat("0f", 32), "host_data"},
		{"other ID key", idk, strings.Repeat("0e", 48), "id_key_digest"},
	} {
		if strings.Count(policy, tc.from) != 1 {
			t.Fatalf("%s: the live policy does not pin %s once", tc.name, tc.from)
		}
		_, err := liveAttest(t, r, r.at, e2eTrustDomain, strings.Replace(policy, tc.from, tc.to, 1))
		denied(t, err, tc.name, tc.reason)
	}
	// the disk-boot guest of the driver run under its own policy, with the measured image's measurement pinned instead
	disk := liveRecord(t, liveDir+"both-drv620-ocsp-01")
	diskPolicy := livePolicy(t, disk.dir)
	dm := selector(disk.sels, "snp:measurement:")
	if dm == m || strings.Count(diskPolicy, dm) != 1 {
		t.Fatalf("disk-boot measurement %s: want another than the measured image's, pinned once", dm)
	}
	_, err := liveAttest(t, disk, disk.at, e2eTrustDomain, strings.Replace(diskPolicy, dm, m, 1))
	denied(t, err, "the disk-boot guest where the measured image is pinned", "not in allowed_snp_measurements")
}

// A driver change on the same cards (615.71.09 to 620.70.10), as the captures show it: the Server Edition keeps its
// VBIOS value and reports the new opaque-data layout and driver RIM id; on the Max-Q the 19 VBIOS blocks and block
// 16 keep their digests and block 44 changes. Block 44 is the owner's to enrol (NVIDIA's driver value does not name
// it), so an owner enrolment is redone after a driver change: the live server refused the earlier one
// (TestLiveV030RefusalsReplay) and admitted the new one.
func TestLiveV030DriverChangeOnTheLabBoards(t *testing.T) {
	se, se620 := testrefs.Facts(t, "se-c01"), testrefs.Facts(t, testrefs.SEDrv620)
	if se.DeviceID != se620.DeviceID || se.VbiosRimID != se620.VbiosRimID || se.DriverRimID == se620.DriverRimID {
		t.Fatalf("Server Edition: device %s/%s, VBIOS %s/%s, driver %s/%s", se.DeviceID, se620.DeviceID, se.VbiosRimID, se620.VbiosRimID, se.DriverRimID, se620.DriverRimID)
	}
	if se.OpaqueFormat.NVDAOD || se620.OpaqueFormat != (nvgpu.OpaqueFormat{NVDAOD: true, Major: 2}) {
		t.Errorf("opaque data: %v under 615.71.09, %v under 620.70.10: want legacy, then NVDAOD 2.0", se.OpaqueFormat, se620.OpaqueFormat)
	}
	for _, b := range testrefs.VBIOSBlocks(t) {
		if se.Measurements[b] != se620.Measurements[b] {
			t.Errorf("Server Edition: VBIOS block %d changed with the driver", b)
		}
	}
	mq, mq620 := testrefs.Facts(t, "maxq-c01"), testrefs.Facts(t, testrefs.MaxQDrv620)
	if mq.DeviceID != mq620.DeviceID || mq.VbiosRimID != mq620.VbiosRimID {
		t.Fatalf("Max-Q: device %s/%s, VBIOS %s/%s", mq.DeviceID, mq620.DeviceID, mq.VbiosRimID, mq620.VbiosRimID)
	}
	var before, after refvals.Value
	for _, v := range testrefs.OwnerFull(t) {
		before = v
	}
	for _, v := range testrefs.OwnerFullDrv620(t) {
		after = v
	}
	var changed []int
	for b, d := range before {
		if a, ok := after[b]; !ok || !slices.Equal(a, d) {
			changed = append(changed, b)
		}
	}
	if len(before) != 21 || len(after) != 21 || !slices.Equal(changed, []int{44}) {
		t.Errorf("owner enrolment: %d blocks under 615.71.09, %d under 620.70.10, changed %v: want 21, 21, [44]", len(before), len(after), changed)
	}
}
