package server

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	spb "github.com/google/go-sev-guest/proto/sevsnp"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/testrefs"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/refvals"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/snp"
)

// GPU CC mode (testdata/fixtures/cc-mode, DESIGN §1): the same Max-Q, measured-boot image, driver and server policy,
// recorded live with the card's CC mode on (maxq-on-01, attested) and in devtools mode (maxq-devtools-01, refused).
// With CC mode off the guest produced no evidence at all (the driver refuses the GPU in a CVM), so there is no
// capture for it. The plugin reads no CC-mode field; these tests pin what does and does not tell the modes apart.

type ccCapture struct {
	name      string
	challenge []byte
	raw       []byte
	ev        *evidence.Evidence
	at        time.Time
	agentID   string // live result: the agent ID issued, "" if refused
	refusal   string // live result: the server's reason, "" if attested
}

func ccCaptures(t testing.TB) map[string]ccCapture {
	t.Helper()
	out := map[string]ccCapture{}
	for _, g := range fixtures.Groups(t, "cc-mode") {
		c := ccCapture{name: g.Dir, at: g.Time(t)}
		var err error
		if c.challenge, err = hex.DecodeString(strings.TrimSpace(string(fixtures.Read(t, g.Dir, "challenge.hex")))); err != nil {
			t.Fatal(err)
		}
		c.raw = fixtures.Read(t, g.Dir, "evidence.json")
		if c.ev, err = evidence.Decode(c.raw); err != nil {
			t.Fatalf("%s: %v", g.Dir, err)
		}
		var res struct {
			SpiffeID string `json:"spiffe_id"`
			Refused  bool   `json:"refused"`
		}
		if err := json.Unmarshal(fixtures.Read(t, g.Dir, "result.json"), &res); err != nil {
			t.Fatal(err)
		}
		c.agentID = res.SpiffeID
		if res.Refused {
			c.refusal = strings.TrimSpace(string(fixtures.Read(t, g.Dir, "refusal.txt")))
		}
		out[strings.TrimPrefix(g.Dir, "cc-mode/")] = c
	}
	for _, n := range []string{"maxq-on-01", "maxq-devtools-01"} {
		if _, ok := out[n]; !ok {
			t.Fatalf("no cc-mode/%s fixture in the manifest", n)
		}
	}
	return out
}

// ccPins is the image identity the live server pinned: the measured-boot image of e2e-v2/maxq-mb-02.
func ccPins(t testing.TB) string {
	t.Helper()
	for _, c := range e2eV2(t) {
		if c.name == "e2e-v2/maxq-mb-02" {
			return c.allow
		}
	}
	t.Fatal("no e2e-v2/maxq-mb-02 fixture")
	return ""
}

func ccHarness(t *testing.T, c ccCapture, refs ...string) *harness {
	t.Helper()
	h := serve(t, productionPlugin(t, e2eCapture{challenge: c.challenge, at: c.at}))
	hcl := fmt.Sprintf("vcek_path = %q\nask_path = %q\nark_path = %q\namd_product = \"siena\"\ndetailed_refusals = true\n"+
		"reference_values = [%q, %q]\n%s",
		fixtures.Path(t, "snp", "vcek.pem"), fixtures.Path(t, "snp", "ask.pem"), fixtures.Path(t, "snp", "ark.pem"),
		refs[0], refs[1], ccPins(t))
	h.configure(t, e2eTrustDomain, hcl)
	return h
}

// devtoolsBlocks are the measurement blocks that differ between the two captures: VBIOS blocks 13 and 16 (owner
// enrolment) and driver blocks 49, 50 and 54 (covered by NVIDIA's driver RIM for 615.71.09, which lists one value for
// each, the CC-on one; seen live against the real RIM).
var devtoolsBlocks = []int{13, 16, 49, 50, 54}

// TestCCModeLiveVerdicts replays both captures through the production plugin with the live server's policy
// (synthetic vendor values + the full owner enrolment): CC on attests with the agent ID the live server issued,
// devtools is refused for exactly the reason the live server gave.
func TestCCModeLiveVerdicts(t *testing.T) {
	cs := ccCaptures(t)
	on := cs["maxq-on-01"]
	h := ccHarness(t, on, testrefs.VendorFile(t), testrefs.OwnerFullFile(t))
	a, err := h.send(t, on.raw)
	if err != nil {
		t.Fatalf("CC-on capture refused offline: %v", err)
	}
	if a.SpiffeId != on.agentID {
		t.Errorf("agent ID %s, live server gave %s", a.SpiffeId, on.agentID)
	}
	mustHave(t, a, "gpu:coverage:full", "gpu:endorsers:owner", "gpu:count:1")

	dt := cs["maxq-devtools-01"]
	if !strings.Contains(dt.refusal, "measurement mismatch in blocks [13 16 49 50 54]") {
		t.Fatalf("recorded live refusal %q", dt.refusal)
	}
	h = ccHarness(t, dt, testrefs.VendorFile(t), testrefs.OwnerFullFile(t))
	_, err = h.send(t, dt.raw)
	denied(t, err, "devtools-mode GPU", dt.refusal)
}

// TestCCModeDevtoolsEvidenceIsGenuine: the devtools capture passes every check except the appraisal. Its GPU report
// is signed by the same card, chains to NVIDIA's root and answers this challenge; its SNP report verifies and binds
// it; every identity fact the plugin derives is the CC-on capture's. Only the measurements differ.
func TestCCModeDevtoolsEvidenceIsGenuine(t *testing.T) {
	cs := ccCaptures(t)
	facts := map[string]*nvgpu.Result{}
	for _, n := range []string{"maxq-on-01", "maxq-devtools-01"} {
		c := cs[n]
		v, err := nvgpu.NewVerifier()
		if err != nil {
			t.Fatal(err)
		}
		v.Clock = func() time.Time { return c.at }
		if len(c.ev.GPUs) != 1 {
			t.Fatalf("%s: %d GPUs", n, len(c.ev.GPUs))
		}
		r, err := v.Verify(c.ev.GPUs[0], evidence.GPUNonce(e2eTrustDomain, c.challenge))
		if err != nil {
			t.Fatalf("%s: GPU evidence: %v", n, err)
		}
		facts[n] = r
		sv, err := snp.NewCertVerifierFromFiles(fixtures.Path(t, "snp", "vcek.pem"), fixtures.Path(t, "snp", "ask.pem"),
			fixtures.Path(t, "snp", "ark.pem"), spb.SevProduct_SEV_PRODUCT_GENOA)
		if err != nil {
			t.Fatal(err)
		}
		sv.Clock = func() time.Time { return c.at }
		sr, err := sv.Verify(c.ev.SNPReport, evidence.SNPReportData(e2eTrustDomain, c.challenge, c.ev.GPUs))
		if err != nil {
			t.Fatalf("%s: SNP evidence: %v", n, err)
		}
		if !strings.Contains(ccPins(t), sr.Measurement) {
			t.Errorf("%s: measurement %s is not the measured-boot image's", n, sr.Measurement)
		}
	}
	on, dt := facts["maxq-on-01"], facts["maxq-devtools-01"]
	// the verified chain is the same card's under the same NVIDIA CAs: equal from the device identity certificate up
	// (the leaf is issued by the card at each boot)
	if len(on.Chain) != len(dt.Chain) || len(on.Chain) < 3 {
		t.Fatalf("chains of %d and %d certificates", len(on.Chain), len(dt.Chain))
	}
	for i := 1; i < len(on.Chain); i++ {
		if !on.Chain[i].Equal(dt.Chain[i]) {
			t.Errorf("chain certificate %d differs between the two modes", i)
		}
	}
	strip := func(r *nvgpu.Result) nvgpu.Result { c := *r; c.Measurements, c.Chain = nil, nil; return c }
	if !reflect.DeepEqual(strip(on), strip(dt)) {
		t.Errorf("signed identity facts differ:\n on       %+v\n devtools %+v", strip(on), strip(dt))
	}
	var diff []int
	for idx := range on.Measurements {
		if on.Measurements[idx] != dt.Measurements[idx] {
			diff = append(diff, idx)
		}
	}
	slices.Sort(diff)
	if len(on.Measurements) != len(dt.Measurements) || !slices.Equal(diff, devtoolsBlocks) {
		t.Errorf("blocks that differ: %v (of %d / %d), want %v", diff, len(on.Measurements), len(dt.Measurements), devtoolsBlocks)
	}
}

// TestCCModeDevtoolsOwnerEnrolment: an owner who enrols the card while it is in devtools mode (owner values are trust
// on first use) still does not get it accepted, because driver values come from the vendor only: blocks 49, 50 and 54
// keep it out. With vendor driver values that also listed the devtools digests, it would pass: the refusal is a
// property of the reference values, not a CC-mode check.
func TestCCModeDevtoolsOwnerEnrolment(t *testing.T) {
	cs := ccCaptures(t)
	dt := cs["maxq-devtools-01"]
	v, err := nvgpu.NewVerifier()
	if err != nil {
		t.Fatal(err)
	}
	v.Clock = func() time.Time { return dt.at }
	r, err := v.Verify(dt.ev.GPUs[0], evidence.GPUNonce(e2eTrustDomain, dt.challenge))
	if err != nil {
		t.Fatal(err)
	}
	// the full owner enrolment's blocks, with the devtools capture's digests
	enrolled := refvals.Store{}
	for id, val := range testrefs.OwnerFull(t) {
		nv := refvals.Value{}
		for idx := range val {
			nv[idx] = []string{r.Measurements[idx]}
		}
		enrolled[id] = nv
	}
	h := ccHarness(t, dt, testrefs.VendorFile(t), testrefs.Write(t, enrolled))
	_, err = h.send(t, dt.raw)
	denied(t, err, "devtools card with a devtools-mode owner enrolment", "measurement mismatch in blocks [49 50 54]")

	// vendor driver values that admit the devtools digests too: then nothing refuses it
	vendor := testrefs.Vendor(t)
	drv := vendor[refvals.VendorPrefix+r.DriverRimID]
	for _, idx := range []int{49, 50, 54} {
		drv[idx] = append(drv[idx], r.Measurements[idx])
	}
	h = ccHarness(t, dt, testrefs.Write(t, vendor), testrefs.Write(t, enrolled))
	a, err := h.send(t, dt.raw)
	if err != nil {
		t.Fatalf("with reference values that admit devtools, still refused: %v", err)
	}
	mustHave(t, a, "gpu:coverage:full", "gpu:endorsers:owner")
}
