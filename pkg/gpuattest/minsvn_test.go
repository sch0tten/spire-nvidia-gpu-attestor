package gpuattest

// Min-SVN records end to end: SYNTHETIC RIM documents (internal/testrefs.RIMDoc: our XML, the capture's own digests,
// made-up floors; no NVIDIA RIM content) converted by refvals.ConvertRIM, appraised against the real G4 capture
// (legacy opaque data, no field 37) and against NVDAOD reports signed by the synthetic device PKI.

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/bttest"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/testrefs"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/refvals"
)

const (
	g4VbiosRim  = "NV_GPU_VBIOS_G153_0210_895_9802C40002"
	g4DriverRim = "NV_GPU_CC_DRIVER_GB202_595.91.07"
	fspName     = "FSP_UCODE_MIN_SVN" // the record name NVIDIA's SDK tests use for field 37
)

func fsp(floor, include string) []string {
	return []string{testrefs.MinSVNResource(37, fspName, floor, include)}
}

// g4Appraiser trusts the real NVIDIA root, with the clock at the capture's time, and the given reference values; it
// returns the capture's evidence and nonce.
func g4Appraiser(t *testing.T, refs refvals.Refs, name string) (*Appraiser, nvgpu.Evidence, []byte) {
	t.Helper()
	a, err := NewRefs(refs)
	if err != nil {
		t.Fatal(err)
	}
	at := fixtures.GroupOf(t, "gpu/"+name).Time(t)
	a.Verifier.Clock = func() time.Time { return at }
	ev, n := capture(t, name)
	return a, ev, n
}

// TestG4_MinSVNRefusesTheLegacyReport: the real G4 capture (both phases) passes under synthetic values made like
// NVIDIA's (same ids, the capture's digests) without a min-SVN record, and is refused once the VBIOS RIM has a min-SVN
// record for field 37, as NVIDIA's VBIOS RIM for this VBIOS has: the report is in the legacy layout and has no field
// 37. The reason says so. The same record in the driver RIM is refused the same way.
func TestG4_MinSVNRefusesTheLegacyReport(t *testing.T) {
	for _, name := range []string{testrefs.G4Capture, testrefs.G4ReadyCapture} {
		t.Run(name, func(t *testing.T) {
			appraise := func(refs refvals.Refs) (*Result, error) {
				a, ev, n := g4Appraiser(t, refs, name)
				return a.Appraise([]nvgpu.Evidence{ev}, func(int) []byte { return n })
			}
			r, err := appraise(testrefs.G4Refs(t, nil, nil))
			if err != nil {
				t.Fatalf("without a min-SVN record: %v", err)
			}
			for _, s := range []string{"gpu:endorsers:vendor", "gpu:coverage:full", "gpu:vbios_rim:" + g4VbiosRim, "gpu:driver_rim:" + g4DriverRim} {
				if !slices.Contains(r.Selectors, s) {
					t.Errorf("selector %s missing from %v", s, r.Selectors)
				}
			}
			if len(r.GPUs[0].Appraisal.MinSVN) != 0 || slices.ContainsFunc(r.Selectors, func(s string) bool { return strings.HasPrefix(s, "gpu:svn:") }) {
				t.Errorf("min-SVN results without records: %+v %v", r.GPUs[0].Appraisal.MinSVN, r.Selectors)
			}
			want := "GPU 0 (" + g4VbiosRim + "): min-SVN " + fspName + " (opaque field 37, from nvidia/rim/" + g4VbiosRim +
				") requires SVN >= 5: the report has no field 37 because it uses the legacy opaque-data layout (no NVDAOD " +
				"header, no value types), which cannot carry a min-SVN field: NVIDIA's RIM requires the field, and driver " +
				"595.91.07 does not emit it"
			for _, floor := range []string{"5", "0"} { // a floor of 0 is no exception: the field must exist
				if _, err := appraise(testrefs.G4Refs(t, fsp(floor, "True"), nil)); err == nil ||
					!strings.Contains(err.Error(), strings.Replace(want, ">= 5", ">= "+floor, 1)) {
					t.Errorf("VBIOS record, floor %s: %v", floor, err)
				}
			}
			if _, err := appraise(testrefs.G4Refs(t, nil, fsp("5", ""))); err == nil || !strings.Contains(err.Error(), "from nvidia/rim/"+g4DriverRim) {
				t.Errorf("driver record: %v", err)
			}
			// inactive records do not count (as in the SDK)
			inactive := strings.Replace(fsp("5", "True")[0], `active="True"`, `active="False"`, 1)
			if _, err := appraise(testrefs.G4Refs(t, []string{inactive}, nil)); err != nil {
				t.Errorf("inactive record: %v", err)
			}
		})
	}
}

// INFO (by design, DESIGN §4 and §13): an owner value for the same VBIOS does not rescue the card while a usable vendor
// value exists, since the vendor value always wins (an owner supplement can only add constraints). An operator who wants to accept this card must leave NVIDIA's VBIOS
// value out and enrol the card as owner: then it attests as gpu:endorser:owner, which is the operator's decision.
func TestG4_INFO_OwnerValueDoesNotOverrideVendorMinSVN(t *testing.T) {
	refs := testrefs.G4Refs(t, fsp("5", "True"), nil)
	owner := refvals.OwnerPrefix + g4VbiosRim
	refs.Values[owner] = refs.Values[refvals.VendorPrefix+g4VbiosRim]
	a, ev, n := g4Appraiser(t, refs, testrefs.G4Capture)
	if _, err := a.Appraise([]nvgpu.Evidence{ev}, func(int) []byte { return n }); err == nil || !strings.Contains(err.Error(), "no field 37") {
		t.Fatalf("owner value next to the vendor value: %v", err)
	}
	delete(refs.Values, refvals.VendorPrefix+g4VbiosRim)
	delete(refs.MinSVN, refvals.VendorPrefix+g4VbiosRim)
	a, ev, n = g4Appraiser(t, refs, testrefs.G4Capture)
	r, err := a.Appraise([]nvgpu.Evidence{ev}, func(int) []byte { return n })
	if err != nil || !slices.Contains(r.Selectors, "gpu:endorsers:owner") {
		t.Fatalf("owner value only: %v %v", r, err)
	}
}

// nvdaodG4 re-signs the G4 capture with a synthetic device in the NVDAOD layout, with field 37 set by edit.
func nvdaodG4(t *testing.T, d *bttest.Device, edit func(r *bttest.Report)) nvgpu.Evidence {
	t.Helper()
	return clone(t, d, testrefs.G4Capture, func(r *bttest.Report) {
		r.ToNVDAOD(1, 0)
		if edit != nil {
			edit(r)
		}
	})
}

func setSVN(vt uint16, v []byte) func(r *bttest.Report) {
	return func(r *bttest.Report) { r.SetTyped(37, vt, v) }
}

// TestMinSVN_SignedNVDAOD: validly signed NVDAOD reports against a min-SVN record for field 37 with floor 5: the value
// at the floor and above passes and, with includeInResult, gives gpu:svn:<name>:<value>; below the floor, a wrong
// value type, a size other than 2 and a missing field are refused with a reason naming the record, the floor and
// what the report has.
func TestMinSVN_SignedNVDAOD(t *testing.T) {
	_, ca := synthetic(t)
	d := ca.NewDevice(t, "BTSVN")
	appraiser := func(refs refvals.Refs) *Appraiser {
		return &Appraiser{Verifier: &nvgpu.Verifier{Roots: ca.Pool(), Clock: btClock}, Store: refs.Values, MinSVN: refs.MinSVN}
	}
	floor5 := appraiser(testrefs.G4Refs(t, fsp("5", "True"), nil))
	for name, tc := range map[string]struct {
		edit func(r *bttest.Report)
		want string // selector when it passes, refusal substring otherwise
		pass bool
	}{
		"at the floor":    {setSVN(0x87, bttest.SVN(5)), "gpu:svn:" + fspName + ":5", true},
		"above the floor": {setSVN(0x87, bttest.SVN(6)), "gpu:svn:" + fspName + ":6", true},
		"0x0105":          {setSVN(0x87, bttest.SVN(0x0105)), "gpu:svn:" + fspName + ":261", true},
		"below the floor": {setSVN(0x87, bttest.SVN(4)), "requires SVN >= 5: field 37 = 4, below the minimum 5", false},
		"zero":            {setSVN(0x87, bttest.SVN(0)), "field 37 = 0, below the minimum 5", false},
		"wrong value type": {setSVN(0x86, bttest.SVN(9)),
			"min-SVN " + fspName + " (opaque field 37, from nvidia/rim/" + g4VbiosRim + ") requires SVN >= 5: field 37 has value type 0x86, not 0x87", false},
		"value type 0":  {setSVN(0, bttest.SVN(9)), "field 37 has value type 0x0, not 0x87", false},
		"one byte":      {setSVN(0x87, []byte{9}), "field 37 is 1 bytes, not 2", false},
		"three bytes":   {setSVN(0x87, []byte{9, 0, 0}), "field 37 is 3 bytes, not 2", false},
		"missing":       {nil, "the report (NVDAOD 1.0) has no field 37", false},
		"other field":   {func(r *bttest.Report) { r.SetTyped(38, 0x87, bttest.SVN(9)) }, "the report (NVDAOD 1.0) has no field 37", false},
		"NVDAOD 2.3 ok": {func(r *bttest.Report) { r.ToNVDAOD(2, 3).SetTyped(37, 0x87, bttest.SVN(5)) }, "gpu:svn:" + fspName + ":5", true},
	} {
		r, err := floor5.Appraise([]nvgpu.Evidence{nvdaodG4(t, d, tc.edit)}, nonce)
		switch {
		case tc.pass && err != nil:
			t.Errorf("%s: %v", name, err)
		case tc.pass && !slices.Contains(r.Selectors, tc.want):
			t.Errorf("%s: selector %s missing from %v", name, tc.want, r.Selectors)
		case tc.pass && (len(r.GPUs[0].Appraisal.MinSVN) != 1 || !r.GPUs[0].Appraisal.MinSVN[0].Pass):
			t.Errorf("%s: checks %+v", name, r.GPUs[0].Appraisal.MinSVN)
		case !tc.pass && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: %v (want %q)", name, err, tc.want)
		}
	}
	// without includeInResult the floor holds and no selector is made
	r, err := appraiser(testrefs.G4Refs(t, fsp("5", "False"), nil)).Appraise([]nvgpu.Evidence{nvdaodG4(t, d, setSVN(0x87, bttest.SVN(7)))}, nonce)
	if err != nil || slices.ContainsFunc(r.Selectors, func(s string) bool { return strings.HasPrefix(s, "gpu:svn:") }) {
		t.Errorf("includeInResult False: %v %v", r, err)
	}
	if _, err := appraiser(testrefs.G4Refs(t, fsp("5", "False"), nil)).Appraise([]nvgpu.Evidence{nvdaodG4(t, d, setSVN(0x87, bttest.SVN(4)))}, nonce); err == nil {
		t.Error("includeInResult False: below the floor accepted")
	}
	// records in both RIMs: enforced together; the same field in both is refused whatever the report says
	both := appraiser(testrefs.G4Refs(t, fsp("5", "True"), []string{testrefs.MinSVNResource(38, "DRIVER_MIN_SVN", "2", "True")}))
	ev := nvdaodG4(t, d, func(r *bttest.Report) { r.SetTyped(37, 0x87, bttest.SVN(5)).SetTyped(38, 0x87, bttest.SVN(2)) })
	if r, err := both.Appraise([]nvgpu.Evidence{ev}, nonce); err != nil || !slices.Contains(r.Selectors, "gpu:svn:DRIVER_MIN_SVN:2") {
		t.Errorf("driver and VBIOS records: %v %v", r, err)
	}
	low := nvdaodG4(t, d, func(r *bttest.Report) { r.SetTyped(37, 0x87, bttest.SVN(5)).SetTyped(38, 0x87, bttest.SVN(1)) })
	if _, err := both.Appraise([]nvgpu.Evidence{low}, nonce); err == nil || !strings.Contains(err.Error(), "from nvidia/rim/"+g4DriverRim+") requires SVN >= 2: field 38 = 1") {
		t.Errorf("driver record below its floor: %v", err)
	}
	conflict := appraiser(testrefs.G4Refs(t, fsp("5", "True"), []string{testrefs.MinSVNResource(37, "OTHER", "1", "")}))
	if _, err := conflict.Appraise([]nvgpu.Evidence{ev}, nonce); err == nil || !strings.Contains(err.Error(), "min-SVN records conflict") {
		t.Errorf("conflict: %v", err)
	}
}

// INFO (as TestBT_INFO_SelectorsLosePerCardPairing): with two cards at different SVNs the node gets both gpu:svn
// selectors; an entry requiring one of them matches if any card has it. The floor itself is enforced per card.
func TestMinSVN_INFO_TwoCardsTwoSelectors(t *testing.T) {
	_, ca := synthetic(t)
	a := &Appraiser{Verifier: &nvgpu.Verifier{Roots: ca.Pool(), Clock: btClock}, MinGPUs: 2}
	refs := testrefs.G4Refs(t, fsp("5", "True"), nil)
	a.Store, a.MinSVN = refs.Values, refs.MinSVN
	evs := []nvgpu.Evidence{
		nvdaodG4(t, ca.NewDevice(t, "BTSVN1"), setSVN(0x87, bttest.SVN(5))),
		nvdaodG4(t, ca.NewDevice(t, "BTSVN2"), setSVN(0x87, bttest.SVN(7))),
	}
	r, err := a.Appraise(evs, nonce)
	if err != nil || !slices.Contains(r.Selectors, "gpu:svn:"+fspName+":5") || !slices.Contains(r.Selectors, "gpu:svn:"+fspName+":7") {
		t.Fatalf("%v %v", r, err)
	}
	evs[1] = nvdaodG4(t, ca.NewDevice(t, "BTSVN3"), setSVN(0x87, bttest.SVN(4)))
	if _, err := a.Appraise(evs, nonce); err == nil || !strings.Contains(err.Error(), "GPU 1") {
		t.Fatalf("one card below the floor: %v", err)
	}
}
