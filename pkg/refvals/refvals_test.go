package refvals_test

import (
	"strings"
	"testing"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/testrefs"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/refvals"
)

// Vendor values are SYNTHETIC (internal/testrefs: built from our own capture); the owner enrolment is our own
// measurement of our Max-Q. No NVIDIA RIM content is used offline; see rim_live_test.go for the real RIMs.

func store(t *testing.T, owner bool) refvals.Store {
	t.Helper()
	s := testrefs.Vendor(t)
	if owner {
		o, err := refvals.Load(fixtures.Refvals(t, testrefs.Owner)...)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range o {
			s[k] = v
		}
	}
	return s
}

func TestServerEditionVendor(t *testing.T) {
	r := testrefs.Facts(t, "se-c01")
	s := store(t, false)
	a := s.Appraise(r.Measurements, r.VbiosRimID, r.DriverRimID)
	nd := len(s[refvals.VendorPrefix+r.DriverRimID])
	if !a.Pass || a.Endorser != "vendor" || a.VbiosMatched != 19 || a.VbiosTotal != 19 || a.DriverMatched != nd || nd == 0 {
		t.Fatalf("got %+v", a)
	}
}

func TestMaxQOwner(t *testing.T) {
	r := testrefs.Facts(t, "maxq-c01")
	a := store(t, true).Appraise(r.Measurements, r.VbiosRimID, r.DriverRimID)
	if !a.Pass || a.Endorser != "owner" || a.VbiosMatched != 19 || a.DriverMatched != a.DriverTotal {
		t.Fatalf("got %+v", a)
	}
	if len(a.Uncovered) != 2 || a.Uncovered[0] != 16 || a.Uncovered[1] != 44 {
		t.Errorf("uncovered = %v, want [16 44] (the Max-Q's non-zero blocks the SE does not have)", a.Uncovered)
	}
}

func TestMaxQVendorOnlyFails(t *testing.T) {
	r := testrefs.Facts(t, "maxq-c01")
	a := store(t, false).Appraise(r.Measurements, r.VbiosRimID, r.DriverRimID)
	if a.Pass || a.Endorser != "none" || !strings.Contains(a.Reason, "no usable VBIOS reference value") {
		t.Fatalf("Max-Q passed without an owner enrolment: %+v", a)
	}
}

func TestTamperedOwnerValueFails(t *testing.T) {
	r := testrefs.Facts(t, "maxq-c01")
	s := store(t, true)
	v := s[refvals.OwnerPrefix+r.VbiosRimID]
	d := []byte(v[2][0]) // block 2, as the lab's tampered enrolment (one hex digit off)
	if d[0] == '0' {
		d[0] = '1'
	} else {
		d[0] = '0'
	}
	v[2] = []string{string(d)}
	a := s.Appraise(r.Measurements, r.VbiosRimID, r.DriverRimID)
	if a.Pass || len(a.Mismatched) != 1 || a.Mismatched[0] != 2 {
		t.Fatalf("want a mismatch in block 2 only, got %+v", a)
	}
}

func TestMissingDriverValueFails(t *testing.T) {
	r := testrefs.Facts(t, "se-c01")
	s := store(t, false)
	delete(s, refvals.VendorPrefix+r.DriverRimID)
	if a := s.Appraise(r.Measurements, r.VbiosRimID, r.DriverRimID); a.Pass || !strings.Contains(a.Reason, "driver") {
		t.Fatalf("passed without a driver value: %+v", a)
	}
}

func TestOwnerDriverValueNeverCounts(t *testing.T) {
	r := testrefs.Facts(t, "se-c01")
	s := store(t, false)
	s[refvals.OwnerPrefix+r.DriverRimID] = s[refvals.VendorPrefix+r.DriverRimID]
	delete(s, refvals.VendorPrefix+r.DriverRimID)
	if a := s.Appraise(r.Measurements, r.VbiosRimID, r.DriverRimID); a.Pass {
		t.Fatalf("an owner driver value was used: %+v", a)
	}
}

func TestEmptyValueNeverCounts(t *testing.T) {
	r := testrefs.Facts(t, "maxq-c01")
	s := store(t, false)
	s[refvals.OwnerPrefix+r.VbiosRimID] = refvals.Value{}
	if a := s.Appraise(r.Measurements, r.VbiosRimID, r.DriverRimID); a.Pass {
		t.Fatal("an empty owner value made the Max-Q pass")
	}
	s[refvals.OwnerPrefix+r.VbiosRimID] = refvals.Value{2: nil}
	if a := s.Appraise(r.Measurements, r.VbiosRimID, r.DriverRimID); a.Pass {
		t.Fatal("an owner value with an empty block made the Max-Q pass")
	}
}

func TestVendorAlwaysWins(t *testing.T) {
	r := testrefs.Facts(t, "se-c01")
	s := store(t, false)
	// a (wrong) owner entry under the Server Edition's id must not displace the vendor value
	bogus := refvals.Value{}
	for idx := range s[refvals.VendorPrefix+r.VbiosRimID] {
		bogus[idx] = []string{strings.Repeat("0", 96)}
	}
	s[refvals.OwnerPrefix+r.VbiosRimID] = bogus
	a := s.Appraise(r.Measurements, r.VbiosRimID, r.DriverRimID)
	if !a.Pass || a.Endorser != "vendor" {
		t.Fatalf("owner entry displaced the vendor value: %+v", a)
	}
}

func TestVendorMismatchNotRescuedByOwner(t *testing.T) {
	r := testrefs.Facts(t, "se-c01")
	s := store(t, false)
	id := refvals.VendorPrefix + r.VbiosRimID
	s[id][7] = []string{strings.Repeat("a", 96)}
	good := refvals.Value{}
	for idx := range s[id] {
		good[idx] = []string{r.Measurements[idx]}
	}
	s[refvals.OwnerPrefix+r.VbiosRimID] = good
	if a := s.Appraise(r.Measurements, r.VbiosRimID, r.DriverRimID); a.Pass || a.Endorser != "vendor" {
		t.Fatalf("a correct owner value rescued a vendor mismatch: %+v", a)
	}
}

func TestParseRejects(t *testing.T) {
	d96 := strings.Repeat("ab", 48)
	for name, tc := range map[string]struct{ doc, want string }{
		"not json":        {`{`, "unexpected end"},
		"no namespace":    {`{"NV_GPU_X": {"1": ["` + d96 + `"]}}`, "want nvidia/rim/"},
		"empty id":        {`{"nvidia/rim/": {"1": ["` + d96 + `"]}}`, "want nvidia/rim/"},
		"block 0":         {`{"nvidia/rim/X": {"0": ["` + d96 + `"]}}`, "not an SPDM measurement index"},
		"block 255":       {`{"nvidia/rim/X": {"255": ["` + d96 + `"]}}`, "not an SPDM measurement index"},
		"block +1":        {`{"nvidia/rim/X": {"+1": ["` + d96 + `"]}}`, "not an SPDM measurement index"},
		"block 01":        {`{"nvidia/rim/X": {"01": ["` + d96 + `"]}}`, "not an SPDM measurement index"},
		"short digest":    {`{"nvidia/rim/X": {"1": ["abcd"]}}`, "not a SHA-256/384/512"},
		"non-hex digest":  {`{"nvidia/rim/X": {"1": ["` + strings.Repeat("zz", 48) + `"]}}`, "not a SHA-256/384/512"},
		"wrong structure": {`{"nvidia/rim/X": ["` + d96 + `"]}`, "cannot unmarshal"},
	} {
		if _, err := refvals.Parse([]byte(tc.doc)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want %q", name, err, tc.want)
		}
	}
	s, err := refvals.Parse([]byte(`{"owner/nvidia/rim/X": {"3": ["` + strings.ToUpper(d96) + `"]}}`))
	if err != nil || s["owner/nvidia/rim/X"][3][0] != d96 {
		t.Fatalf("valid document: %v %v", s, err)
	}
}

func TestLoadRefusesDuplicateIDs(t *testing.T) {
	p := fixtures.Refvals(t, testrefs.Owner)[0]
	if _, err := refvals.Load(p, p); err == nil || !strings.Contains(err.Error(), "defined twice") {
		t.Fatalf("got %v", err)
	}
}
