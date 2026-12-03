package main

import (
	"bytes"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/testrefs"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/refvals"
)

// Real captures, SYNTHETIC vendor values (internal/testrefs; no NVIDIA RIM content).

func runEnroll(t *testing.T, args ...string) (refvals.Value, string) {
	t.Helper()
	var stderr bytes.Buffer
	r, err := enroll(args, &stderr)
	if err != nil {
		t.Fatalf("enroll %v: %v\n%s", args, err, stderr.String())
	}
	if len(r.Values) != 1 {
		t.Fatalf("%d values", len(r.Values))
	}
	for id, v := range r.Values {
		if !strings.HasPrefix(id, refvals.OwnerPrefix) {
			t.Fatalf("id %s", id)
		}
		return v, stderr.String()
	}
	return nil, ""
}

func blocksOf(v refvals.Value) []int {
	var out []int
	for b := range v {
		out = append(out, b)
	}
	sort.Ints(out)
	return out
}

func mustContain(t *testing.T, out string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("output lacks %q:\n%s", w, out)
		}
	}
}

// TestEnrollH100Block10: the lab case. NVIDIA's values (here synthetic, block 10 left out as in NVIDIA's) cover
// every non-zero block but 10; `enroll -blocks 10 -rv` must enrol block 10 only and say what each owner_values mode
// decides. It used to ignore NVIDIA's VBIOS value, enrol every VBIOS block too and call them uncovered.
func TestEnrollH100Block10(t *testing.T) {
	rv := testrefs.WriteNamed(t, testrefs.HopperWithout(t, testrefs.H100Block10), "vendor.json")
	v, out := runEnroll(t, "-blocks", "10", "-rv", rv, fixtures.Path(t, "gpu", testrefs.H100A580))
	if got := blocksOf(v); !slices.Equal(got, []int{10}) {
		t.Fatalf("enrolled %v, want [10]\n%s", got, out)
	}
	mustContain(t, out, "enrolled 1 blocks [10]", "owner value: [10] (overlapping NVIDIA's VBIOS value: []; NVIDIA's driver value: [])",
		`owner_values = "fallback": the owner value is not used (NVIDIA's VBIOS value is); uncovered blocks [10]`,
		`owner_values = "supplement": the owner value is checked on top of NVIDIA's; passes, gpu:coverage:supplemented`)
	if strings.Contains(out, "also enrolled") || strings.Contains(out, "warning") {
		t.Errorf("nothing else to enrol or warn about:\n%s", out)
	}
	// with -blocks naming nothing useful, the uncovered block is still found and enrolled (and only it)
	v, out = runEnroll(t, "-blocks", "2", "-rv", rv, fixtures.Path(t, "gpu", testrefs.H100A580))
	if got := blocksOf(v); !slices.Equal(got, []int{2, 10}) {
		t.Fatalf("enrolled %v, want [2 10]\n%s", got, out)
	}
	mustContain(t, out, "also enrolled non-zero blocks [10]", "owner value: [2 10] (overlapping NVIDIA's VBIOS value: [2];")
}

// TestEnrollWarnsAboutDriverBlocks: -blocks that NVIDIA's driver value covers follow the driver; enroll warns.
func TestEnrollWarnsAboutDriverBlocks(t *testing.T) {
	s := testrefs.HopperWithout(t, testrefs.H100Block10)
	g := testrefs.Facts(t, testrefs.H100A580)
	var drv int
	for b := range s[refvals.VendorPrefix+g.DriverRimID] {
		if drv == 0 || b < drv {
			drv = b
		}
	}
	rv := testrefs.WriteNamed(t, s, "vendor.json")
	_, out := runEnroll(t, "-blocks", "10,"+itoa(drv), "-rv", rv, fixtures.Path(t, "gpu", testrefs.H100A580))
	mustContain(t, out, "warning: owner blocks ["+itoa(drv)+"] are also in NVIDIA's driver value "+g.DriverRimID,
		"the next driver update changes them")
}

// TestEnrollMaxQ: no NVIDIA VBIOS value (the Max-Q): the owner value is the VBIOS value; enroll adds the blocks the
// driver value does not cover (16 and 44) and the result passes in either mode with full coverage.
func TestEnrollMaxQ(t *testing.T) {
	vendor := testrefs.Vendor(t)
	rv := testrefs.WriteNamed(t, vendor, "vendor.json")
	blocks := testrefs.VBIOSBlocks(t)
	var list []string
	for _, b := range blocks {
		list = append(list, itoa(b))
	}
	v, out := runEnroll(t, "-blocks", strings.Join(list, ","), "-rv", rv, fixtures.Path(t, "gpu", "maxq-c01"))
	if got := blocksOf(v); len(got) != len(blocks)+2 || !slices.Contains(got, 16) || !slices.Contains(got, 44) {
		t.Fatalf("enrolled %v\n%s", got, out)
	}
	mustContain(t, out, "also enrolled non-zero blocks [16 44]", "none in -rv, so the owner value is the VBIOS value",
		"either owner_values: the owner value is the VBIOS value; passes, gpu:coverage:full")
	// and it equals the full owner enrolment the server tests use
	if want := testrefs.OwnerFull(t); len(want) != 1 {
		t.Fatal(want)
	} else {
		for _, w := range want {
			if !slices.Equal(blocksOf(w), blocksOf(v)) {
				t.Errorf("enrolled %v, OwnerFull %v", blocksOf(v), blocksOf(w))
			}
		}
	}
}

// TestEnrollWithoutRV: without -rv the coverage cannot be checked; enroll says so and enrols -blocks only.
func TestEnrollWithoutRV(t *testing.T) {
	v, out := runEnroll(t, "-blocks", "10", fixtures.Path(t, "gpu", testrefs.H100A580))
	if got := blocksOf(v); !slices.Equal(got, []int{10}) {
		t.Fatalf("enrolled %v", got)
	}
	mustContain(t, out, "warning: without -rv the coverage cannot be checked")
}

// TestEnrollRefuses: bad input is an error, never an owner value.
func TestEnrollRefuses(t *testing.T) {
	cap := fixtures.Path(t, "gpu", testrefs.H100A580)
	noDriver := testrefs.WriteNamed(t, refvals.Store{refvals.VendorPrefix + "X": {1: {strings.Repeat("ab", 48)}}}, "x.json")
	for name, args := range map[string][]string{
		"no -blocks":        {cap},
		"block not present": {"-blocks", "999", cap},
		"bad block":         {"-blocks", "x", cap},
		"no driver value":   {"-blocks", "10", "-rv", noDriver, cap},
		"two captures":      {"-blocks", "10", cap, cap},
		"not a capture":     {"-blocks", "10", t.TempDir()},
	} {
		if _, err := enroll(args, &bytes.Buffer{}); err == nil {
			t.Errorf("%s: enrolled", name)
		}
	}
}

func itoa(i int) string { return strconv.Itoa(i) }
