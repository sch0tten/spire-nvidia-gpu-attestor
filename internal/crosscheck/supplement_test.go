package crosscheck

import (
	"context"
	"slices"
	"strings"
	"testing"

	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/testrefs"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/refvals"
)

// TestOwnerValuesH100Block10 replays the live GCP recordings of the H100 in VM A (TDX quote + GPU, and GPU only)
// with SYNTHETIC vendor values that, like NVIDIA's real ones, leave block 10 uncovered, and an owner value of the
// card's block 10. Default (owner_values unset or "fallback"): refused for the uncovered block, as live. With
// owner_values = "supplement": attested, gpu:coverage:supplemented, gpu:owner_supplement:<VBIOS RIM id>, endorser
// vendor.
func TestOwnerValuesH100Block10(t *testing.T) {
	vendor := testrefs.WriteNamed(t, testrefs.HopperWithout(t, testrefs.H100Block10), "vendor-without-10.json")
	owner := testrefs.WriteNamed(t, testrefs.OwnerValue(t, testrefs.H100A580, testrefs.H100Block10), "owner-block-10.json")
	rim := testrefs.Facts(t, testrefs.H100A580).VbiosRimID
	for _, c := range []struct {
		dir   string
		srv   func() serverPlugin
		hcl   string
		hello []byte
	}{
		{"e2e-gcp/a580-tdx-01", newTDX, tdxHCL(t, vendor, owner), mustJSON(t, evidence.Hello{Version: evidence.Version})},
		{"e2e-gcp/a580-gpu-01", newGPU, gpuHCL(vendor, owner), mustJSON(t, evidence.GPUOnlyHello{Version: evidence.GPUOnlyVersion, TEE: evidence.TEENone})},
	} {
		r := record(t, c.dir)
		for _, mode := range []string{"", `owner_values = "fallback"` + "\n"} {
			t.Run(c.dir+" default "+mode, func(t *testing.T) {
				_, err := start(t, c.srv(), r.challenge, r.at, c.hcl+mode).attest(t, c.hello, func([]byte) []byte { return r.raw })
				if st := status.Convert(err); st.Code() != codes.PermissionDenied || !strings.Contains(st.Message(), "blocks [10] are covered by no reference value") {
					t.Fatalf("%v %q", st.Code(), st.Message())
				}
			})
		}
		t.Run(c.dir+" supplement", func(t *testing.T) {
			a, err := start(t, c.srv(), r.challenge, r.at, c.hcl+`owner_values = "supplement"`+"\n").attest(t, c.hello, func([]byte) []byte { return r.raw })
			if err != nil {
				t.Fatal(err)
			}
			for _, w := range []string{"gpu:coverage:supplemented", "gpu:owner_supplement:" + rim, "gpu:endorser:vendor", "gpu:endorsers:vendor"} {
				if !slices.Contains(a.SelectorValues, w) {
					t.Errorf("missing %s in %v", w, a.SelectorValues)
				}
			}
			if slices.Contains(a.SelectorValues, "gpu:coverage:full") {
				t.Errorf("coverage:full: %v", a.SelectorValues)
			}
		})
	}
}

// TestOwnerValuesSNP: the Server Edition's e2e-v2 recording (vendor-endorsed) with an owner value for one of its
// VBIOS blocks. With "supplement" a matching owner value is checked and shown (coverage stays full: the vendor
// values already cover everything) and a wrong one refuses the node; by default both are ignored, as before.
func TestOwnerValuesSNP(t *testing.T) {
	r := record(t, "e2e-v2/se-mb-02")
	se := testrefs.Facts(t, "se-c01")
	blk := testrefs.VBIOSBlocks(t)[0]
	good := testrefs.OwnerValue(t, "se-c01", blk)
	bad := testrefs.OwnerValue(t, "se-c01", blk)
	bad[refvals.OwnerPrefix+se.VbiosRimID][blk] = []string{strings.Repeat("ab", 48)}
	hello := mustJSON(t, evidence.Hello{Version: evidence.Version})
	for _, c := range []struct {
		name  string
		owner refvals.Store
		mode  string
		ok    bool
	}{
		{"matching owner value, default", good, "", true},
		{"wrong owner value, default", bad, "", true},
		{"matching owner value, supplement", good, "supplement", true},
		{"wrong owner value, supplement", bad, "supplement", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			hcl := snpHCL(t, testrefs.VendorFile(t), testrefs.WriteNamed(t, c.owner, "owner.json"))
			if c.mode != "" {
				hcl += `owner_values = "` + c.mode + `"` + "\n"
			}
			a, err := start(t, newSNP(), r.challenge, r.at, hcl).attest(t, hello, func([]byte) []byte { return r.raw })
			if !c.ok {
				if st := status.Convert(err); st.Code() != codes.PermissionDenied || !strings.Contains(st.Message(), "owner_values = supplement") {
					t.Fatalf("%v %q", st.Code(), st.Message())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			shown := slices.Contains(a.SelectorValues, "gpu:owner_supplement:"+se.VbiosRimID)
			if shown != (c.mode == "supplement") || !slices.Contains(a.SelectorValues, "gpu:coverage:full") {
				t.Errorf("%v", a.SelectorValues)
			}
		})
	}
}

// TestOwnerValuesConfig: every server takes owner_values "fallback" or "supplement" ("" is the default, as for
// uncovered_blocks) and refuses anything else.
func TestOwnerValuesConfig(t *testing.T) {
	refs := testrefs.VendorFile(t)
	for _, sv := range []struct {
		name string
		new  func() serverPlugin
		hcl  string
	}{
		{"nvidia_gpu_snp", newSNP, snpHCL(t, refs)},
		{"nvidia_gpu_tdx", newTDX, tdxHCL(t, refs)},
		{"nvidia_gpu", newGPU, gpuHCL(refs)},
	} {
		for v, ok := range map[string]bool{"fallback": true, "supplement": true, "replace": false, "Supplement": false, "": true} {
			t.Run(sv.name+" "+v, func(t *testing.T) {
				h := serve(t, sv.new())
				_, err := h.config.Configure(context.Background(), &configv1.ConfigureRequest{
					CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: td}, HclConfiguration: sv.hcl + `owner_values = "` + v + `"` + "\n"})
				if ok != (err == nil) || (!ok && !strings.Contains(err.Error(), `want "fallback" (default) or "supplement"`)) {
					t.Fatalf("owner_values = %q: %v", v, err)
				}
			})
		}
	}
}
