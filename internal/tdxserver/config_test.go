package tdxserver

import (
	"context"
	"strings"
	"testing"

	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/tdxtest"
)

func TestConfiguration(t *testing.T) {
	w := newWorld(t)
	h := serve(t, w.plugin(t, nil), w.pki)
	refs := refsHCL(t)
	col := `intel_collateral = ["unused"]` + "\n"
	mrtd := allowMRTD(t)
	zero := strings.Repeat("0", 96)
	td := &configv1.CoreConfiguration{TrustDomain: "example.org"}
	for _, tc := range []struct {
		name, hcl string
		core      *configv1.CoreConfiguration
		err       string // empty: valid
		note      string // a Validate note that must be present
	}{
		{name: "minimal", hcl: refs + col + mrtd, note: "allowed_rtmr1 and allowed_rtmr2 are not both set"},
		{name: "no trust domain", hcl: refs + col + mrtd, core: &configv1.CoreConfiguration{}, err: "trust domain"},
		{name: "unknown key", hcl: refs + col + mrtd + "allowed_measurements = []", err: "allowed_measurements"},
		{name: "SNP key", hcl: refs + col + mrtd + `vcek_path = "x"`, err: "vcek_path"},
		{name: "no refs", hcl: col + mrtd, err: "reference_values required"},
		{name: "no collateral", hcl: refs + mrtd, err: "intel_collateral required"},
		{name: "no MRTD policy", hcl: refs + col, err: "allowed_mrtds is required"},
		{name: "empty MRTD list", hcl: refs + col + "allowed_mrtds = []", err: "present but empty"},
		{name: "both MRTD policies", hcl: refs + col + mrtd + "allow_any_mrtd = true", err: "not both"},
		{name: "any MRTD", hcl: refs + col + "allow_any_mrtd = true", note: "allow_any_mrtd = true"},
		{name: "short MRTD", hcl: refs + col + `allowed_mrtds = ["abcd"]`, err: "not 48 bytes"},
		{name: "zero MRTD", hcl: refs + col + `allowed_mrtds = ["` + zero + `"]`, err: "all-zero"},
		{name: "zero RTMR allowed", hcl: refs + col + mrtd + `allowed_rtmr3 = ["` + zero + `"]`},
		{name: "RTMR1+2 pinned", hcl: refs + col + mrtd + `allowed_rtmr1 = ["` + strings.Repeat("11", 48) + `"]` + "\n" +
			`allowed_rtmr2 = ["` + strings.Repeat("22", 48) + `"]`},
		{name: "empty RTMR list", hcl: refs + col + mrtd + "allowed_rtmr1 = []", err: "allowed_rtmr1 is present but empty"},
		{name: "zero owner", hcl: refs + col + mrtd + `allowed_mr_owners = ["` + zero + `"]`, err: "all-zero"},
		{name: "bad config id", hcl: refs + col + mrtd + `allowed_mr_config_ids = ["zz"]`, err: "allowed_mr_config_ids"},
		{name: "OutOfDate", hcl: refs + col + mrtd + `allowed_tcb_statuses = ["UpToDate", "OutOfDate"]`, note: "[OutOfDate] besides UpToDate"},
		{name: "Revoked", hcl: refs + col + mrtd + `allowed_tcb_statuses = ["UpToDate", "Revoked"]`, err: "Revoked can never"},
		{name: "unknown status", hcl: refs + col + mrtd + `allowed_tcb_statuses = ["UpToDate", "Fine"]`, err: "unknown status"},
		{name: "no UpToDate", hcl: refs + col + mrtd + `allowed_tcb_statuses = ["OutOfDate"]`, err: "must include UpToDate"},
		{name: "empty statuses", hcl: refs + col + mrtd + "allowed_tcb_statuses = []", err: "present but empty"},
		{name: "min_gpus", hcl: refs + col + mrtd + "min_gpus = 17", err: "min_gpus"},
		{name: "uncovered_blocks", hcl: refs + col + mrtd + `uncovered_blocks = "allow"`, err: "uncovered_blocks"},
		{name: "missing refs file", hcl: `reference_values = ["/nonexistent.json"]` + "\n" + col + mrtd, err: "reference_values"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			core := tc.core
			if core == nil {
				core = td
			}
			v, err := h.config.Validate(context.Background(), &configv1.ValidateRequest{CoreConfiguration: core, HclConfiguration: tc.hcl})
			if err != nil {
				t.Fatalf("Validate RPC error: %v", err)
			}
			_, cerr := h.config.Configure(context.Background(), &configv1.ConfigureRequest{CoreConfiguration: core, HclConfiguration: tc.hcl})
			if tc.err == "" {
				if !v.Valid || cerr != nil {
					t.Fatalf("valid config refused: %v %v", v.Notes, cerr)
				}
				if tc.note != "" && !strings.Contains(strings.Join(v.Notes, "\n"), tc.note) {
					t.Fatalf("notes %v lack %q", v.Notes, tc.note)
				}
				return
			}
			if v.Valid || !strings.Contains(strings.Join(v.Notes, "\n"), tc.err) {
				t.Fatalf("Validate: %v %v (want %q)", v.Valid, v.Notes, tc.err)
			}
			if status.Code(cerr) != codes.InvalidArgument || !strings.Contains(cerr.Error(), tc.err) {
				t.Fatalf("Configure: %v (want %q)", cerr, tc.err)
			}
		})
	}
}

// TestProductionCollateral: the production loader with the pinned Intel root. go-tdx-guest's Intel-signed sample
// collateral (go-tdx-guest testdata, 2023) loads, and the server says it is no longer current; synthetic collateral
// (not signed under Intel's root) and a missing file are refused at configuration time.
func TestProductionCollateral(t *testing.T) {
	p := New()
	h := serve(t, p, nil)
	refs := refsHCL(t)
	mrtd := allowMRTD(t)
	core := &configv1.CoreConfiguration{TrustDomain: "example.org"}
	validate := func(files ...string) *configv1.ValidateResponse {
		t.Helper()
		hcl := refs + mrtd + `intel_collateral = ["` + strings.Join(files, `", "`) + `"]`
		v, err := h.config.Validate(context.Background(), &configv1.ValidateRequest{CoreConfiguration: core, HclConfiguration: hcl})
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	intel := tdxtest.WriteBundle(t, tdxtest.IntelSample(t))
	v := validate(intel)
	if !v.Valid || !strings.Contains(strings.Join(v.Notes, "\n"), "Intel collateral is not current") {
		t.Fatalf("Intel sample collateral: %v %v", v.Valid, v.Notes)
	}
	w := newWorld(t)
	synthetic := tdxtest.WriteBundle(t, w.pki.Bundle(t, w.col))
	if v := validate(synthetic); v.Valid || !strings.Contains(strings.Join(v.Notes, "\n"), "intel_collateral") {
		t.Fatalf("synthetic collateral under the Intel root: %v %v", v.Valid, v.Notes)
	}
	if v := validate(intel, intel); v.Valid {
		t.Fatalf("same FMSPC twice: %v", v.Notes)
	}
	if v := validate("/nonexistent/collateral.json"); v.Valid {
		t.Fatalf("missing file: %v", v.Notes)
	}
}
