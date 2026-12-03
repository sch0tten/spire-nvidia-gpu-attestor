package gpuserver

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/testrefs"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
)

// g4Start serves the GPU-only plugin for the real G4 capture (GCP g4-standard-48, RTX PRO 6000 Blackwell Server
// Edition, driver 595.91.07): its recorder challenge, its capture time, trust domain example.org, and the given
// reference-value file (loaded by the production Configure, min-SVN records included).
func g4Start(t *testing.T, name, refs string) (*harness, nvgpu.Evidence) {
	t.Helper()
	ch, err := hex.DecodeString(strings.TrimSpace(string(fixtures.Read(t, "gpu", name, "challenge.hex"))))
	if err != nil {
		t.Fatal(err)
	}
	at := fixtures.GroupOf(t, "gpu/"+name).Time(t)
	p := New()
	p.challenge = func() ([]byte, error) { return bytes.Clone(ch), nil }
	p.now = func() time.Time { return at }
	h := serve(t, p)
	if err := h.configure(t, td, `reference_values = ["`+refs+`"]`+"\ndetailed_refusals = true\n"); err != nil {
		t.Fatal(err)
	}
	rep, chain, _ := fixtures.GPU(t, name)
	return h, nvgpu.Evidence{Report: rep, CertChain: chain}
}

// TestG4MinSVN: through the production plugin, the real G4 evidence attests under SYNTHETIC values made like NVIDIA's
// without a min-SVN record, and is refused (PermissionDenied, with the reason) when the VBIOS value carries a min-SVN
// record for field 37, which its legacy report cannot satisfy.
func TestG4MinSVN(t *testing.T) {
	for _, name := range []string{testrefs.G4Capture, testrefs.G4ReadyCapture} {
		t.Run(name, func(t *testing.T) {
			h, ev := g4Start(t, name, testrefs.WriteRefs(t, testrefs.G4Refs(t, nil, nil)))
			a, err := h.attest(t, helloRaw(), gpuOnlyRaw([]nvgpu.Evidence{ev}))
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range []string{"tee:none", "gpu:device:41C0812A3EF72B6F5F", "gpu:endorsers:vendor", "gpu:vbios:98.02.c4.00.02"} {
				if !slices.Contains(a.SelectorValues, s) {
					t.Errorf("selector %s missing from %v", s, a.SelectorValues)
				}
			}
			rec := []string{testrefs.MinSVNResource(37, "FSP_UCODE_MIN_SVN", "5", "True")}
			h, ev = g4Start(t, name, testrefs.WriteRefs(t, testrefs.G4Refs(t, rec, nil)))
			_, err = h.attest(t, helloRaw(), gpuOnlyRaw([]nvgpu.Evidence{ev}))
			refused(t, err, codes.PermissionDenied, "legacy report under a min-SVN record",
				"requires SVN >= 5: the report has no field 37 because it uses the legacy opaque-data layout")
		})
	}
}

// TestConfigMinSVNRecords: a reference-value file with a malformed min-SVN record is refused at configuration.
func TestConfigMinSVNRecords(t *testing.T) {
	p := filepath.Join(t.TempDir(), "refs.json")
	doc := `{"nvidia/rim/X": {"1": ["` + strings.Repeat("ab", 48) + `"], "min_svn": [{"type_id": 37, "name": "A:B", "min_svn": 5}]}}`
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	err := serve(t, New()).configure(t, td, `reference_values = ["`+p+`"]`)
	refused(t, err, codes.InvalidArgument, "bad record", "record name")
}
