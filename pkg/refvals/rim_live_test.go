package refvals_test

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/testrefs"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/refvals"
)

// Opt-in: NVGPU_FETCH_RIMS=1 fetches NVIDIA's RIMs for the fixtures' boards from NVIDIA's public RIM service at run
// time (cached in testdata/rim-cache/, gitignored) and runs the vendor path on NVIDIA's own values. The repository
// never contains RIM content.

func nvidiaStore(t *testing.T, ids ...string) refvals.Store {
	t.Helper()
	if os.Getenv("NVGPU_FETCH_RIMS") != "1" {
		t.Skip("set NVGPU_FETCH_RIMS=1 to fetch NVIDIA's RIMs from " + refvals.RIMServiceURL)
	}
	cache := filepath.Join(filepath.Dir(fixtures.Dir(t)), "rim-cache")
	if err := os.MkdirAll(cache, 0o755); err != nil {
		t.Fatal(err)
	}
	s := refvals.Store{}
	for _, id := range ids {
		p := filepath.Join(cache, id+".json")
		doc, err := os.ReadFile(p)
		if err != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			doc, err = refvals.FetchRIM(ctx, http.DefaultClient, refvals.RIMServiceURL, id)
			cancel()
			if err != nil {
				t.Fatalf("fetch %s: %v", id, err)
			}
			if err := os.WriteFile(p, doc, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		gotID, v, err := refvals.FromRIM(doc)
		if err != nil || gotID != id {
			t.Fatalf("%s: %v (id %q)", id, err, gotID)
		}
		s[refvals.VendorPrefix+id] = v
	}
	return s
}

func TestNVIDIARIMs(t *testing.T) {
	se := testrefs.Facts(t, "se-c01")
	mq := testrefs.Facts(t, "maxq-c01")
	s := nvidiaStore(t, se.VbiosRimID, se.DriverRimID)

	a := s.Appraise(se.Measurements, se.VbiosRimID, se.DriverRimID)
	if !a.Pass || a.Endorser != "vendor" || a.VbiosMatched != 19 || a.DriverMatched != 22 {
		t.Errorf("Server Edition against NVIDIA's RIMs: %+v", a)
	}
	if a := s.Appraise(mq.Measurements, mq.VbiosRimID, mq.DriverRimID); a.Pass {
		t.Errorf("Max-Q passed with NVIDIA's RIMs only: %+v", a)
	}
	o, err := refvals.Load(fixtures.Refvals(t, testrefs.Owner)...)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range o {
		s[k] = v
	}
	if a := s.Appraise(mq.Measurements, mq.VbiosRimID, mq.DriverRimID); !a.Pass || a.Endorser != "owner" || a.DriverMatched != 22 {
		t.Errorf("Max-Q with the owner enrolment + NVIDIA's driver RIM: %+v", a)
	}
	// The offline synthetic vendor values must agree with NVIDIA's on every block both define (they are the SE
	// capture's own digests; NVIDIA's VBIOS RIM covers the same 19 blocks).
	syn := testrefs.Vendor(t)
	for idx, want := range syn[refvals.VendorPrefix+se.VbiosRimID] {
		got := s[refvals.VendorPrefix+se.VbiosRimID][idx]
		if len(got) == 0 || !contains(got, want[0]) {
			t.Errorf("VBIOS block %d: synthetic %s not among NVIDIA's %v", idx, want[0][:16], got)
		}
	}
}

func TestNVIDIAHasNoMaxQVBIOSRIM(t *testing.T) {
	nvidiaStore(t) // skip unless opted in
	mq := testrefs.Facts(t, "maxq-c01")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err := refvals.FetchRIM(ctx, http.DefaultClient, refvals.RIMServiceURL, mq.VbiosRimID)
	if !errors.Is(err, refvals.ErrRIMNotFound) {
		t.Logf("NVIDIA's service answered %v for %s: the owner path may no longer be needed for this VBIOS", err, mq.VbiosRimID)
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
