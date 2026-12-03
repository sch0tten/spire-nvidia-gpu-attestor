package tdx_test

import (
	"strings"
	"testing"

	"github.com/google/go-tdx-guest/testing/testdata"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/tdxtest"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/tdx"
)

// TestPlatform: go-tdx-guest's Intel sample quote (testdata.RawQuote, tdx_prod_quote_SPR_E4.dat) names FMSPC
// 50806f000000 under the platform CA; the synthetic quotes carry the same extensions.
func TestPlatform(t *testing.T) {
	fmspc, ca, err := tdx.Platform(testdata.RawQuote)
	if err != nil || fmspc != tdxtest.SampleFMSPC || ca != "platform" {
		t.Fatalf("%s %s %v", fmspc, ca, err)
	}
	p := tdxtest.NewPKI(t)
	if fmspc, _, err := tdx.Platform(p.Quote(t, tdxtest.Body{ReportData: make([]byte, 64)})); err != nil || fmspc != tdxtest.SampleFMSPC {
		t.Fatalf("synthetic: %s %v", fmspc, err)
	}
	for _, raw := range [][]byte{nil, testdata.RawQuote[:1500], make([]byte, tdx.MaxQuoteSize+1)} {
		if _, _, err := tdx.Platform(raw); err == nil {
			t.Errorf("%d bytes accepted", len(raw))
		}
	}
	roots, _ := tdx.IntelRoots()
	b := tdxtest.IntelSample(t)
	if err := b.Check(roots); err != nil {
		t.Fatal(err)
	}
	if when, what, err := b.NextUpdate(roots); err != nil || when.IsZero() || !strings.Contains(what, "nextUpdate") {
		t.Fatalf("%v %s %v", when, what, err)
	}
	if err := p.Bundle(t, tdxtest.Collateral{Now: now}).Check(roots); err == nil {
		t.Fatal("synthetic collateral passes under the Intel root")
	}
}
