package tdx_test

// v0.2.0 review, H1 (docs/REVIEWS.md): Intel's signature covers the raw value under the exact key "tcbInfo"
// ("enclaveIdentity"), but the copy every policy decision reads comes from encoding/json, which matches keys
// case-insensitively, last one wins. A second, unsigned "TcbInfo" / "EnclaveIdentity" after the signed one passed the
// signature check and was used: an OutOfDate platform read as UpToDate, an expired QE identity read as current. These
// tests are the reviewer's proofs turned into regressions: such a file is refused when it is loaded.

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/tdxtest"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/tdx"
)

// smuggle appends `,"<variant>": <edited copy of the signed object>` to a signed PCS body {"<key>":{...},"signature":"..."}.
func smuggle(t *testing.T, body []byte, key, variant string, edit func(m map[string]any)) []byte {
	t.Helper()
	var outer map[string]json.RawMessage
	if err := json.Unmarshal(body, &outer); err != nil {
		t.Fatal(err)
	}
	var inner map[string]any
	d := json.NewDecoder(bytes.NewReader(outer[key]))
	d.UseNumber()
	if err := d.Decode(&inner); err != nil {
		t.Fatal(err)
	}
	edit(inner)
	forged, err := json.Marshal(inner)
	if err != nil {
		t.Fatal(err)
	}
	s := strings.TrimSpace(string(body))
	return []byte(s[:len(s)-1] + `,"` + variant + `":` + string(forged) + `}`)
}

// Synthetic PKI: the signed TCB info says OutOfDate; an unsigned "TcbInfo" says UpToDate. Refused at load.
func TestREVIEW_H1_CaseVariantTCBInfoRefused(t *testing.T) {
	p := tdxtest.NewPKI(t)
	raw := p.Quote(t, tdxtest.Body{ReportData: rd})
	b := p.Bundle(t, tdxtest.Collateral{Now: now, Levels: []tdxtest.Level{{Status: tdx.StatusOutOfDate, Advisory: []string{"INTEL-SA-00000"}}}})
	_, err := p.Verifier(t, now, b).Verify(raw, rd)
	mustFail(t, err, "genuine OutOfDate", "TCB status check")

	b.TCBInfo.Body = smuggle(t, b.TCBInfo.Body, "tcbInfo", "TcbInfo", func(m map[string]any) {
		for _, l := range m["tcbLevels"].([]any) {
			l.(map[string]any)["tcbStatus"] = "UpToDate"
			l.(map[string]any)["advisoryIDs"] = []string{}
		}
	})
	_, err = tdx.LoadStore(p.Pool(), tdxtest.WriteBundle(t, b))
	mustFail(t, err, "unsigned case-variant TCB info", `key "TcbInfo" appears more than once`)
}

// Real Intel collateral and a real GCP quote: an unsigned "EnclaveIdentity" with a later nextUpdate, which kept the
// QE identity current after Intel's expired, is refused at load.
func TestREVIEW_H1_RealCollateralCaseVariantQEIdentityRefused(t *testing.T) {
	q := realQuotes(t)[0]
	at := time.Date(2027, 1, 1, 18, 45, 0, 0, time.UTC) // Intel's QE identity expired at 18:41:07Z
	if _, err := realVerifier(t, at).Verify(q.quote, q.rd); err == nil {
		t.Fatal("genuine collateral should be stale at", at)
	}
	b, err := tdx.DecodeBundle(fixtures.Read(t, "intel", realFMSPC+".json"))
	if err != nil {
		t.Fatal(err)
	}
	b.QEIdentity.Body = smuggle(t, b.QEIdentity.Body, "enclaveIdentity", "EnclaveIdentity", func(m map[string]any) {
		m["nextUpdate"] = "2099-01-01T00:00:00Z"
	})
	roots, err := tdx.IntelRoots()
	if err != nil {
		t.Fatal(err)
	}
	_, err = tdx.LoadStore(roots, writeJSON(t, b))
	mustFail(t, err, "unsigned case-variant QE identity", `key "EnclaveIdentity" appears more than once`)
}

// The same documents with an extra top-level key, or a lowercase variant, or the signed key missing, are refused;
// the genuine real collateral still loads.
func TestREVIEW_H1_SignedDocumentShape(t *testing.T) {
	roots, err := tdx.IntelRoots()
	if err != nil {
		t.Fatal(err)
	}
	genuine := fixtures.Read(t, "intel", realFMSPC+".json")
	b0, err := tdx.DecodeBundle(genuine)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tdx.LoadStore(roots, writeJSON(t, b0)); err != nil {
		t.Fatalf("genuine collateral refused: %v", err)
	}
	edit := func(body []byte, f func(s string) string) []byte { return []byte(f(strings.TrimSpace(string(body)))) }
	for _, c := range []struct {
		name string
		mod  func(b *tdx.Bundle)
		want string
	}{
		{"extra top-level key", func(b *tdx.Bundle) {
			b.TCBInfo.Body = edit(b.TCBInfo.Body, func(s string) string { return s[:len(s)-1] + `,"note":"x"}` })
		}, `want exactly ["tcbInfo" "signature"]`},
		{"lowercase variant", func(b *tdx.Bundle) {
			b.QEIdentity.Body = edit(b.QEIdentity.Body, func(s string) string { return s[:len(s)-1] + `,"enclaveidentity":{}}` })
		}, `appears more than once`},
		{"signed key renamed", func(b *tdx.Bundle) {
			b.TCBInfo.Body = bytes.Replace(b.TCBInfo.Body, []byte(`"tcbInfo"`), []byte(`"tcbInfoX"`), 1)
		}, `want exactly ["tcbInfo" "signature"]`},
	} {
		t.Run(c.name, func(t *testing.T) {
			b, err := tdx.DecodeBundle(genuine)
			if err != nil {
				t.Fatal(err)
			}
			c.mod(b)
			_, err = tdx.LoadStore(roots, writeJSON(t, b))
			mustFail(t, err, c.name, c.want)
		})
	}
}

func writeJSON(t *testing.T, b *tdx.Bundle) string {
	t.Helper()
	out, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "collateral.json")
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
