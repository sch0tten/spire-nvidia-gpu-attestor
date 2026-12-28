package main

// v0.3.0 pre-release review (docs/REVIEWS.md), findings V3 and V5: what the tool does with a list that names the
// ASK. Only AMD can sign a list that names a current ASK, so AMD's real Genoa list, which names the earlier
// SEV-Genoa ASK (serial 0x020001, revoked 2022-10-31), is used with that certificate standing in for the ASK.

import (
	"bytes"
	"crypto/x509"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/snp"
)

func genoaListAndRevokedASK(t *testing.T) (raw []byte, list *snp.CRL, current, revoked *x509.Certificate) {
	t.Helper()
	ark, ask, err := chain("genoa")
	if err != nil {
		t.Fatal(err)
	}
	raw = fixtures.Read(t, "amd-crl", "genoa.crl")
	if list, err = snp.ParseCRL(raw, ark); err != nil {
		t.Fatal(err)
	}
	revoked = &x509.Certificate{RawIssuer: ark.RawSubject, Issuer: ark.Subject, Subject: ask.Subject, SerialNumber: big.NewInt(0x020001)}
	return raw, list, ask, revoked
}

// V3: `fetch` dropped a valid, current list because it named the ASK, so a fetch-check-move-restart job stopped at
// the fetch and the server went on with the older list until that list expired. The list is written, and the exit
// code still says that something is wrong.
func TestREVIEW030_V3_FetchKeepsTheListThatNamesTheASK(t *testing.T) {
	raw, list, current, revoked := genoaListAndRevokedASK(t)
	for name, when := range map[string]time.Time{"while the list is current": fetched, "after the list expired": expired} {
		out := filepath.Join(t.TempDir(), "genoa.crl")
		var stdout bytes.Buffer
		err := save(out, raw, list, revoked, when, &stdout)
		if err == nil || !strings.Contains(err.Error(), "was written") || !strings.Contains(err.Error(), `AMD revoked "SEV-Genoa" (serial 0x20001)`) {
			t.Fatalf("%s: err = %v", name, err)
		}
		got, rerr := os.ReadFile(out)
		if rerr != nil || !bytes.Equal(got, raw) {
			t.Fatalf("%s: the list was not written as fetched: %v", name, rerr)
		}
		if st, serr := os.Stat(out); serr != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("%s: file mode %v %v", name, st, serr)
		}
		if !strings.Contains(stdout.String(), "REFUSED: AMD revoked") {
			t.Errorf("%s: stdout %q", name, stdout.String())
		}
	}

	// a list that does not name the ASK: written while current, not written once expired (as before)
	out := filepath.Join(t.TempDir(), "genoa.crl")
	if err := save(out, raw, list, current, fetched, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatal(err)
	}
	out = filepath.Join(t.TempDir(), "genoa.crl")
	if err := save(out, raw, list, current, expired, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "is not current") {
		t.Fatalf("expired, ASK not named: %v", err)
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("an expired list that names nothing of interest was written")
	}
}

// V5: `check` said "is not listed" of a certificate the list names, once the list had expired.
func TestREVIEW030_V5_AnExpiredListStillSaysWhatItNames(t *testing.T) {
	_, list, current, revoked := genoaListAndRevokedASK(t)
	for _, when := range []struct {
		name    string
		expired bool
	}{{"current", false}, {"expired", true}} {
		at := fetched
		if when.expired {
			at = expired
		}
		line, bad := describe(list, revoked, at)
		if bad == nil || !strings.Contains(line, "REFUSED: AMD revoked") || strings.Contains(line, "is not listed") {
			t.Errorf("%s list, revoked certificate: %q (%v)", when.name, line, bad)
		}
		if when.expired && !strings.Contains(line, "NOT CURRENT") {
			t.Errorf("the expired list is not called so: %q", line)
		}
		line, bad = describe(list, current, at)
		if !strings.Contains(line, "(serial 0x20002) is not listed") || (bad != nil) != when.expired {
			t.Errorf("%s list, current ASK: %q (%v)", when.name, line, bad)
		}
	}
}
