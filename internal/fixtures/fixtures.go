// Package fixtures gives tests access to the real attestation evidence in testdata/fixtures: captures from the
// author's lab boards (two RTX PRO 6000 Blackwell cards, an EPYC 8124P Siena host), from rented cloud TDX VMs with
// H100 GPUs and from rented cloud SEV VMs with RTX PRO 6000 Blackwell Server Edition cards, with their provenance and
// SHA-256 recorded in testdata/fixtures/manifest.json.
//
// The fixture root is one path. NVGPU_FIXTURES overrides it (to test another capture set). Every test that needs
// fixtures goes through Dir, which verifies the whole set against the manifest once per process and fails the test,
// never skips it, when the set is missing or differs: the server half's security claims are only tested on them.
package fixtures

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// Manifest describes the fixture set.
type Manifest struct {
	Description string  `json:"description"`
	Groups      []Group `json:"groups"`
}

// Group is one capture (a directory) with its provenance.
type Group struct {
	Dir        string            `json:"dir"`
	Kind       string            `json:"kind"` // gpu-capture | snp-capture | refvals | e2e | e2e-v2 | cc-mode | e2e-gcp-gpu | e2e-gcp-tdx | e2e-gcp-tdx-raw | tdx-collateral | amd-crl | gpu-ocsp | gpu-ocsp-e2e
	Board      string            `json:"board,omitempty"`
	Firmware   string            `json:"firmware,omitempty"`
	Host       string            `json:"host"`
	Captured   string            `json:"captured"` // UTC, RFC 3339 or a date
	VerifyTime string            `json:"verify_time,omitempty"`
	How        string            `json:"how"`
	Source     string            `json:"source,omitempty"`
	Notes      string            `json:"notes,omitempty"`
	Files      map[string]string `json:"files"` // name -> sha256
}

var (
	once     sync.Once
	root     string
	manifest *Manifest
	loadErr  error
)

func findRoot() (string, error) {
	if d := os.Getenv("NVGPU_FIXTURES"); d != "" {
		return filepath.Abs(d)
	}
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for d := wd; ; d = filepath.Dir(d) {
		if _, err := os.Stat(filepath.Join(d, "go.mod")); err == nil {
			return filepath.Join(d, "testdata", "fixtures"), nil
		}
		if filepath.Dir(d) == d {
			return "", fmt.Errorf("no go.mod above %s", wd)
		}
	}
}

func load() {
	root, loadErr = findRoot()
	if loadErr != nil {
		return
	}
	raw, err := os.ReadFile(filepath.Join(root, "manifest.json"))
	if err != nil {
		loadErr = fmt.Errorf("fixture manifest: %w (the real-evidence fixtures are required; see testdata/fixtures)", err)
		return
	}
	m := new(Manifest)
	if err := json.Unmarshal(raw, m); err != nil {
		loadErr = fmt.Errorf("fixture manifest: %w", err)
		return
	}
	listed := map[string]bool{"manifest.json": true, "README.md": true}
	for _, g := range m.Groups {
		for name, want := range g.Files {
			rel := filepath.ToSlash(filepath.Join(g.Dir, name))
			listed[rel] = true
			b, err := os.ReadFile(filepath.Join(root, rel))
			if err != nil {
				loadErr = fmt.Errorf("fixture %s: %w", rel, err)
				return
			}
			got := sha256.Sum256(b)
			if hex.EncodeToString(got[:]) != want {
				loadErr = fmt.Errorf("fixture %s: sha256 %x, manifest says %s", rel, got, want)
				return
			}
		}
	}
	var extra []string
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if !listed[filepath.ToSlash(rel)] {
			extra = append(extra, rel)
		}
		return nil
	})
	if len(extra) > 0 {
		sort.Strings(extra)
		loadErr = fmt.Errorf("files in %s not in the manifest: %s", root, strings.Join(extra, ", "))
		return
	}
	manifest = m
}

// Dir returns the verified fixture root.
func Dir(t testing.TB) string {
	t.Helper()
	once.Do(load)
	if loadErr != nil {
		t.Fatalf("fixtures: %v", loadErr)
	}
	return root
}

// Path returns a file under the fixture root.
func Path(t testing.TB, elem ...string) string {
	t.Helper()
	return filepath.Join(append([]string{Dir(t)}, elem...)...)
}

// Read returns a fixture file's bytes.
func Read(t testing.TB, elem ...string) []byte {
	t.Helper()
	b, err := os.ReadFile(Path(t, elem...))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// GPU returns a standalone GPU capture (gpu/<name>): report, PEM chain and the nonce it was requested with.
func GPU(t testing.TB, name string) (report, chain, nonce []byte) {
	t.Helper()
	report = Read(t, "gpu", name, "report.bin")
	chain = Read(t, "gpu", name, "attestation-cert-chain.bin")
	n, err := hex.DecodeString(strings.TrimSpace(string(Read(t, "gpu", name, "nonce.hex"))))
	if err != nil {
		t.Fatal(err)
	}
	return report, chain, n
}

// OCSP returns NVIDIA's recorded OCSP responses of ocsp/<name>: for each GPU the responses in chain order (from the
// device identity certificate up), and the OCSP nonce they were asked with. The group's Time is when they are valid.
func OCSP(t testing.TB, name string) (responses [][][]byte, nonce []byte) {
	t.Helper()
	g := GroupOf(t, "ocsp/"+name)
	for gpu := 0; ; gpu++ {
		var one [][]byte
		for i := 0; ; i++ {
			f := fmt.Sprintf("gpu%d-%d.ocsp", gpu, i)
			if _, ok := g.Files[f]; !ok {
				break
			}
			one = append(one, Read(t, g.Dir, f))
		}
		if len(one) == 0 {
			break
		}
		responses = append(responses, one)
	}
	if len(responses) == 0 {
		t.Fatalf("fixture group %s holds no OCSP response", g.Dir)
	}
	n, err := hex.DecodeString(strings.TrimSpace(string(Read(t, g.Dir, "ocsp-nonce.hex"))))
	if err != nil {
		t.Fatal(err)
	}
	return responses, n
}

// StapleOCSP returns recorded evidence (JSON of any of the three wire formats) with the responses of ocsp/<name>
// stapled to its GPUs, as an agent with gpu_ocsp = true sends it. The GPU objects keep their report and chain bytes.
func StapleOCSP(t testing.TB, evidence []byte, name string) []byte {
	t.Helper()
	responses, _ := OCSP(t, name)
	return Staple(t, evidence, responses)
}

// Staple is StapleOCSP with the responses given: responses[i] goes to GPU i; a nil entry leaves that GPU without.
func Staple(t testing.TB, evidence []byte, responses [][][]byte) []byte {
	t.Helper()
	var ev map[string]json.RawMessage
	if err := json.Unmarshal(evidence, &ev); err != nil {
		t.Fatal(err)
	}
	var gpus []map[string]json.RawMessage
	if err := json.Unmarshal(ev["gpus"], &gpus); err != nil {
		t.Fatal(err)
	}
	if len(gpus) != len(responses) {
		t.Fatalf("evidence has %d GPUs, %d sets of OCSP responses", len(gpus), len(responses))
	}
	for i, r := range responses {
		if r == nil {
			delete(gpus[i], "ocsp")
			continue
		}
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		gpus[i]["ocsp"] = b
	}
	var err error
	if ev["gpus"], err = json.Marshal(gpus); err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Refvals returns the paths of reference-value files (refvals/<name>).
func Refvals(t testing.TB, names ...string) []string {
	t.Helper()
	var out []string
	for _, n := range names {
		out = append(out, Path(t, "refvals", n))
	}
	return out
}

// GroupOf returns a manifest group by directory.
func GroupOf(t testing.TB, dir string) Group {
	t.Helper()
	Dir(t)
	for _, g := range manifest.Groups {
		if g.Dir == dir {
			return g
		}
	}
	t.Fatalf("fixture group %s not in the manifest", dir)
	return Group{}
}

// Groups returns every group of a kind, sorted by directory.
func Groups(t testing.TB, kind string) []Group {
	t.Helper()
	Dir(t)
	var out []Group
	for _, g := range manifest.Groups {
		if g.Kind == kind {
			out = append(out, g)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Dir < out[j].Dir })
	return out
}

// Time is the clock tests use for a group: its recorded verify_time, else its capture time, so certificate
// validity checks give the same answer in any year.
func (g Group) Time(t testing.TB) time.Time {
	t.Helper()
	for _, s := range []string{g.VerifyTime, g.Captured} {
		if s == "" {
			continue
		}
		if ts, err := time.Parse(time.RFC3339, s); err == nil {
			return ts
		}
		if ts, err := time.Parse("2006-01-02", s); err == nil {
			return ts.Add(12 * time.Hour)
		}
	}
	t.Fatalf("fixture group %s has no usable time", g.Dir)
	return time.Time{}
}
