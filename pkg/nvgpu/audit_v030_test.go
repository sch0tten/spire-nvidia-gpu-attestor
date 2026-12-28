package nvgpu

// v0.3.0 audit (docs/REVIEWS.md), findings A2 and A3. Each test builds a validly signed report with the synthetic
// device PKI (internal/bttest) from a real capture, so the code after the signature check sees it.

import (
	"bytes"
	"crypto/elliptic"
	"strings"
	"testing"
	"time"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/bttest"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
)

func auditReport(t *testing.T, capture string) (*bttest.Report, []byte) {
	t.Helper()
	raw, _, _ := fixtures.GPU(t, capture)
	nonce := bytes.Repeat([]byte{0x5a}, 32)
	return bttest.ParseReport(t, raw).SetNonce(nonce), nonce
}

// A2: GET_MEASUREMENTS can ask a device for one block (request Param2 = its index) instead of all of them (0xFF). Such
// a report is signed like any other, and the verifier returned it as the GPU's measurements: one block, with nothing
// to say that the others were never asked for. The appraisal's uncovered-block rule ("every measured non-zero block
// is covered") is only as strong as "the report holds every block".
func TestAudit_A2_SingleBlockRequestRefused(t *testing.T) {
	ca := bttest.NewCA(t)
	dev := ca.NewDevice(t, "A2SINGLE")
	v := &Verifier{Roots: ca.Pool(), Clock: btClock}
	r, nonce := auditReport(t, "se-c01")
	chain := dev.Chain(t, r.OpaqueField(opFwid))

	if _, err := v.Verify(Evidence{Report: dev.Sign(t, r.Unsigned()), CertChain: chain}, nonce); err != nil {
		t.Fatalf("harness: the re-signed capture (all measurements) does not verify: %v", err)
	}
	first := r.Blocks[0]
	r.Request[3] = first.Index // measurement operation: this one block
	r.Blocks = r.Blocks[:1]
	res, err := v.Verify(Evidence{Report: dev.Sign(t, r.Unsigned()), CertChain: chain}, nonce)
	if err == nil {
		t.Fatalf("a report requested for block %d alone verified, with %d measurement(s)", first.Index, len(res.Measurements))
	}
	if !strings.Contains(err.Error(), "all measurements") {
		t.Fatalf("refused, but not for the measurement operation: %v", err)
	}
}

// A2: the query form (Param2 = 0, "how many blocks are there") is refused the same way.
func TestAudit_A2_CountQueryRefused(t *testing.T) {
	ca := bttest.NewCA(t)
	dev := ca.NewDevice(t, "A2COUNT")
	v := &Verifier{Roots: ca.Pool(), Clock: btClock}
	r, nonce := auditReport(t, "se-c01")
	r.Request[3] = 0
	_, err := v.Verify(Evidence{Report: dev.Sign(t, r.Unsigned()), CertChain: dev.Chain(t, r.OpaqueField(opFwid))}, nonce)
	if err == nil || !strings.Contains(err.Error(), "all measurements") {
		t.Fatalf("measurement operation 0: %v", err)
	}
}

// A2: a request that does not ask for a signature is refused (a device signs only when it is asked to).
func TestAudit_A2_SignatureNotRequestedRefused(t *testing.T) {
	ca := bttest.NewCA(t)
	dev := ca.NewDevice(t, "A2NOSIG")
	v := &Verifier{Roots: ca.Pool(), Clock: btClock}
	r, nonce := auditReport(t, "se-c01")
	r.Request[2] = 0
	_, err := v.Verify(Evidence{Report: dev.Sign(t, r.Unsigned()), CertChain: dev.Chain(t, r.OpaqueField(opFwid))}, nonce)
	if err == nil || !strings.Contains(err.Error(), "do not ask for a signature") {
		t.Fatalf("request attributes 0: %v", err)
	}
}

// A2: every real capture asks for all measurements, signed, so the pins refuse none of them.
func TestAudit_A2_RealCapturesAskForAllMeasurements(t *testing.T) {
	gs := fixtures.Groups(t, "gpu-capture")
	if len(gs) < 9 {
		t.Fatalf("%d GPU captures in the manifest, want at least 9", len(gs))
	}
	for _, g := range gs {
		raw, _, _ := fixtures.GPU(t, strings.TrimPrefix(g.Dir, "gpu/"))
		if raw[3] != measurementOpAll || raw[2]&attrSignatureRequested == 0 {
			t.Errorf("%s: request attributes %#x, measurement operation %#x", g.Dir, raw[2], raw[3])
		}
	}
}

// A2: NVIDIA's reports are signed with ECDSA P-384 over SHA-384. A leaf key on another curve verified too (Go
// truncates the digest to the curve's size): the algorithm was whatever the certificate said.
func TestAudit_A2_LeafKeyMustBeP384(t *testing.T) {
	ca := bttest.NewCA(t)
	dev := ca.NewDeviceLeafCurve(t, "A2P256", elliptic.P256())
	v := &Verifier{Roots: ca.Pool(), Clock: btClock}
	r, nonce := auditReport(t, "se-c01")
	_, err := v.Verify(Evidence{Report: dev.Sign(t, r.Unsigned()), CertChain: dev.Chain(t, r.OpaqueField(opFwid))}, nonce)
	if err == nil {
		t.Fatal("a report signed with a P-256 leaf key verified")
	}
	if !strings.Contains(err.Error(), "P-384") {
		t.Fatalf("refused, but not for the curve: %v", err)
	}
}

// A3:the identity strings of the signed opaque data (chip, project, SKUs, driver version) become RIM ids, selector
// values and parts of refusal reasons. They were checked for presence only, so a signed report could carry a line
// break, a separator or a control character into all three.
func TestAudit_A3_IdentityStringsAreRestricted(t *testing.T) {
	ca := bttest.NewCA(t)
	dev := ca.NewDevice(t, "A6IDENT")
	v := &Verifier{Roots: ca.Pool(), Clock: btClock}
	for name, tc := range map[string]struct {
		field uint16
		value string
	}{
		"driver version with a line break": {opDriverVersion, "615.71.09\nlevel=info msg=forged"},
		"driver version with a separator":  {opDriverVersion, "615.71.09:gpu:coverage:full"},
		"chip with a space":                {opChipInfo, "GB202 x"},
		"project with a slash":             {opProject, "G153/../x"},
		"project SKU with an escape":       {opProjectSKU, "05\x1b[31m20"},
		"chip SKU with an inner NUL":       {opChipSKU, "8\x0065"},
		"driver version of 65 bytes":       {opDriverVersion, strings.Repeat("6", 65)},
	} {
		t.Run(name, func(t *testing.T) {
			r, nonce := auditReport(t, "se-c01")
			r.SetOpaque(tc.field, []byte(tc.value))
			res, err := v.Verify(Evidence{Report: dev.Sign(t, r.Unsigned()), CertChain: dev.Chain(t, r.OpaqueField(opFwid))}, nonce)
			if err == nil {
				t.Fatalf("verified; RIM ids %q and %q", res.VbiosRimID, res.DriverRimID)
			}
			if !strings.Contains(err.Error(), "identity field") {
				t.Fatalf("refused, but not for the identity field: %v", err)
			}
		})
	}
}

// A3:the identity strings of every real capture are within the accepted set (and so are the RIM ids made of them).
func TestAudit_A3_RealCapturesHaveWellFormedIdentity(t *testing.T) {
	for _, g := range fixtures.Groups(t, "gpu-capture") {
		raw, chain, nonce := fixtures.GPU(t, strings.TrimPrefix(g.Dir, "gpu/"))
		v, err := NewVerifier()
		if err != nil {
			t.Fatal(err)
		}
		v.Clock = func() time.Time { return g.Time(t) }
		res, err := v.Verify(Evidence{Report: raw, CertChain: chain}, nonce)
		if err != nil {
			t.Errorf("%s: %v", g.Dir, err)
			continue
		}
		for _, id := range []string{res.VbiosRimID, res.DriverRimID} {
			if !rimIDForm.MatchString(id) {
				t.Errorf("%s: RIM id %q is not well formed", g.Dir, id)
			}
		}
	}
}
