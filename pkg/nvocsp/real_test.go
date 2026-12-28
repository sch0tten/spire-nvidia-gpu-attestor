package nvocsp_test

// NVIDIA's real OCSP responses (testdata/fixtures/ocsp, recorded 2026-12-28) for the real GPU chains of the
// fixtures: Blackwell and Hopper, lab cards and a cloud provider's. No network.

import (
	"bytes"
	"crypto/x509"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvocsp"
)

// real is one recorded set: a capture's chain, verified to NVIDIA's embedded root, with its responses.
type real struct {
	name  string
	chain []*x509.Certificate
	resp  [][]byte
	nonce []byte
	at    time.Time
}

func load(t *testing.T, name string) real {
	t.Helper()
	g := fixtures.GroupOf(t, "ocsp/"+name)
	at := g.Time(t)
	v, err := nvgpu.NewVerifier()
	if err != nil {
		t.Fatal(err)
	}
	v.Clock = func() time.Time { return at }
	_, pem, _ := fixtures.GPU(t, name)
	chain, err := v.VerifiedChain(pem)
	if err != nil {
		t.Fatal(err)
	}
	resp, nonce := fixtures.OCSP(t, name)
	if len(resp) != 1 {
		t.Fatalf("%s: %d GPUs", name, len(resp))
	}
	return real{name, chain, resp[0], nonce, at}
}

func captures(t *testing.T) []real {
	t.Helper()
	var out []real
	for _, g := range fixtures.Groups(t, "gpu-ocsp") {
		out = append(out, load(t, strings.TrimPrefix(g.Dir, "ocsp/")))
	}
	if len(out) < 4 {
		t.Fatalf("%d gpu-ocsp fixture groups, want Blackwell and Hopper, lab and cloud", len(out))
	}
	return out
}

func TestReal_ResponsesVerify(t *testing.T) {
	responders := map[string]bool{}
	for _, r := range captures(t) {
		st, err := nvocsp.Verify(r.chain, r.resp, r.nonce, r.at)
		if err != nil {
			t.Errorf("%s: %v", r.name, err)
			continue
		}
		if len(st) != 3 {
			t.Errorf("%s: %d statuses, want 3 (device identity and two intermediate CAs)", r.name, len(st))
			continue
		}
		// the device identity certificate's serial number is the device identity the selectors carry
		if st[0].Serial != strings.ToUpper(r.chain[1].Subject.SerialNumber) {
			t.Errorf("%s: status 0 is about serial %s, the device identity is %s", r.name, st[0].Serial, r.chain[1].Subject.SerialNumber)
		}
		for i, s := range st {
			responders[s.Responder] = true
			if !strings.HasPrefix(s.Responder, "NVIDIA OCSP Responder ") {
				t.Errorf("%s: status %d signed by %q", r.name, i, s.Responder)
			}
			// NVIDIA's responses are valid for a day from the moment they are produced
			if !s.ThisUpdate.Equal(s.ProducedAt) || s.NextUpdate.Sub(s.ThisUpdate) != 24*time.Hour {
				t.Errorf("%s: status %d window %s..%s, produced %s", r.name, i, s.ThisUpdate, s.NextUpdate, s.ProducedAt)
			}
		}
	}
	// Blackwell and Hopper have their own responders below the root's.
	for _, want := range []string{"NVIDIA OCSP Responder L3 GB202 ICA 00000", "NVIDIA OCSP Responder L2 GB20X Identity",
		"NVIDIA OCSP Responder L3 GH100 ICA1 Identity", "NVIDIA OCSP Responder L2 GH100 Identity", "NVIDIA OCSP Responder L1-A 02"} {
		if !responders[want] {
			t.Errorf("no response signed by %q among the fixtures", want)
		}
	}
}

// The properties of NVIDIA's responder certificates that the verifier and DESIGN §14 rely on.
func TestReal_ResponderCertificates(t *testing.T) {
	r := load(t, "h100-580-c01")
	for i, p := range nvocsp.Pairs(r.chain) {
		c := nvocsp.EmbeddedCertificates(t, r.resp[i])
		if len(c) != 1 {
			t.Fatalf("response %d embeds %d certificates, want the responder's", i, len(c))
		}
		rc := c[0]
		if err := rc.CheckSignatureFrom(p.Issuer); err != nil {
			t.Errorf("response %d: the responder %q is not issued by %q: %v", i, rc.Subject.CommonName, p.Issuer.Subject.CommonName, err)
		}
		if rc.IsCA || len(rc.ExtKeyUsage) != 1 || rc.ExtKeyUsage[0] != x509.ExtKeyUsageOCSPSigning {
			t.Errorf("response %d: responder %q: CA %v, usages %v", i, rc.Subject.CommonName, rc.IsCA, rc.ExtKeyUsage)
		}
		// INFO: responder certificates live for years and say they are not to be checked for revocation
		// (id-pkix-ocsp-nocheck, which NVIDIA lists among the extended key usages); the verifier does not check them.
		if life := rc.NotAfter.Sub(rc.NotBefore); life < 365*24*time.Hour {
			t.Errorf("response %d: responder %q lives %s; DESIGN §14 says years", i, rc.Subject.CommonName, life)
		}
		noCheck := false
		for _, u := range rc.UnknownExtKeyUsage {
			if u.String() == "1.3.6.1.5.5.7.48.1.5" {
				noCheck = true
			}
		}
		if !noCheck {
			t.Errorf("response %d: responder %q does not carry ocsp-nocheck", i, rc.Subject.CommonName)
		}
	}
}

func TestReal_Refused(t *testing.T) {
	se, maxq, h100 := load(t, "se-c01"), load(t, "maxq-c01"), load(t, "h100-580-c01")
	flip := func(b []byte, i int) []byte { c := bytes.Clone(b); c[i] ^= 1; return c }
	swap := func(r [][]byte, i int, with []byte) [][]byte { c := append([][]byte(nil), r...); c[i] = with; return c }
	for name, tc := range map[string]struct {
		r     real
		resp  [][]byte
		nonce []byte
		at    time.Time
		want  string
	}{
		"another attestation's nonce":            {se, se.resp, maxq.nonce, se.at, "nonce is not the one of this attestation"},
		"a day later":                            {se, se.resp, se.nonce, se.at.Add(24 * time.Hour), "the response expired"},
		"an hour before they were produced":      {se, se.resp, se.nonce, se.at.Add(-time.Hour), "from the future"},
		"another card of the same CA":            {se, swap(se.resp, 0, maxq.resp[0]), se.nonce, se.at, "the response is about serial 4117BE24CEC7863AD4"},
		"a Hopper card's responses":              {se, h100.resp, se.nonce, se.at, "is not signed by \"NVIDIA GB202 Provisioner ICA 00000\""},
		"the intermediates' responses swapped":   {se, [][]byte{se.resp[0], se.resp[2], se.resp[1]}, se.nonce, se.at, "OCSP response 1"},
		"the device's response missing":          {se, se.resp[1:], se.nonce, se.at, "2 OCSP responses for a chain that needs 3"},
		"a bit of the signature flipped":         {se, swap(se.resp, 0, flip(se.resp[0], len(se.resp[0])-700)), se.nonce, se.at, "OCSP response 0"},
		"a bit of the signed data flipped":       {se, swap(se.resp, 0, flip(se.resp[0], 60)), se.nonce, se.at, "OCSP response 0"},
		"a bit of the responder's key flipped":   {se, swap(se.resp, 0, flip(se.resp[0], len(se.resp[0])-300)), se.nonce, se.at, "OCSP response 0"},
		"the root-level response of Hopper's CA": {se, swap(se.resp, 2, h100.resp[2]), se.nonce, se.at, "OCSP response 2"},
	} {
		_, err := nvocsp.Verify(tc.r.chain, tc.resp, tc.nonce, tc.at)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want %q", name, err, tc.want)
		}
		if errors.Is(err, nvocsp.ErrRevoked) {
			t.Errorf("%s: reported as revoked: %v", name, err)
		}
	}
	// Every single bit of a real response matters: any flip is refused (or, in the unsigned envelope, changes nothing
	// that is trusted). Flip one bit in every byte of the device's response.
	accepted := 0
	for i := range se.resp[0] {
		if _, err := nvocsp.Verify(se.chain, swap(se.resp, 0, flip(se.resp[0], i)), se.nonce, se.at); err == nil {
			accepted++
			t.Errorf("the response with a bit of byte %d flipped is accepted", i)
		}
	}
	if accepted == 0 {
		t.Logf("%d single-bit changes of a real response, none accepted", len(se.resp[0]))
	}
}

// NVIDIA's responses are minimal DER in their unsigned envelope as sent, which is what the verifier holds them to
// (DESIGN §14.2, rule 1): each is byte for byte the encoding of its parts, and is refused with one element added
// outside the signed data.
func TestReal_EnvelopeIsCanonical(t *testing.T) {
	n := 0
	for _, r := range captures(t) {
		for i, raw := range r.resp {
			rebuilt, added := nvocsp.WithEnvelopeElement(t, raw)
			if !bytes.Equal(rebuilt, raw) {
				t.Errorf("%s response %d is not the minimal DER encoding of its parts", r.name, i)
				continue
			}
			with := append([][]byte(nil), r.resp...)
			with[i] = added
			_, err := nvocsp.Verify(r.chain, with, r.nonce, r.at)
			if err == nil || !strings.Contains(err.Error(), "is not the DER encoding of its content") {
				t.Errorf("%s response %d with an element added to its envelope: %v", r.name, i, err)
			}
			n++
		}
	}
	if n < 12 {
		t.Errorf("%d real responses checked, want the 12 of the four captures", n)
	}
}

// A real response is good at the chain it was asked for only when the chain is verified to NVIDIA's root: the
// revocation check adds to the chain check, it does not replace it.
func TestReal_UnderTheEmbeddedRootOnly(t *testing.T) {
	se := load(t, "se-c01")
	root := se.chain[len(se.chain)-1]
	if root.Subject.CommonName != "NVIDIA Device Identity CA" || !bytes.Equal(root.RawIssuer, root.RawSubject) {
		t.Fatalf("the chain ends at %q", root.Subject.CommonName)
	}
	for i, p := range nvocsp.Pairs(se.chain) {
		if p.Cert != se.chain[i+1] || p.Issuer != se.chain[i+2] {
			t.Errorf("pair %d is not the chain's", i)
		}
	}
}
