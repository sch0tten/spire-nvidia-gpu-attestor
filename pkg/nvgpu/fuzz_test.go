package nvgpu

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"testing"
	"time"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
)

var fuzzCaptures = []string{"se-c01", "maxq-c01", "maxq-xeon-c09"}

// FuzzParseReport: the SPDM GET_MEASUREMENTS request+response parser must never panic and never accept a report
// whose structure does not add up.
func FuzzParseReport(f *testing.F) {
	for _, n := range fuzzCaptures {
		rep, _, _ := fixtures.GPU(f, n)
		f.Add(rep)
		f.Add(rep[:len(rep)/2])
	}
	f.Fuzz(func(t *testing.T, rep []byte) {
		p, err := parse(rep)
		if err != nil {
			return
		}
		if len(p.sig) != signatureLen || len(p.nonce) != nonceLen || len(p.signed)+signatureLen != len(rep) {
			t.Fatalf("inconsistent parse: sig %d nonce %d signed %d of %d", len(p.sig), len(p.nonce), len(p.signed), len(rep))
		}
	})
}

// FuzzVerify: the whole GPU verification (parse, chain, signature, FWID, nonce, identity fields) on arbitrary report
// and chain bytes. A mutation of a real capture must never verify unless its signed bytes are the capture's. Every
// mutation dies at the signature check, so the code after it is fuzzed by FuzzSignedReport (synthetic device key).
func FuzzVerify(f *testing.F) {
	type cap struct{ rep, chain, nonce []byte }
	var caps []cap
	for _, n := range fuzzCaptures {
		rep, chain, nonce := fixtures.GPU(f, n)
		caps = append(caps, cap{rep, chain, nonce})
		f.Add(rep, chain)
	}
	v, err := NewVerifier()
	if err != nil {
		f.Fatal(err)
	}
	v.Clock = func() time.Time { return time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC) }
	f.Fuzz(func(t *testing.T, rep, chain []byte) {
		for _, c := range caps {
			r, err := v.Verify(Evidence{Report: rep, CertChain: chain}, c.nonce)
			if err != nil {
				continue
			}
			// Only the device can sign: a report whose SIGNED bytes differ from the capture must never verify. The
			// signature itself may differ: ECDSA is malleable ((r, n-s) also verifies; battle-test F8), which is
			// harmless because nothing uses report bytes as an identity.
			if len(rep) < signatureLen || string(rep[:len(rep)-signatureLen]) != string(c.rep[:len(c.rep)-signatureLen]) {
				t.Fatalf("a report whose signed bytes are not the capture's verified: %s", r.VbiosRimID)
			}
		}
	})
}

// FuzzParseChain: PEM + X.509 parsing of the attestation chain.
func FuzzParseChain(f *testing.F) {
	for _, n := range fuzzCaptures {
		_, chain, _ := fixtures.GPU(f, n)
		f.Add(chain)
	}
	f.Add([]byte("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n"))
	f.Fuzz(func(t *testing.T, chain []byte) {
		certs, err := parseChain(chain)
		if err == nil && (len(certs) < 2 || len(certs) > MaxChainCerts) {
			t.Fatalf("%d certificates accepted", len(certs))
		}
	})
}

// FuzzFwid: the DiceTcbInfo (Blackwell) / TcbInfo (Hopper) extension decoders.
func FuzzFwid(f *testing.F) {
	for _, n := range fuzzCaptures {
		_, chain, _ := fixtures.GPU(f, n)
		b, _ := pem.Decode(chain)
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			f.Fatal(err)
		}
		for _, e := range c.Extensions {
			if e.Id.Equal(oidTcgDiceTcbInfoAlias) || e.Id.Equal(oidTcgDiceTcbInfo) {
				f.Add(e.Value)
			}
		}
	}
	f.Fuzz(func(t *testing.T, der []byte) {
		d, err := firstFwidFromDiceTcbInfo(der)
		if err == nil && len(d) == 0 {
			t.Fatal("empty FWID accepted")
		}
		c := &x509.Certificate{Extensions: nil}
		c.Extensions = append(c.Extensions, pkixExt(oidTcgDiceTcbInfo, der))
		if s, err := fwidFromCert(c); err == nil && len(s) != 96 {
			t.Fatalf("Hopper FWID of %d hex digits", len(s))
		}
	})
}

// FuzzVbiosVersion: the opaque VBIOS version field.
func FuzzVbiosVersion(f *testing.F) {
	f.Add([]byte{0x00, 0x03, 0x00, 0x6a, 0x02, 0x98, 0x00, 0x00})
	f.Add([]byte{1, 2, 3, 4, 5})
	f.Fuzz(func(t *testing.T, raw []byte) {
		d, s, err := vbiosVersion(raw)
		if err == nil && (len(d) != 14 || len(s) != 10) {
			t.Fatalf("version %q suffix %q", d, s)
		}
	})
}

func pkixExt(id asn1.ObjectIdentifier, v []byte) pkix.Extension {
	return pkix.Extension{Id: id, Value: v}
}
