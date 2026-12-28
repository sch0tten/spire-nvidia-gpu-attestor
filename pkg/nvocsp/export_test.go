package nvocsp

import (
	"crypto/x509"
	"encoding/asn1"
	"testing"
)

// EmbeddedCertificates returns the certificates a response carries (for the tests on NVIDIA's real responses).
func EmbeddedCertificates(t testing.TB, raw []byte) []*x509.Certificate {
	t.Helper()
	var outer ocspResponse
	if _, err := asn1.Unmarshal(raw, &outer); err != nil {
		t.Fatal(err)
	}
	var basic basicResponse
	if _, err := asn1.Unmarshal(outer.Response.Response, &basic); err != nil {
		t.Fatal(err)
	}
	var out []*x509.Certificate
	for _, e := range basic.Certificates {
		c, err := x509.ParseCertificate(e.FullBytes)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
	return out
}
