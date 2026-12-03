package tdx

import (
	"crypto/x509"
	"fmt"
	"strings"
	"time"

	"github.com/google/go-tdx-guest/abi"
	"github.com/google/go-tdx-guest/pcs"
	"github.com/google/go-tdx-guest/verify"
)

// Platform names the collateral a quote needs: its PCK certificate's FMSPC and the CA that issued it ("platform"
// or "processor"). Nothing is verified: this only says which collateral to fetch (Verify checks everything,
// including that the FMSPC matches the collateral used).
func Platform(raw []byte) (fmspc, ca string, err error) {
	if len(raw) < MinQuoteSize || len(raw) > MaxQuoteSize {
		return "", "", fmt.Errorf("TDX quote is %d bytes (%d-%d)", len(raw), MinQuoteSize, MaxQuoteSize)
	}
	q, err := abi.QuoteToProto(raw)
	if err != nil {
		return "", "", fmt.Errorf("parse TDX quote: %w", err)
	}
	chain, err := verify.ExtractChainFromQuote(q)
	if err != nil {
		return "", "", fmt.Errorf("TDX quote PCK chain: %w", err)
	}
	ext, err := pcs.PckCertificateExtensions(chain.PCKCertificate)
	if err != nil {
		return "", "", fmt.Errorf("TDX quote PCK certificate: %w", err)
	}
	switch cn := chain.PCKCertificate.Issuer.CommonName; {
	case strings.Contains(cn, "Platform CA"):
		ca = "platform"
	case strings.Contains(cn, "Processor CA"):
		ca = "processor"
	default:
		return "", "", fmt.Errorf("PCK certificate issuer %q is neither the platform nor the processor CA", cn)
	}
	return strings.ToLower(ext.FMSPC), ca, nil
}

// Check runs the checks LoadStore runs on one bundle: format, URLs, issuer chains to roots, document types and
// FMSPC. It does not look at nextUpdate (Store.NextUpdate does).
func (b *Bundle) Check(roots *x509.CertPool) error {
	_, err := check(b, roots)
	return err
}

// NextUpdate is the earliest nextUpdate of one bundle's documents (see Store.NextUpdate).
func (b *Bundle) NextUpdate(roots *x509.CertPool) (time.Time, string, error) {
	l, err := check(b, roots)
	if err != nil {
		return time.Time{}, "", err
	}
	t, what := (&Store{byFMSPC: map[string]*loaded{b.FMSPC: l}}).NextUpdate()
	return t, what, nil
}
