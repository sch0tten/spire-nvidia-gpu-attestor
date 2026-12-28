package snp

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/google/go-sev-guest/kds"
	spb "github.com/google/go-sev-guest/proto/sevsnp"
	"github.com/google/go-sev-guest/verify/trust"
)

// MaxCRLSize bounds one CRL file (AMD's are under 1 KiB while nothing is revoked).
const MaxCRLSize = 1 << 20

// CRL is AMD's certificate revocation list for one product line, issued and signed by that line's ARK. It lists the
// intermediate keys AMD has revoked: the ASK that signs VCEKs (and the ASVK that signs VLEKs). AMD publishes no list of
// revoked VCEKs: a chip's key changes with its TCB, it is not revoked one by one, so this check covers the ASK only
// (docs/DESIGN.md §14).
//
// The list is a file the operator fetches (cmd/snp-crl), like Intel's collateral: the server makes no network call.
// Its signature is verified when it is loaded; at every attestation it must be current and must not list the ASK.
type CRL struct {
	list *x509.RevocationList
	ark  *x509.Certificate // the certificate the list's signature was verified with
}

// Extensions of RFC 5280 §5.2 and §5.3 that change what a list or an entry means.
var (
	oidDeltaCRLIndicator        = asn1.ObjectIdentifier{2, 5, 29, 27}
	oidIssuingDistributionPoint = asn1.ObjectIdentifier{2, 5, 29, 28}
	oidCertificateIssuer        = asn1.ObjectIdentifier{2, 5, 29, 29}
)

// ParseCRL parses a CRL (DER, or PEM "X509 CRL") and verifies that ark issued and signed it. The list must be a
// complete list of the ARK's own revocations: a delta list, a list for one distribution point, an indirect list
// (entries about another issuer's certificates) and any critical extension are refused, because each would make
// "the serial is not on the list" mean something else than "AMD has not revoked it".
func ParseCRL(raw []byte, ark *x509.Certificate) (*CRL, error) {
	if len(raw) > MaxCRLSize {
		return nil, fmt.Errorf("CRL is %d bytes, limit %d", len(raw), MaxCRLSize)
	}
	if blk, rest := pem.Decode(raw); blk != nil {
		if blk.Type != "X509 CRL" {
			return nil, fmt.Errorf("PEM block %q is not a CRL", blk.Type)
		}
		if len(bytes.TrimSpace(rest)) != 0 {
			return nil, errors.New("data after the PEM CRL")
		}
		raw = blk.Bytes
	}
	var outer asn1.RawValue
	if rest, err := asn1.Unmarshal(raw, &outer); err != nil {
		return nil, fmt.Errorf("parse CRL: %w", err)
	} else if len(rest) != 0 {
		return nil, fmt.Errorf("%d bytes of data after the CRL", len(rest))
	}
	list, err := x509.ParseRevocationList(raw)
	if err != nil {
		return nil, fmt.Errorf("parse CRL: %w", err)
	}
	if !bytes.Equal(list.RawIssuer, ark.RawSubject) {
		return nil, fmt.Errorf("CRL issuer %q is not the ARK %q", list.Issuer.String(), ark.Subject.String())
	}
	if err := list.CheckSignatureFrom(ark); err != nil {
		return nil, fmt.Errorf("CRL is not signed by the ARK %q: %w", ark.Subject.CommonName, err)
	}
	if list.NextUpdate.IsZero() || !list.NextUpdate.After(list.ThisUpdate) {
		return nil, fmt.Errorf("CRL has no usable validity window (thisUpdate %s, nextUpdate %s)",
			list.ThisUpdate.UTC().Format(time.RFC3339), list.NextUpdate.UTC().Format(time.RFC3339))
	}
	for _, e := range list.Extensions {
		switch {
		case e.Id.Equal(oidDeltaCRLIndicator):
			return nil, errors.New("this is a delta CRL: it lists changes, not every revoked certificate")
		case e.Id.Equal(oidIssuingDistributionPoint):
			return nil, errors.New("this CRL is for one distribution point (issuingDistributionPoint): it may not cover the ASK")
		case e.Critical:
			return nil, fmt.Errorf("CRL has a critical extension this verifier does not know (%v)", e.Id)
		}
	}
	for _, entry := range list.RevokedCertificateEntries {
		for _, e := range entry.Extensions {
			if e.Id.Equal(oidCertificateIssuer) || e.Critical {
				return nil, fmt.Errorf("the CRL entry for serial %#x has an extension this verifier does not apply (%v)", entry.SerialNumber, e.Id)
			}
		}
	}
	return &CRL{list: list, ark: ark}, nil
}

// LoadCRL reads a CRL file and verifies it against the ARK (DER).
func LoadCRL(path string, arkDER []byte) (*CRL, error) {
	ark, err := x509.ParseCertificate(arkDER)
	if err != nil {
		return nil, fmt.Errorf("ARK: %w", err)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, MaxCRLSize+1))
	if err != nil {
		return nil, err
	}
	c, err := ParseCRL(raw, ark)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// Window returns the list's thisUpdate and nextUpdate: it is current from the first up to, not including, the second.
func (c *CRL) Window() (thisUpdate, nextUpdate time.Time) {
	return c.list.ThisUpdate, c.list.NextUpdate
}

// Issuer returns the issuing ARK's common name.
func (c *CRL) Issuer() string { return c.list.Issuer.CommonName }

// Entries returns the number of revoked certificates the list names.
func (c *CRL) Entries() int { return len(c.list.RevokedCertificateEntries) }

// Current refuses when the list is not current at now.
func (c *CRL) Current(now time.Time) error {
	if now.Before(c.list.ThisUpdate) {
		return fmt.Errorf("AMD's CRL is not valid before %s (the clock says %s)",
			c.list.ThisUpdate.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	}
	if !now.Before(c.list.NextUpdate) {
		return fmt.Errorf("AMD's CRL is not current: its nextUpdate was %s; fetch it again (snp-crl fetch) and restart the server",
			c.list.NextUpdate.UTC().Format(time.RFC3339))
	}
	return nil
}

// Check refuses when the list is not current at now, when cert was not issued by the list's issuer (the list then says
// nothing about it), or when the list names cert's serial number. cert is the ASK.
func (c *CRL) Check(cert *x509.Certificate, now time.Time) error {
	if err := c.Current(now); err != nil {
		return err
	}
	return c.Revoked(cert)
}

// Revoked refuses when cert was not issued by the list's issuer, or when the list names cert's serial number,
// whether or not the list is current: a revocation does not lapse with the list that announced it.
func (c *CRL) Revoked(cert *x509.Certificate) error {
	if !bytes.Equal(cert.RawIssuer, c.list.RawIssuer) {
		return fmt.Errorf("%q was issued by %q, the CRL by %q: the list does not cover it",
			cert.Subject.CommonName, cert.Issuer.CommonName, c.list.Issuer.CommonName)
	}
	for _, e := range c.list.RevokedCertificateEntries {
		if e.SerialNumber != nil && e.SerialNumber.Cmp(cert.SerialNumber) == 0 {
			return fmt.Errorf("AMD revoked %q (serial %#x) on %s, reason code %d", cert.Subject.CommonName, cert.SerialNumber,
				e.RevocationTime.UTC().Format(time.RFC3339), e.ReasonCode)
		}
	}
	return nil
}

// CRLSubject returns the ARK that must have signed the revocation list and the ASK the list must not name: the
// ARK and ASK of the chain v's reports are verified against.
//
// That chain is not simply the configured ASK and ARK files. For Milan, Genoa and Turin reports go-sev-guest
// verifies the VCEK against its built-in ARK and ASK of the product line and never looks at the certificates
// handed to it (verify.SnpAttestation); only the Siena/Bergamo path of this package compares them. A list verified
// against, and looked up for, whatever the files hold would therefore say nothing about the key that signed the
// VCEK: files of another product line, or a self-made ARK with its own list, would pass. So the revocation check is
// tied to the built-in chain: the configured ARK and ASK must be the built-in ones of the product line, and the
// configured VCEK must carry that ASK's signature.
func (v *CertVerifier) CRLSubject() (ark, ask *x509.Certificate, err error) {
	if v.Product == spb.SevProduct_SEV_PRODUCT_UNKNOWN {
		return nil, nil, errors.New("the AMD product line is not set: a revocation list is the list of one product line")
	}
	ark, ask, err = BuiltinChain(v.Product)
	if err != nil {
		return nil, nil, err
	}
	line := kds.ProductLine(&spb.SevProduct{Name: v.Product})
	if !bytes.Equal(v.Ark, ark.Raw) {
		return nil, nil, fmt.Errorf("the configured ARK is not AMD's ARK of product line %s (%q): the revocation list is "+
			"verified against the ARK the reports are verified against", line, ark.Subject.CommonName)
	}
	if !bytes.Equal(v.Ask, ask.Raw) {
		return nil, nil, fmt.Errorf("the configured ASK is not AMD's ASK of product line %s (%q, serial %#x): the revocation "+
			"check covers the ASK the reports are verified against (a VLEK's ASVK is not supported)", line, ask.Subject.CommonName, ask.SerialNumber)
	}
	vcek, err := x509.ParseCertificate(v.Vcek)
	if err != nil {
		return nil, nil, fmt.Errorf("VCEK: %w", err)
	}
	if err := vcek.CheckSignatureFrom(ask); err != nil {
		return nil, nil, fmt.Errorf("the configured VCEK is not signed by AMD's ASK of product line %s (%q): %w", line, ask.Subject.CommonName, err)
	}
	return ark, ask, nil
}

// UseCRL makes v check list at every Verify. It refuses a list that was not verified against the ARK of v's chain
// (CRLSubject), and a list that names the ASK of v's chain whether or not the list is still current: an expired
// list that revokes the ASK is a reason to stop, not a reason to warn. Whether the list is current is the caller's
// to report (CRL.Current); Verify refuses every report while it is not.
func (v *CertVerifier) UseCRL(list *CRL) error {
	ark, ask, err := v.CRLSubject()
	if err != nil {
		return err
	}
	if list == nil || list.ark == nil || !bytes.Equal(list.ark.Raw, ark.Raw) {
		return fmt.Errorf("the CRL was not verified against the ARK %q the reports are verified against", ark.Subject.CommonName)
	}
	if err := list.Revoked(ask); err != nil {
		return err
	}
	v.CRL = list
	return nil
}

// BuiltinChain returns go-sev-guest's built-in ARK and ASK of a product line (the ones every attestation must chain
// to), for tools that verify a CRL without the operator's certificate files.
func BuiltinChain(product spb.SevProduct_SevProductName) (ark, ask *x509.Certificate, err error) {
	line := kds.ProductLine(&spb.SevProduct{Name: product})
	roots, ok := trust.DefaultRootCerts[line]
	if !ok || roots.ProductCerts == nil || roots.ProductCerts.Ark == nil || roots.ProductCerts.Ask == nil {
		return nil, nil, fmt.Errorf("no built-in AMD roots for product line %q", line)
	}
	return roots.ProductCerts.Ark, roots.ProductCerts.Ask, nil
}

// CRLURL returns where AMD publishes the CRL that covers ask: the certificate's CRL distribution point on AMD's Key
// Distribution Service (https://kdsintf.amd.com/vcek/v1/<product line>/crl).
func CRLURL(ask *x509.Certificate) (string, error) {
	if len(ask.CRLDistributionPoints) != 1 {
		return "", fmt.Errorf("%q names %d CRL distribution points, want 1", ask.Subject.CommonName, len(ask.CRLDistributionPoints))
	}
	u, err := url.Parse(ask.CRLDistributionPoints[0])
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", fmt.Errorf("CRL distribution point %q is not an https URL", ask.CRLDistributionPoints[0])
	}
	return u.String(), nil
}

// FetchCRL downloads a CRL (DER) with c. The bytes are not trusted for having come over this channel: ParseCRL
// verifies the ARK's signature.
func FetchCRL(ctx context.Context, c *http.Client, u string) ([]byte, error) {
	if pu, err := url.Parse(u); err != nil || pu.Scheme != "https" || pu.Host == "" {
		return nil, fmt.Errorf("%q is not an https URL", u)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: HTTP %d", u, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxCRLSize+1))
	if err != nil {
		return nil, err
	}
	if len(body) > MaxCRLSize {
		return nil, fmt.Errorf("GET %s: response over %d bytes", u, MaxCRLSize)
	}
	return body, nil
}
