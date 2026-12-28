// Package snp verifies an AMD SEV-SNP attestation report with google/go-sev-guest: the report signature by the
// VCEK, the VCEK -> ASK -> ARK chain against AMD's roots built into go-sev-guest, and report_data equal to the value
// the server expects. VCEK/ASK/ARK come from the operator (an offline store), and so does AMD's revocation list when
// one is configured (crl.go): nothing here fetches from AMD's KDS during an attestation.
package snp

import (
	"bytes"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/google/go-sev-guest/abi"
	"github.com/google/go-sev-guest/kds"
	spb "github.com/google/go-sev-guest/proto/sevsnp"
	"github.com/google/go-sev-guest/verify"
	"github.com/google/go-sev-guest/verify/trust"
)

// Result holds the verified report's facts used for selectors and node identity.
type Result struct {
	Measurement string // hex, 48 bytes
	Policy      abi.SnpPolicy
	PolicyRaw   uint64
	ChipID      string // hex, 64 bytes
	ReportID    string // hex, 32 bytes: per guest launch
	ReportedTCB uint64
	Vmpl        uint32
	// Launch identity fields, all in the VCEK-signed report; zero unless the launch set them. All are launch inputs
	// supplied by whoever launches the guest: HostData is a label the PSP copies without interpreting it; the ID-block
	// fields are present when the guest was launched with an ID block signed by an ID key (and optionally an author
	// key), which the PSP checks against the launch digest: it shows who approved the measurement, not the image.
	HostData        string // hex, 32 bytes
	IDKeyDigest     string // hex, 48 bytes
	AuthorKeyDigest string // hex, 48 bytes
	FamilyID        string // hex, 16 bytes
	ImageID         string // hex, 16 bytes
}

// IdentityZero reports whether the launch set neither host_data nor an ID block (every such field zero). Those fields
// are launch inputs and never name the guest image themselves; only the launch measurement of a measured direct boot
// does (docs/DESIGN.md §1).
func (r *Result) IdentityZero() bool {
	for _, h := range []string{r.HostData, r.IDKeyDigest, r.AuthorKeyDigest, r.FamilyID, r.ImageID} {
		if strings.Trim(h, "0") != "" {
			return false
		}
	}
	return true
}

// Verifier is the interface the server plugin uses, so tests can substitute it.
type Verifier interface {
	Verify(rawReport []byte, expectedReportData []byte) (*Result, error)
}

// CertVerifier verifies against a fixed VCEK/ASK/ARK set (offline store for one chip and TCB).
type CertVerifier struct {
	Vcek, Ask, Ark []byte // DER
	// Product is required for chips go-sev-guest does not recognise by CPUID: v0.15.0 maps family 0x19 only to
	// Milan (model 0x01) and Genoa (0x11), so Siena/Bergamo (model 0xA0) come out UNKNOWN. Siena uses Genoa's ARK/ASK.
	Product spb.SevProduct_SevProductName
	// CRL is AMD's revocation list for the product line (nil: no revocation check). When set, every attestation
	// requires it to be current and the ASK not to be on it (crl.go).
	CRL *CRL
	// Clock gives the time used for certificate validity and for the CRL's window (nil: time.Now).
	Clock func() time.Time
}

func readDER(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if b, _ := pem.Decode(raw); b != nil {
		return b.Bytes, nil
	}
	return raw, nil
}

// NewCertVerifierFromFiles loads PEM or DER certificates.
func NewCertVerifierFromFiles(vcek, ask, ark string, product spb.SevProduct_SevProductName) (*CertVerifier, error) {
	v := &CertVerifier{Product: product}
	var err error
	if v.Vcek, err = readDER(vcek); err != nil {
		return nil, err
	}
	if v.Ask, err = readDER(ask); err != nil {
		return nil, err
	}
	if v.Ark, err = readDER(ark); err != nil {
		return nil, err
	}
	for _, d := range [][]byte{v.Vcek, v.Ask, v.Ark} {
		if _, err := x509.ParseCertificate(d); err != nil {
			return nil, fmt.Errorf("certificate: %w", err)
		}
	}
	return v, nil
}

// ProductByName maps a config string to the go-sev-guest product.
func ProductByName(name string) (spb.SevProduct_SevProductName, error) {
	switch name {
	case "milan":
		return spb.SevProduct_SEV_PRODUCT_MILAN, nil
	case "genoa", "siena", "bergamo": // Siena/Bergamo are signed under Genoa's ARK/ASK
		return spb.SevProduct_SEV_PRODUCT_GENOA, nil
	case "turin":
		return spb.SevProduct_SEV_PRODUCT_TURIN, nil
	}
	return spb.SevProduct_SEV_PRODUCT_UNKNOWN, fmt.Errorf("unknown AMD product %q", name)
}

// Verify checks the report and that report_data equals expectedReportData (64 bytes).
func (v *CertVerifier) Verify(raw []byte, expectedReportData []byte) (*Result, error) {
	if len(raw) != abi.ReportSize {
		return nil, fmt.Errorf("SNP report is %d bytes, want %d", len(raw), abi.ReportSize)
	}
	rep, err := abi.ReportToProto(raw)
	if err != nil {
		return nil, fmt.Errorf("parse SNP report: %w", err)
	}
	att := &spb.Attestation{
		Report:           rep,
		CertificateChain: &spb.CertificateChain{VcekCert: v.Vcek, AskCert: v.Ask, ArkCert: v.Ark},
	}
	now := time.Now()
	if v.Clock != nil {
		now = v.Clock()
	}
	fms := rep.GetCpuid1EaxFms()
	if fms != 0 && abi.SevProductFromCpuid1Eax(fms).Name == spb.SevProduct_SEV_PRODUCT_UNKNOWN {
		// go-sev-guest v0.15.0 derives the product line from the report's CPUID before looking at Options.Product,
		// and maps Siena/Bergamo (family 0x19 model 0xA0) to "Unknown": verify.SnpAttestation then fails for every
		// such report. Same root cause as project-oak/oak#5081. Use the configured product with the same checks.
		if err := v.verifyUnknownCPUID(raw, rep, now); err != nil {
			return nil, fmt.Errorf("SNP report verification (configured product): %w", err)
		}
	} else {
		opts := &verify.Options{DisableCertFetching: true, Now: now}
		if v.Product != spb.SevProduct_SEV_PRODUCT_UNKNOWN {
			opts.Product = &spb.SevProduct{Name: v.Product}
		}
		if err := verify.SnpAttestation(att, opts); err != nil {
			return nil, fmt.Errorf("SNP report verification: %w", err)
		}
	}
	if v.CRL != nil {
		// After the chain check. The ASK looked up is the one of the chain that verified the VCEK, which is
		// go-sev-guest's built-in chain of the product line and not necessarily what the certificate files hold
		// (CRLSubject), and the list must carry the signature of that chain's ARK.
		ark, ask, err := v.CRLSubject()
		if err != nil {
			return nil, fmt.Errorf("SNP revocation check: %w", err)
		}
		if v.CRL.ark == nil || !bytes.Equal(v.CRL.ark.Raw, ark.Raw) {
			return nil, fmt.Errorf("SNP revocation check: the CRL was not verified against the ARK %q the reports are verified against",
				ark.Subject.CommonName)
		}
		if err := v.CRL.Check(ask, now); err != nil {
			return nil, fmt.Errorf("SNP revocation check: %w", err)
		}
	}
	if len(expectedReportData) != abi.ReportDataSize || !bytes.Equal(rep.ReportData, expectedReportData) {
		return nil, fmt.Errorf("SNP report_data does not match the expected binding value (got %s, want %s)",
			hexPrefix(rep.ReportData), hexPrefix(expectedReportData))
	}
	pol, err := abi.ParseSnpPolicy(rep.Policy)
	if err != nil {
		return nil, fmt.Errorf("SNP policy: %w", err)
	}
	return &Result{
		Measurement:     hex.EncodeToString(rep.Measurement),
		Policy:          pol,
		PolicyRaw:       rep.Policy,
		ChipID:          hex.EncodeToString(rep.ChipId),
		ReportID:        hex.EncodeToString(rep.ReportId),
		ReportedTCB:     rep.ReportedTcb,
		Vmpl:            rep.Vmpl,
		HostData:        hex.EncodeToString(rep.HostData),
		IDKeyDigest:     hex.EncodeToString(rep.IdKeyDigest),
		AuthorKeyDigest: hex.EncodeToString(rep.AuthorKeyDigest),
		FamilyID:        hex.EncodeToString(rep.FamilyId),
		ImageID:         hex.EncodeToString(rep.ImageId),
	}, nil
}

// verifyUnknownCPUID performs go-sev-guest's essential checks for a chip it cannot identify by CPUID, using the
// operator-configured product: ARK and ASK must be go-sev-guest's built-in roots for that product line, the chain
// VCEK -> ASK -> ARK must verify, the report signature must verify with the VCEK, and the VCEK's HWID and TCB
// extensions must equal the report's chip_id and reported_tcb.
func (v *CertVerifier) verifyUnknownCPUID(raw []byte, rep *spb.Report, now time.Time) error {
	if v.Product == spb.SevProduct_SEV_PRODUCT_UNKNOWN {
		return errors.New("the chip is not recognised by CPUID: set the AMD product (e.g. siena -> genoa)")
	}
	line := kds.ProductLine(&spb.SevProduct{Name: v.Product})
	roots, ok := trust.DefaultRootCerts[line]
	if !ok || roots.ProductCerts == nil || roots.ProductCerts.Ark == nil || roots.ProductCerts.Ask == nil {
		return fmt.Errorf("no built-in AMD roots for product line %q", line)
	}
	vcek, err := x509.ParseCertificate(v.Vcek)
	if err != nil {
		return err
	}
	ask, err := x509.ParseCertificate(v.Ask)
	if err != nil {
		return err
	}
	ark, err := x509.ParseCertificate(v.Ark)
	if err != nil {
		return err
	}
	if !bytes.Equal(ark.Raw, roots.ProductCerts.Ark.Raw) || !bytes.Equal(ask.Raw, roots.ProductCerts.Ask.Raw) {
		return fmt.Errorf("ARK/ASK are not the built-in %s roots", line)
	}
	if err := ask.CheckSignatureFrom(ark); err != nil {
		return fmt.Errorf("ASK not signed by ARK: %w", err)
	}
	if err := vcek.CheckSignatureFrom(ask); err != nil {
		return fmt.Errorf("VCEK not signed by ASK: %w", err)
	}
	if now.Before(vcek.NotBefore) || now.After(vcek.NotAfter) {
		return errors.New("VCEK outside its validity period")
	}
	if err := verify.SnpReportSignature(raw, vcek); err != nil {
		return fmt.Errorf("report signature: %w", err)
	}
	ext, err := kds.VcekCertificateExtensions(vcek)
	if err != nil {
		return fmt.Errorf("VCEK extensions: %w", err)
	}
	if !bytes.Equal(ext.HWID, rep.ChipId) {
		return errors.New("VCEK HWID does not match the report chip_id")
	}
	if uint64(ext.TCBVersion) != rep.ReportedTcb {
		return fmt.Errorf("VCEK TCB %#x does not match the report's reported_tcb %#x", uint64(ext.TCBVersion), rep.ReportedTcb)
	}
	return nil
}

// hexPrefix shows a binding value in a refusal: its first 8 bytes in hex, "…" when there are more.
func hexPrefix(b []byte) string {
	if len(b) > 8 {
		return hex.EncodeToString(b[:8]) + "…"
	}
	return hex.EncodeToString(b)
}
