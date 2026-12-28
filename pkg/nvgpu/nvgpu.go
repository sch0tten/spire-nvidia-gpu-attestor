// Package nvgpu verifies one NVIDIA GPU's confidential-computing attestation evidence (Blackwell GB202 and Hopper
// GH100, both tested on real evidence; SPDM 1.1 GET_MEASUREMENTS request + response as returned by NVML) without any
// call to NVIDIA:
//
//   - the report signature (ECDSA P-384 over SHA-384 of request || response-without-signature) by the leaf key;
//   - the certificate chain up to the pinned NVIDIA Device Identity CA (embedded, same root Trustee pins);
//   - the FWID in the leaf certificate equals the FWID in the report's signed opaque data;
//   - the request nonce equals the expected nonce.
//
// The report's opaque data is accepted in both of NVIDIA's layouts: the legacy one (type, size, data entries) and
// NVDAOD (a 12-byte header, then type, value type, size, data entries), with NVIDIA's bounds (opaque.go).
//
// Everything it returns is derived from signed bytes. The architecture and the RIM ids come from signed fields of the
// report and certificates, never from a label supplied by the attester.
package nvgpu

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha512"
	"crypto/x509"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"strings"
	"time"
)

const (
	requestLen   = 37 // SPDM 1.1 GET_MEASUREMENTS request: 4 header + 32 nonce + 1 slot
	signatureLen = 96 // raw ECDSA P-384 r || s
	nonceLen     = 32
	// measurementOpAll is the GET_MEASUREMENTS request's Param2 (measurement operation) that asks for every
	// measurement block. 0 asks for the number of blocks and 1-0xFE for one block by index: a response to either is
	// signed like any other but does not hold the device's measurements, so only this value is accepted.
	measurementOpAll = 0xFF
	// attrSignatureRequested is bit 0 of the request's Param1: the requester asks for a signed response. A device
	// signs only when it is set, so a signed report without it is not one a device produced for this request.
	attrSignatureRequested = 0x01
)

// The identity strings of the signed opaque data (chip, project, project SKU, chip SKU, driver version) become RIM
// ids, selector values and parts of refusal reasons, so they are held to the characters of NVIDIA's RIM ids, and the
// RIM ids built from them to the form the RIM service uses (pkg/refvals asks for no other).
var (
	identityForm = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	rimIDForm    = regexp.MustCompile(`^NV_[A-Za-z0-9_.-]{1,120}$`)
)

// Input bounds. NVML returns the report in an 8 KiB buffer (NVML_CC_GPU_ATTESTATION_REPORT_SIZE) and the attestation
// chain in a 5 KiB one (NVML_CC_GPU_CERT_CHAIN_SIZE); real Blackwell evidence is 4,140 and 4,903 bytes with 5
// certificates. Anything larger is refused before parsing.
const (
	MaxReportSize    = 8 << 10
	MaxCertChainSize = 16 << 10
	MaxChainCerts    = 8
)

// Opaque-data TLV types (NVIDIA layout, as in Trustee's report parser and the lab's spdm.py).
const (
	opDriverVersion = 3
	opVbiosVersion  = 6
	opChipSKU       = 15
	opProject       = 17
	opProjectSKU    = 18
	opMsrsCount     = 12
	opFwid          = 20
	opSwitchPDI     = 22
	opVersion       = 34
	opChipInfo      = 35
)

//go:embed nvidia_device_root.pem
var nvidiaRootPEM []byte

// Evidence is what the agent sends for one GPU: the raw NVML attestation report and the PEM certificate chain
// (leaf first) from nvmlDeviceGetConfComputeGpuCertificate's attestation chain.
//
// OCSP is optional: NVIDIA's OCSP responses for the chain's certificates between the leaf and the root, in chain
// order, as the agent fetched them for this attestation (DER; pkg/nvocsp). Verify does not look at them; the
// revocation check is pkg/gpuattest's, on the chain Verify returns.
type Evidence struct {
	Report    []byte   `json:"report"`
	CertChain []byte   `json:"cert_chain"`
	OCSP      [][]byte `json:"ocsp,omitempty"`
}

// Result is a verified GPU: every field comes from signed data.
type Result struct {
	Measurements  map[int]string // SPDM block index -> digest (hex)
	VbiosVersion  string         // e.g. 98.02.6a.00.03
	DriverVersion string         // e.g. 615.71.09
	ChipInfo      string         // e.g. GB202
	Project       string
	ProjectSKU    string
	ChipSKU       string
	Arch          string // derived from the signed chip info (GB* -> blackwell, GH* -> hopper)
	VbiosRimID    string // NVIDIA RIM id scheme, e.g. NV_GPU_VBIOS_G153_0520_865_98026A0003
	DriverRimID   string // e.g. NV_GPU_CC_DRIVER_GB202_615.71.09
	Fwid          string
	LeafSerial    string // serialNumber of the leaf (GSP FMC alias) certificate
	DeviceID      string // serialNumber of the leaf's verified issuer (GSP BROM, the device identity): one per card
	// Chain is the verified certificate chain: the leaf, the device identity certificate, NVIDIA's intermediate CAs
	// and the pinned root (the verifier's own copy, whatever the evidence sent as its last certificate). The
	// revocation check (pkg/nvocsp) is made on these certificates.
	Chain []*x509.Certificate
	// OpaqueFormat is the layout of the signed opaque data: legacy, or NVDAOD with its header version.
	OpaqueFormat OpaqueFormat
	// OpaqueVersion is the opaque-data version NVIDIA's SDK gates on: the NVDAOD header's major version, or in the
	// legacy layout the value of field 34 (0 when absent). Never above MaxOpaqueVersion.
	OpaqueVersion uint64
	// Opaque holds every signed opaque field by type, with its value type (always 0 in the legacy layout). Min-SVN
	// fields (value type MinSVNValueType) are appraised by pkg/refvals.
	Opaque map[uint16]OpaqueField
}

// Verifier holds the trusted root; Clock gives the time used for certificate validity (nil: time.Now).
type Verifier struct {
	Roots *x509.CertPool
	Clock func() time.Time
}

// NewVerifier returns a verifier that trusts only the embedded NVIDIA Device Identity CA.
func NewVerifier() (*Verifier, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(nvidiaRootPEM) {
		return nil, errors.New("embedded NVIDIA root does not parse")
	}
	return &Verifier{Roots: pool}, nil
}

type parsed struct {
	nonce        []byte
	measurements map[int]string
	opaque       map[uint16][]byte
	valueType    map[uint16]uint16 // NVDAOD value type per opaque field (0 in the legacy layout)
	format       OpaqueFormat
	version      uint64
	signed       []byte
	sig          []byte
}

func parse(report []byte) (*parsed, error) {
	if len(report) > MaxReportSize {
		return nil, fmt.Errorf("report is %d bytes, limit %d", len(report), MaxReportSize)
	}
	if len(report) < requestLen+8+signatureLen {
		return nil, errors.New("report too short")
	}
	if report[1] != 0xE0 {
		return nil, fmt.Errorf("request code %#x is not GET_MEASUREMENTS", report[1])
	}
	if report[2]&attrSignatureRequested == 0 {
		return nil, fmt.Errorf("request attributes %#x do not ask for a signature", report[2])
	}
	if report[3] != measurementOpAll {
		return nil, fmt.Errorf("request measurement operation %#x does not ask for all measurements (%#x): a response "+
			"to it does not hold the device's measurement blocks", report[3], measurementOpAll)
	}
	p := &parsed{nonce: report[4 : 4+nonceLen], measurements: map[int]string{}}
	r := report[requestLen:]
	if r[1] != 0x60 {
		return nil, fmt.Errorf("response code %#x is not MEASUREMENTS", r[1])
	}
	nblocks := int(r[4])
	recLen := int(r[5]) | int(r[6])<<8 | int(r[7])<<16
	o := 8
	if o+recLen > len(r) {
		return nil, errors.New("measurement record overflows the report")
	}
	rec := r[o : o+recLen]
	for i := 0; i < len(rec); {
		if i+4 > len(rec) {
			return nil, errors.New("truncated measurement block header")
		}
		index := int(rec[i])
		size := int(binary.LittleEndian.Uint16(rec[i+2:]))
		if i+4+size > len(rec) || size < 3 {
			return nil, errors.New("truncated measurement block")
		}
		blk := rec[i+4 : i+4+size] // DMTF: value type (1), value size (2), value
		vsize := int(binary.LittleEndian.Uint16(blk[1:]))
		if 3+vsize > len(blk) {
			return nil, errors.New("truncated DMTF measurement value")
		}
		if _, dup := p.measurements[index]; dup {
			return nil, fmt.Errorf("duplicate measurement block %d", index)
		}
		p.measurements[index] = hex.EncodeToString(blk[3 : 3+vsize])
		i += 4 + size
	}
	if len(p.measurements) != nblocks {
		return nil, fmt.Errorf("%d blocks parsed, header says %d", len(p.measurements), nblocks)
	}
	o += recLen + nonceLen // skip the responder nonce
	if o+2 > len(r) {
		return nil, errors.New("truncated opaque length")
	}
	olen := int(binary.LittleEndian.Uint16(r[o:]))
	o += 2
	if o+olen+signatureLen != len(r) {
		return nil, fmt.Errorf("unexpected trailing length: opaque %d, %d bytes left for a %d-byte signature",
			olen, len(r)-o-olen, signatureLen)
	}
	o2, err := parseOpaque(r[o : o+olen])
	if err != nil {
		return nil, err
	}
	p.opaque, p.valueType, p.format, p.version = o2.fields, o2.valueType, o2.format, o2.version
	p.signed = report[:len(report)-signatureLen]
	p.sig = report[len(report)-signatureLen:]
	return p, nil
}

func text(b []byte) string { return string(bytes.TrimRight(b, "\x00")) }

// vbiosVersion turns the 8-byte little-endian opaque value into NVIDIA's dotted form and the RIM-id suffix,
// exactly as the lab's spdm.py and Trustee's patched verifier do.
func vbiosVersion(raw []byte) (dotted, rimSuffix string, err error) {
	if len(raw) < 5 {
		return "", "", errors.New("vbios version field too short")
	}
	rev := make([]byte, len(raw))
	for i := range raw {
		rev[i] = raw[len(raw)-1-i]
	}
	h := hex.EncodeToString(rev)
	if len(h) < 16 {
		return "", "", errors.New("vbios version field too short")
	}
	vb := strings.ToUpper(h[8:16] + h[6:8])
	parts := []string{vb[0:2], vb[2:4], vb[4:6], vb[6:8], vb[8:10]}
	return strings.ToLower(strings.Join(parts, ".")), vb, nil
}

// hopperChip returns "GH100" for a Hopper device identity certificate's common name ("GH100 A01 GSP BROM"), else "".
// Only Hopper is known to omit the chip-info field; any other chip without it is refused.
func hopperChip(cn string) string {
	if f := strings.Fields(cn); len(f) > 0 && f[0] == "GH100" {
		return "GH100"
	}
	return ""
}

func archFromChip(chip string) string {
	switch {
	case strings.HasPrefix(chip, "GB"):
		return "blackwell"
	case strings.HasPrefix(chip, "GH"):
		return "hopper"
	default:
		return "unknown"
	}
}

func parseChain(chainPEM []byte) ([]*x509.Certificate, error) {
	if len(chainPEM) > MaxCertChainSize {
		return nil, fmt.Errorf("certificate chain is %d bytes, limit %d", len(chainPEM), MaxCertChainSize)
	}
	var certs []*x509.Certificate
	for rest := chainPEM; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		if len(certs) == MaxChainCerts {
			return nil, fmt.Errorf("certificate chain has more than %d certificates", MaxChainCerts)
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("certificate %d: %w", len(certs), err)
		}
		certs = append(certs, c)
	}
	if len(certs) < 2 {
		return nil, fmt.Errorf("certificate chain has %d certificates, need leaf and at least one issuer", len(certs))
	}
	return certs, nil
}

// chainOf verifies certs (leaf first) to the pinned root and returns the chain found: leaf, device identity
// certificate, intermediates, root.
func (v *Verifier) chainOf(certs []*x509.Certificate) ([]*x509.Certificate, error) {
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		if !c.IsCA {
			return nil, fmt.Errorf("non-CA certificate %q above the leaf", c.Subject)
		}
		inter.AddCert(c)
	}
	now := time.Now()
	if v.Clock != nil {
		now = v.Clock()
	}
	chains, err := certs[0].Verify(x509.VerifyOptions{
		Roots: v.Roots, Intermediates: inter, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return nil, fmt.Errorf("certificate chain to the NVIDIA root: %w", err)
	}
	chain := chains[0]
	if len(chain) < 3 || chain[1].Subject.SerialNumber == "" { // leaf, device identity, ..., root
		return nil, errors.New("certificate chain has no device identity certificate with a serial number")
	}
	// The device identity is a selector value, part of agent IDs and what allowed_gpu_devices compares.
	if !identityForm.MatchString(chain[1].Subject.SerialNumber) {
		return nil, fmt.Errorf("device identity %q: want 1-64 letters, digits, '.', '_' or '-'", chain[1].Subject.SerialNumber)
	}
	// Only the certificate that issued the leaf may be a device's. NVIDIA issues a device identity certificate as a
	// CA certificate without a path length (the card issues its leaf with it at each boot), so the holder of one
	// card's key could issue further CA certificates below it, each naming any device, and the certificate above
	// the leaf would be one of those. Every device identity certificate carries a subject serial number and none of
	// NVIDIA's CA certificates does, so a certificate with one further up means the chain runs through a device.
	for _, c := range chain[2:] {
		if c.Subject.SerialNumber != "" {
			return nil, fmt.Errorf("certificate %q above the device identity certificate names a device (subject serial number %q): "+
				"a device certificate may issue the leaf only", c.Subject.CommonName, c.Subject.SerialNumber)
		}
	}
	return chain, nil
}

// VerifiedChain parses a GPU's certificate chain (PEM, leaf first) and verifies it to the pinned NVIDIA root, as
// Verify does, without a report. It returns the chain Verify would put in Result.Chain, so that an agent asks
// NVIDIA's OCSP responder about exactly the certificates the server will check.
func (v *Verifier) VerifiedChain(chainPEM []byte) ([]*x509.Certificate, error) {
	certs, err := parseChain(chainPEM)
	if err != nil {
		return nil, err
	}
	return v.chainOf(certs)
}

// Verify checks one GPU's evidence against expectedNonce (32 bytes) and returns its signed facts.
func (v *Verifier) Verify(ev Evidence, expectedNonce []byte) (*Result, error) {
	p, err := parse(ev.Report)
	if err != nil {
		return nil, fmt.Errorf("parse report: %w", err)
	}
	certs, err := parseChain(ev.CertChain)
	if err != nil {
		return nil, err
	}
	leaf := certs[0]

	// 1. signature
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("leaf key is not ECDSA")
	}
	// The report's signature is ECDSA P-384 over SHA-384, the one algorithm NVIDIA's devices use and the size the
	// report's layout fixes (96 bytes). A key on another curve is refused rather than verified with a digest cut to
	// that curve's size.
	if pub.Curve != elliptic.P384() {
		return nil, fmt.Errorf("leaf key is ECDSA %s, not P-384", pub.Curve.Params().Name)
	}
	digest := sha512.Sum384(p.signed)
	rr := new(big.Int).SetBytes(p.sig[:48])
	ss := new(big.Int).SetBytes(p.sig[48:])
	if !ecdsa.Verify(pub, digest[:], rr, ss) {
		return nil, errors.New("report signature verification failed")
	}

	// 2. chain to the pinned NVIDIA root (a root supplied in the chain is ignored)
	chain, err := v.chainOf(certs)
	if err != nil {
		return nil, err
	}
	deviceID := chain[1].Subject.SerialNumber

	// 3. FWID: leaf certificate vs signed opaque data
	certFwid, err := fwidFromCert(leaf)
	if err != nil {
		return nil, err
	}
	repFwid := hex.EncodeToString(p.opaque[opFwid])
	if repFwid == "" || certFwid != repFwid {
		return nil, fmt.Errorf("FWID mismatch: certificate %s, report %s", certFwid, repFwid)
	}

	// 4. nonce
	if len(expectedNonce) != nonceLen || !bytes.Equal(p.nonce, expectedNonce) {
		return nil, fmt.Errorf("report nonce does not match the expected nonce (got %s, want %s)", hexPrefix(p.nonce), hexPrefix(expectedNonce))
	}

	dotted, suffix, err := vbiosVersion(p.opaque[opVbiosVersion])
	if err != nil {
		return nil, err
	}
	chip := text(p.opaque[opChipInfo])
	driverRimPrefix := "NV_GPU_CC_DRIVER_"
	if _, present := p.opaque[opChipInfo]; !present {
		// Hopper reports carry no chip-info field (live H100, driver 595.91.07, 2026-12-02). The chip then comes
		// from the device identity certificate, which the chain above verified to the NVIDIA root
		// ("GH100 A01 GSP BROM"), and NVIDIA names Hopper driver RIMs NV_GPU_DRIVER_GH100_<version>.
		if chip = hopperChip(chain[1].Subject.CommonName); chip == "" {
			return nil, errors.New("report is missing a signed identity field (chip, project, SKU or driver version)")
		}
		driverRimPrefix = "NV_GPU_DRIVER_"
	}
	res := &Result{
		Measurements:  p.measurements,
		VbiosVersion:  dotted,
		DriverVersion: text(p.opaque[opDriverVersion]),
		ChipInfo:      chip,
		Project:       text(p.opaque[opProject]),
		ProjectSKU:    text(p.opaque[opProjectSKU]),
		ChipSKU:       text(p.opaque[opChipSKU]),
		Fwid:          repFwid,
		LeafSerial:    leaf.Subject.SerialNumber,
		DeviceID:      deviceID,
		Chain:         chain,
		OpaqueFormat:  p.format,
		OpaqueVersion: p.version,
		Opaque:        make(map[uint16]OpaqueField, len(p.opaque)),
	}
	for t, v := range p.opaque {
		res.Opaque[t] = OpaqueField{ValueType: p.valueType[t], Value: v}
	}
	if res.ChipInfo == "" || res.Project == "" || res.ProjectSKU == "" || res.ChipSKU == "" || res.DriverVersion == "" {
		return nil, errors.New("report is missing a signed identity field (chip, project, SKU or driver version)")
	}
	for _, f := range []struct{ name, value string }{
		{"chip", res.ChipInfo}, {"project", res.Project}, {"project SKU", res.ProjectSKU}, {"chip SKU", res.ChipSKU},
		{"driver version", res.DriverVersion},
	} {
		if !identityForm.MatchString(f.value) {
			return nil, fmt.Errorf("signed identity field %s is %q: want 1-64 of A-Z a-z 0-9 _ . - (it becomes part of "+
				"a RIM id and of selectors)", f.name, f.value)
		}
	}
	res.Arch = archFromChip(res.ChipInfo)
	res.VbiosRimID = fmt.Sprintf("NV_GPU_VBIOS_%s_%s_%s_%s", res.Project, res.ProjectSKU, res.ChipSKU, suffix)
	res.DriverRimID = fmt.Sprintf("%s%s_%s", driverRimPrefix, res.ChipInfo, res.DriverVersion)
	for _, id := range []string{res.VbiosRimID, res.DriverRimID} {
		if !rimIDForm.MatchString(id) {
			return nil, fmt.Errorf("signed identity fields give the RIM id %q, which is not of NVIDIA's form", id)
		}
	}
	return res, nil
}

// hexPrefix shows a binding value in a refusal: its first 8 bytes in hex, "…" when there are more.
func hexPrefix(b []byte) string {
	if len(b) > 8 {
		return hex.EncodeToString(b[:8]) + "…"
	}
	return hex.EncodeToString(b)
}
