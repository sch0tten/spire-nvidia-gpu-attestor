// Package nvgpu verifies one NVIDIA GPU's confidential-computing attestation evidence (Blackwell, tested on real
// evidence; the Hopper certificate layout follows Trustee's parser and is untested here; SPDM 1.1
// GET_MEASUREMENTS request + response as returned by NVML) without any call to NVIDIA:
//
//   - the report signature (ECDSA P-384 over SHA-384 of request || response-without-signature) by the leaf key;
//   - the certificate chain up to the pinned NVIDIA Device Identity CA (embedded, same root Trustee pins);
//   - the FWID in the leaf certificate equals the FWID in the report's signed opaque data;
//   - the request nonce equals the expected nonce.
//
// Everything it returns is derived from signed bytes. The architecture and the RIM ids come from signed fields of the
// report and certificates, never from a label supplied by the attester.
package nvgpu

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha512"
	"crypto/x509"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

const (
	requestLen   = 37 // SPDM 1.1 GET_MEASUREMENTS request: 4 header + 32 nonce + 1 slot
	signatureLen = 96 // raw ECDSA P-384 r || s
	nonceLen     = 32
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
	opFwid          = 20
	opChipInfo      = 35
)

//go:embed nvidia_device_root.pem
var nvidiaRootPEM []byte

// Evidence is what the agent sends for one GPU: the raw NVML attestation report and the PEM certificate chain
// (leaf first) from nvmlDeviceGetConfComputeGpuCertificate's attestation chain.
type Evidence struct {
	Report    []byte `json:"report"`
	CertChain []byte `json:"cert_chain"`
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
	p := &parsed{nonce: report[4 : 4+nonceLen], measurements: map[int]string{}, opaque: map[uint16][]byte{}}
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
	od := r[o : o+olen]
	for i := 0; i < len(od); {
		if i+4 > len(od) {
			return nil, errors.New("truncated opaque field header")
		}
		t := binary.LittleEndian.Uint16(od[i:])
		l := int(binary.LittleEndian.Uint16(od[i+2:]))
		if i+4+l > len(od) {
			return nil, errors.New("truncated opaque field")
		}
		if _, dup := p.opaque[t]; dup {
			return nil, fmt.Errorf("duplicate opaque field type %d", t)
		}
		p.opaque[t] = od[i+4 : i+4+l]
		i += 4 + l
	}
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
	digest := sha512.Sum384(p.signed)
	rr := new(big.Int).SetBytes(p.sig[:48])
	ss := new(big.Int).SetBytes(p.sig[48:])
	if !ecdsa.Verify(pub, digest[:], rr, ss) {
		return nil, errors.New("report signature verification failed")
	}

	// 2. chain to the pinned NVIDIA root (a root supplied in the chain is ignored)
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
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots: v.Roots, Intermediates: inter, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return nil, fmt.Errorf("certificate chain to the NVIDIA root: %w", err)
	}
	deviceID := ""
	if len(chains[0]) >= 3 { // leaf, device identity, ..., root
		deviceID = chains[0][1].Subject.SerialNumber
	}
	if deviceID == "" {
		return nil, errors.New("certificate chain has no device identity certificate with a serial number")
	}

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
		return nil, errors.New("report nonce does not match the expected nonce")
	}

	dotted, suffix, err := vbiosVersion(p.opaque[opVbiosVersion])
	if err != nil {
		return nil, err
	}
	res := &Result{
		Measurements:  p.measurements,
		VbiosVersion:  dotted,
		DriverVersion: text(p.opaque[opDriverVersion]),
		ChipInfo:      text(p.opaque[opChipInfo]),
		Project:       text(p.opaque[opProject]),
		ProjectSKU:    text(p.opaque[opProjectSKU]),
		ChipSKU:       text(p.opaque[opChipSKU]),
		Fwid:          repFwid,
		LeafSerial:    leaf.Subject.SerialNumber,
		DeviceID:      deviceID,
	}
	if res.ChipInfo == "" || res.Project == "" || res.ProjectSKU == "" || res.ChipSKU == "" || res.DriverVersion == "" {
		return nil, errors.New("report is missing a signed identity field (chip, project, SKU or driver version)")
	}
	res.Arch = archFromChip(res.ChipInfo)
	res.VbiosRimID = fmt.Sprintf("NV_GPU_VBIOS_%s_%s_%s_%s", res.Project, res.ProjectSKU, res.ChipSKU, suffix)
	res.DriverRimID = fmt.Sprintf("NV_GPU_CC_DRIVER_%s_%s", res.ChipInfo, res.DriverVersion)
	return res, nil
}
