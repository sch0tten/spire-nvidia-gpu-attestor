// Package bttest is TEST SUPPORT for the battle-test cases (never linked into a plugin binary): a synthetic
// "NVIDIA-shaped" device PKI and an SPDM report editor, so tests can exercise the code that runs AFTER the signature
// and chain checks with inputs a real device never produced. Nothing here weakens the production verifier: the
// synthetic root is trusted only where a test puts it in nvgpu.Verifier.Roots.
package bttest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

const (
	reqLen = 37
	sigLen = 96
)

// Block is one SPDM measurement block.
type Block struct {
	Index byte
	Spec  byte
	Type  byte   // DMTF value type
	Value []byte // digest
}

// Report is an editable SPDM 1.1 GET_MEASUREMENTS request + MEASUREMENTS response.
type Report struct {
	Request   []byte // 37 bytes
	RespHdr   []byte // 4 bytes
	Blocks    []Block
	RespNonce []byte // 32
	// NVDAOD, when set, writes the opaque data in NVIDIA's NVDAOD layout (this header, then type, value type, size,
	// data entries); nil writes the legacy layout (type, size, data), in which value types are not written.
	NVDAOD *NVDAODHeader
	Opaque []TLV
	// OpaqueRaw, when non-nil, is written as the opaque data instead of NVDAOD and Opaque (for malformed layouts).
	OpaqueRaw []byte
	// NBlocksOverride, when >= 0, is written instead of len(Blocks).
	NBlocksOverride int
}

// TLV is one NVIDIA opaque-data field.
type TLV struct {
	Type      uint16
	Value     []byte
	ValueType uint16 // NVDAOD only
}

// NVDAODHeader is the 12-byte NVDAOD opaque-data header after its magic: profile, major, minor, two bytes reserved.
type NVDAODHeader struct {
	Profile      uint16
	Major, Minor uint8
	Reserved     [2]byte
}

// MinSVNValueType is the NVDAOD value type of a min-SVN field (2-byte little-endian SVN).
const MinSVNValueType = 0x87

// SVN encodes a min-SVN field value (u16 little-endian).
func SVN(v uint16) []byte { return binary.LittleEndian.AppendUint16(nil, v) }

// ParseReport splits a well-formed report (a fixture) into its parts.
func ParseReport(t testing.TB, raw []byte) *Report {
	t.Helper()
	r := &Report{NBlocksOverride: -1}
	r.Request = append([]byte(nil), raw[:reqLen]...)
	resp := raw[reqLen:]
	r.RespHdr = append([]byte(nil), resp[:4]...)
	recLen := int(resp[5]) | int(resp[6])<<8 | int(resp[7])<<16
	rec := resp[8 : 8+recLen]
	for i := 0; i < len(rec); {
		size := int(binary.LittleEndian.Uint16(rec[i+2:]))
		blk := rec[i+4 : i+4+size]
		vs := int(binary.LittleEndian.Uint16(blk[1:]))
		r.Blocks = append(r.Blocks, Block{Index: rec[i], Spec: rec[i+1], Type: blk[0], Value: append([]byte(nil), blk[3:3+vs]...)})
		i += 4 + size
	}
	o := 8 + recLen
	r.RespNonce = append([]byte(nil), resp[o:o+32]...)
	o += 32
	olen := int(binary.LittleEndian.Uint16(resp[o:]))
	od := resp[o+2 : o+2+olen]
	start, hdr := 0, 4
	if len(od) >= 12 && string(od[:6]) == "NVDAOD" {
		r.NVDAOD = &NVDAODHeader{Profile: binary.LittleEndian.Uint16(od[6:]), Major: od[8], Minor: od[9], Reserved: [2]byte{od[10], od[11]}}
		start, hdr = 12, 6
	}
	for i := start; i < len(od); {
		f := TLV{Type: binary.LittleEndian.Uint16(od[i:])}
		if r.NVDAOD != nil {
			f.ValueType = binary.LittleEndian.Uint16(od[i+2:])
		}
		l := int(binary.LittleEndian.Uint16(od[i+hdr-2:]))
		f.Value = append([]byte(nil), od[i+hdr:i+hdr+l]...)
		r.Opaque = append(r.Opaque, f)
		i += hdr + l
	}
	return r
}

// ToNVDAOD switches the report to the NVDAOD layout (header version major.minor, profile 0); existing fields keep
// value type 0.
func (r *Report) ToNVDAOD(major, minor uint8) *Report {
	r.NVDAOD = &NVDAODHeader{Major: major, Minor: minor}
	return r
}

// SetTyped replaces or adds an opaque field with a value type (written only in the NVDAOD layout).
func (r *Report) SetTyped(typ, valueType uint16, v []byte) *Report {
	r.SetOpaque(typ, v)
	for i := range r.Opaque {
		if r.Opaque[i].Type == typ {
			r.Opaque[i].ValueType = valueType
		}
	}
	return r
}

// DropOpaque removes an opaque field.
func (r *Report) DropOpaque(typ uint16) *Report {
	out := r.Opaque[:0]
	for _, f := range r.Opaque {
		if f.Type != typ {
			out = append(out, f)
		}
	}
	r.Opaque = out
	return r
}

// OpaqueBytes serialises the opaque data as Unsigned writes it.
func (r *Report) OpaqueBytes() []byte {
	if r.OpaqueRaw != nil {
		return r.OpaqueRaw
	}
	var od []byte
	if h := r.NVDAOD; h != nil {
		od = append(od, "NVDAOD"...)
		od = binary.LittleEndian.AppendUint16(od, h.Profile)
		od = append(od, h.Major, h.Minor, h.Reserved[0], h.Reserved[1])
	}
	for _, f := range r.Opaque {
		od = binary.LittleEndian.AppendUint16(od, f.Type)
		if r.NVDAOD != nil {
			od = binary.LittleEndian.AppendUint16(od, f.ValueType)
		}
		od = binary.LittleEndian.AppendUint16(od, uint16(len(f.Value)))
		od = append(od, f.Value...)
	}
	return od
}

// SetNonce sets the requester nonce.
func (r *Report) SetNonce(n []byte) *Report { copy(r.Request[4:36], n); return r }

// SetBlock replaces the value of block index (it must exist).
func (r *Report) SetBlock(t testing.TB, index int, v []byte) *Report {
	t.Helper()
	for i := range r.Blocks {
		if int(r.Blocks[i].Index) == index {
			r.Blocks[i].Value = v
			return r
		}
	}
	t.Fatalf("block %d not in the report", index)
	return r
}

// OpaqueField returns the value of an opaque field.
func (r *Report) OpaqueField(typ uint16) []byte {
	for _, f := range r.Opaque {
		if f.Type == typ {
			return f.Value
		}
	}
	return nil
}

// SetOpaque replaces or adds an opaque field.
func (r *Report) SetOpaque(typ uint16, v []byte) *Report {
	for i := range r.Opaque {
		if r.Opaque[i].Type == typ {
			r.Opaque[i].Value = v
			return r
		}
	}
	r.Opaque = append(r.Opaque, TLV{Type: typ, Value: v})
	return r
}

// Unsigned serialises everything except the signature.
func (r *Report) Unsigned() []byte {
	var rec []byte
	for _, b := range r.Blocks {
		blk := []byte{b.Type, 0, 0}
		binary.LittleEndian.PutUint16(blk[1:], uint16(len(b.Value)))
		blk = append(blk, b.Value...)
		h := []byte{b.Index, b.Spec, 0, 0}
		binary.LittleEndian.PutUint16(h[2:], uint16(len(blk)))
		rec = append(append(rec, h...), blk...)
	}
	od := r.OpaqueBytes()
	n := len(r.Blocks)
	if r.NBlocksOverride >= 0 {
		n = r.NBlocksOverride
	}
	out := append([]byte(nil), r.Request...)
	out = append(out, r.RespHdr...)
	out = append(out, byte(n), byte(len(rec)), byte(len(rec)>>8), byte(len(rec)>>16))
	out = append(out, rec...)
	out = append(out, r.RespNonce...)
	ol := make([]byte, 2)
	binary.LittleEndian.PutUint16(ol, uint16(len(od)))
	out = append(append(out, ol...), od...)
	return out
}

// CA is a synthetic device PKI: root -> identity -> provisioner (like NVIDIA's, with our own keys).
type CA struct {
	Root, Identity, Prov       *x509.Certificate
	rootKey, identKey, provKey *ecdsa.PrivateKey
	serial                     int64
}

var (
	notBefore = time.Date(2023, 6, 20, 0, 0, 0, 0, time.UTC)
	notAfter  = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
)

func key(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func (c *CA) next() *big.Int { c.serial++; return big.NewInt(c.serial + 1000) }

func mk(t testing.TB, tmpl, parent *x509.Certificate, pub *ecdsa.PublicKey, signer *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func caTmpl(serial *big.Int, subj pkix.Name) *x509.Certificate {
	return &x509.Certificate{SerialNumber: serial, Subject: subj, NotBefore: notBefore, NotAfter: notAfter,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
}

// NewCA builds the synthetic PKI.
func NewCA(t testing.TB) *CA {
	t.Helper()
	c := &CA{rootKey: key(t), identKey: key(t), provKey: key(t)}
	rt := caTmpl(c.next(), pkix.Name{CommonName: "BATTLE-TEST Device Identity CA (not NVIDIA)"})
	c.Root = mk(t, rt, rt, &c.rootKey.PublicKey, c.rootKey)
	c.Identity = mk(t, caTmpl(c.next(), pkix.Name{CommonName: "BATTLE-TEST GB20X Identity"}), c.Root, &c.identKey.PublicKey, c.rootKey)
	c.Prov = mk(t, caTmpl(c.next(), pkix.Name{CommonName: "BATTLE-TEST Provisioner ICA"}), c.Identity, &c.provKey.PublicKey, c.identKey)
	return c
}

// Pool returns the synthetic root as the only trust anchor.
func (c *CA) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(c.Root)
	return p
}

// Device is one synthetic card: a device-identity (BROM) CA certificate and its key.
type Device struct {
	ca      *CA
	Brom    *x509.Certificate
	bromKey *ecdsa.PrivateKey
	leafKey *ecdsa.PrivateKey
}

// NewDevice makes a card whose device-identity certificate has the given subject serialNumber ("" = none).
func (c *CA) NewDevice(t testing.TB, deviceSerial string) *Device {
	t.Helper()
	return c.NewDeviceCN(t, deviceSerial, "BT GSP BROM")
}

// NewDeviceCN is NewDevice with the device-identity certificate's common name (e.g. "GH100 A01 GSP BROM", which the
// verifier reads as the chip of a Hopper report without a chip-info field).
func (c *CA) NewDeviceCN(t testing.TB, deviceSerial, cn string) *Device {
	t.Helper()
	d := &Device{ca: c, bromKey: key(t), leafKey: key(t)}
	d.Brom = mk(t, caTmpl(c.next(), pkix.Name{SerialNumber: deviceSerial, CommonName: cn}), c.Prov, &d.bromKey.PublicKey, c.provKey)
	return d
}

// NewDeviceLeafCurve is NewDevice with the leaf (alias) key on another curve than P-384, which no NVIDIA device uses:
// for the test that the verifier accepts P-384 leaf keys only.
func (c *CA) NewDeviceLeafCurve(t testing.TB, deviceSerial string, curve elliptic.Curve) *Device {
	t.Helper()
	d := c.NewDevice(t, deviceSerial)
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	d.leafKey = k
	return d
}

// OIDAlias (TCG DiceTcbInfoAlias, Blackwell) and OIDHopper (tcg-dice-TcbInfo with NVIDIA's Hopper layout) are the
// FWID extension OIDs pkg/nvgpu reads; the synthetic leaf certificates carry one of them.
var (
	OIDAlias  = asn1.ObjectIdentifier{2, 23, 133, 5, 4, 1, 1}
	OIDHopper = asn1.ObjectIdentifier{2, 23, 133, 5, 4, 1}
	oidSHA384 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
)

// AliasExt encodes a DiceTcbInfo with fwids [6] = {SHA-384, fwid}.
func AliasExt(t testing.TB, fwid []byte) pkix.Extension {
	t.Helper()
	type fw struct {
		Alg    asn1.ObjectIdentifier
		Digest []byte
	}
	one, err := asn1.Marshal(fw{oidSHA384, fwid})
	if err != nil {
		t.Fatal(err)
	}
	list, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 6, IsCompound: true, Bytes: one})
	if err != nil {
		t.Fatal(err)
	}
	seq, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: list})
	if err != nil {
		t.Fatal(err)
	}
	return pkix.Extension{Id: OIDAlias, Value: seq}
}

// Leaf issues the alias (leaf) certificate with the given extensions, signed by the device identity.
func (d *Device) Leaf(t testing.TB, leafSerial string, exts ...pkix.Extension) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: d.ca.next(), Subject: pkix.Name{SerialNumber: leafSerial, CommonName: "BT GSP FMC LF"},
		NotBefore: notBefore, NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtraExtensions: exts}
	return mk(t, tmpl, d.Brom, &d.leafKey.PublicKey, d.bromKey)
}

// PEM encodes certificates as a chain.
func PEM(certs ...*x509.Certificate) []byte {
	var out []byte
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return out
}

// Chain returns leaf + device identity + the CA's intermediates + root, as NVML would (PEM, leaf first).
func (d *Device) Chain(t testing.TB, fwid []byte) []byte {
	t.Helper()
	return PEM(d.Leaf(t, "BTLEAF", AliasExt(t, fwid)), d.Brom, d.ca.Prov, d.ca.Identity, d.ca.Root)
}

// Sign appends the leaf key's raw r||s P-384 signature over SHA-384(unsigned).
func (d *Device) Sign(t testing.TB, unsigned []byte) []byte {
	t.Helper()
	h := sha512.Sum384(unsigned)
	r, s, err := ecdsa.Sign(rand.Reader, d.leafKey, h[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, sigLen)
	r.FillBytes(sig[:48])
	s.FillBytes(sig[48:])
	return append(append([]byte(nil), unsigned...), sig...)
}
