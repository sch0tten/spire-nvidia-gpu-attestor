package nvgpu

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
)

var (
	// Hopper: OID 2.23.133.5.4.1 with an NVIDIA-specific layout; the FWID is the last 48 bytes (as in Trustee).
	oidTcgDiceTcbInfo = asn1.ObjectIdentifier{2, 23, 133, 5, 4, 1}
	// Blackwell: TCG DiceTcbInfoAlias {tcg-dice-TcbInfo 1} (DICE Attestation Architecture v1.1, 6.1.1.3);
	// the FWID is the digest of the first entry of fwids [6].
	oidTcgDiceTcbInfoAlias = asn1.ObjectIdentifier{2, 23, 133, 5, 4, 1, 1}
)

// fwidFromCert returns the leaf certificate's FWID (hex). The layout is chosen by which extension the certificate
// carries, not by any label.
func fwidFromCert(c *x509.Certificate) (string, error) {
	for _, e := range c.Extensions {
		if e.Id.Equal(oidTcgDiceTcbInfoAlias) {
			d, err := firstFwidFromDiceTcbInfo(e.Value)
			if err != nil {
				return "", fmt.Errorf("DiceTcbInfo: %w", err)
			}
			return hex.EncodeToString(d), nil
		}
	}
	for _, e := range c.Extensions {
		if e.Id.Equal(oidTcgDiceTcbInfo) {
			if len(e.Value) < 48 {
				return "", errors.New("FWID extension too short")
			}
			return hex.EncodeToString(e.Value[len(e.Value)-48:]), nil
		}
	}
	return "", errors.New("no FWID extension in the leaf certificate")
}

// DiceTcbInfo ::= SEQUENCE { ..., fwids [6] IMPLICIT FWIDLIST OPTIONAL, ... }
// FWID ::= SEQUENCE { hashAlg OBJECT IDENTIFIER, digest OCTET STRING }
func firstFwidFromDiceTcbInfo(der []byte) ([]byte, error) {
	var seq asn1.RawValue
	if rest, err := asn1.Unmarshal(der, &seq); err != nil || len(rest) != 0 {
		return nil, errors.New("not a single DER SEQUENCE")
	}
	if seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence {
		return nil, errors.New("TcbInfo is not a SEQUENCE")
	}
	for fields := seq.Bytes; len(fields) > 0; {
		var f asn1.RawValue
		rest, err := asn1.Unmarshal(fields, &f)
		if err != nil {
			return nil, err
		}
		fields = rest
		if f.Class != asn1.ClassContextSpecific || f.Tag != 6 {
			continue
		}
		var fwid struct {
			HashAlg asn1.ObjectIdentifier
			Digest  []byte
		}
		if _, err := asn1.Unmarshal(f.Bytes, &fwid); err != nil {
			return nil, fmt.Errorf("first FWID: %w", err)
		}
		if len(fwid.Digest) == 0 {
			return nil, errors.New("empty FWID digest")
		}
		return fwid.Digest, nil
	}
	return nil, errors.New("fwids [6] not present")
}
