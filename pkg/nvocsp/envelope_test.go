package nvocsp

// The unsigned envelope of a response. RFC 6960 signs the ResponseData only; the OCSPResponse and BasicOCSPResponse
// structures around it, the signature and the certificates are not covered by the signature, and encoding/asn1 reads
// them leniently. These tests build validly signed responses that carry extra bytes in each unsigned place and
// require the refusal (docs/DESIGN.md §14.2, rule 1).

import (
	"bytes"
	"encoding/asn1"
	"strings"
	"testing"
)

// der encodes one element with a definite length in its minimal form.
func der(tag byte, content []byte) []byte {
	n := len(content)
	var head []byte
	switch {
	case n < 0x80:
		head = []byte{tag, byte(n)}
	case n < 0x100:
		head = []byte{tag, 0x81, byte(n)}
	default:
		head = []byte{tag, 0x82, byte(n >> 8), byte(n)}
	}
	return append(head, content...)
}

// elements splits the content of a constructed element into its elements, each with its header.
func elements(t testing.TB, content []byte) [][]byte {
	t.Helper()
	var out [][]byte
	for len(content) > 0 {
		var v asn1.RawValue
		rest, err := asn1.Unmarshal(content, &v)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, v.FullBytes)
		content = rest
	}
	return out
}

// body returns the content of one element.
func body(t testing.TB, element []byte) []byte {
	t.Helper()
	var v asn1.RawValue
	if rest, err := asn1.Unmarshal(element, &v); err != nil || len(rest) != 0 {
		t.Fatalf("%v, %d trailing bytes", err, len(rest))
	}
	return v.Bytes
}

func join(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

// envelope takes a good response apart:
//
//	OCSPResponse ::= SEQUENCE { status ENUMERATED, [0] EXPLICIT SEQUENCE { type OID, response OCTET STRING } }
//	response      =  BasicOCSPResponse ::= SEQUENCE { tbs, algorithm, signature BIT STRING, [0] EXPLICIT SEQUENCE OF cert }
type envelope struct {
	status, oid         []byte // elements of the outer structure
	tbs, alg, sig, crts []byte // elements of the basic response; crts is the [0] element
}

func open(t testing.TB, raw []byte) envelope {
	t.Helper()
	outer := elements(t, body(t, raw))
	if len(outer) != 2 {
		t.Fatalf("outer response has %d elements", len(outer))
	}
	rb := elements(t, body(t, body(t, outer[1]))) // [0] → SEQUENCE → {OID, OCTET STRING}
	if len(rb) != 2 {
		t.Fatalf("responseBytes has %d elements", len(rb))
	}
	basic := elements(t, body(t, body(t, rb[1]))) // OCTET STRING → SEQUENCE → elements
	if len(basic) != 4 {
		t.Fatalf("basic response has %d elements, want 4 (with certificates)", len(basic))
	}
	return envelope{status: outer[0], oid: rb[0], tbs: basic[0], alg: basic[1], sig: basic[2], crts: basic[3]}
}

// build puts a response together; each argument is the content of the structure of that name.
func build(status, afterStatus, oid, basicContent, afterBasic, afterResponseBytes []byte) []byte {
	responseBytes := der(0x30, join(oid, der(0x04, der(0x30, basicContent)), afterBasic))
	return der(0x30, join(status, der(0xA0, join(responseBytes, afterResponseBytes)), afterStatus))
}

// What the envelope may still hold besides the signature is checked where it is read: no algorithm parameters, and
// only certificates of the issuing CA (TestREVIEW030_V7_TheUnsignedPartHoldsOnlyTheIssuersCertificates).
func TestHOLDS_TheUnsignedEnvelopeIsHeldToItsDER(t *testing.T) {
	w := newWorld(t)
	good := w.device(t).DER(t)
	e := open(t, good)
	basic := join(e.tbs, e.alg, e.sig, e.crts)

	// the pieces put back together are the response: the cases below differ from it only in what they add
	if rebuilt := build(e.status, nil, e.oid, basic, nil, nil); !bytes.Equal(rebuilt, good) {
		t.Fatal("the helper does not rebuild the response it took apart")
	}
	if _, err := Verify(w.chain, w.with(t, good), nonce, now); err != nil {
		t.Fatal(err)
	}

	extra := der(0x04, []byte("carried along"))
	certs := body(t, e.crts) // SEQUENCE OF Certificate
	const notDER = "is not the DER encoding of its content"
	cases := []struct {
		name string
		raw  []byte
		want string // "" = any refusal
	}{
		{"an element after the response bytes, in the outer structure", build(e.status, extra, e.oid, basic, nil, nil), notDER},
		{"bytes after the structure inside the explicit tag", build(e.status, nil, e.oid, basic, nil, extra), notDER},
		{"an element after the response, in the response bytes", build(e.status, nil, e.oid, basic, extra, nil), notDER},
		{"an element after the certificates, in the basic response", build(e.status, nil, e.oid, join(basic, extra), nil, nil), notDER},
		{"bytes after the certificate list, inside its explicit tag",
			build(e.status, nil, e.oid, join(e.tbs, e.alg, e.sig, der(0xA0, join(certs, extra))), nil, nil), notDER},
		{"the certificate list twice", build(e.status, nil, e.oid, join(basic, e.crts), nil, nil), notDER},
		{"bytes after the whole response", join(good, extra), "trailing bytes"},
		{"an element between the signed data and the algorithm", build(e.status, nil, e.oid, join(e.tbs, extra, e.alg, e.sig, e.crts), nil, nil), ""},
		{"a length in a longer form than needed", join([]byte{0x30, 0x83, 0x00, byte((len(good) - 4) >> 8), byte(len(good) - 4)}, good[4:]), ""},
		{"the signature with unused bits declared", build(e.status, nil, e.oid,
			join(e.tbs, e.alg, der(0x03, join([]byte{0x01}, body(t, e.sig)[1:])), e.crts), nil, nil), ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if bytes.Equal(c.raw, good) {
				t.Fatal("the case is the good response")
			}
			st, err := Verify(w.chain, w.with(t, c.raw), nonce, now)
			if err == nil {
				t.Fatalf("accepted: %+v", st)
			}
			if c.want != "" && !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
		})
	}
}

// WithEnvelopeElement is for the tests on NVIDIA's real responses (real_test.go): raw rebuilt from its parts, which
// must be raw again, and raw with one element added to the unsigned part of its basic response.
func WithEnvelopeElement(t testing.TB, raw []byte) (rebuilt, added []byte) {
	t.Helper()
	e := open(t, raw)
	basic := join(e.tbs, e.alg, e.sig, e.crts)
	return build(e.status, nil, e.oid, basic, nil, nil), build(e.status, nil, e.oid, join(basic, der(0x04, []byte("x"))), nil, nil)
}
