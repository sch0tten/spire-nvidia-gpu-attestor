package tdxcollector

import (
	"fmt"

	"github.com/google/go-tdx-guest/abi"
	pb "github.com/google/go-tdx-guest/proto/tdx"
)

// QuoteLength is the length of a TDX quote (format 4 or 5) as its own fields give it: the header, the TD quote body
// (or body descriptor) and the signed-data size field, plus the signed-data size that field holds. Bytes after that
// are outside the quote: not signed, not interpreted. go-tdx-guest's parser computes the same split (ExtraBytes).
func QuoteLength(q []byte) (int, error) {
	p, err := abi.QuoteToProto(q)
	if err != nil {
		return 0, err
	}
	var extra []byte
	switch x := p.(type) {
	case *pb.QuoteV4:
		extra = x.GetExtraBytes()
	case *pb.QuoteV5:
		extra = x.GetExtraBytes()
	default:
		return 0, fmt.Errorf("unsupported quote type %T", p)
	}
	return len(q) - len(extra), nil
}

// TrimQuote removes zero padding after a quote's signed data (seen on GCP TDX VMs: 4,935-byte quotes returned in an
// 8,000-byte buffer) and returns the quote and the number of bytes removed. Only bytes that QuoteLength puts outside
// the quote, and only when every one of them is zero, are removed; a quote that does not parse, or has non-zero bytes
// after its signed data, is returned unchanged (the server then refuses it with the reason).
func TrimQuote(q []byte) ([]byte, int) {
	n, err := QuoteLength(q)
	if err != nil || n >= len(q) {
		return q, 0
	}
	for _, b := range q[n:] {
		if b != 0 {
			return q, 0
		}
	}
	return q[:n], len(q) - n
}
