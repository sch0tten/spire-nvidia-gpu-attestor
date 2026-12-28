package evidence

// The optional per-GPU "ocsp" field of the three wire formats (stapled OCSP responses, since v0.3.0): its encoding,
// its bounds, and where the stapling sits in the collection. Whether a response is good is pkg/nvocsp's concern; the
// decoders verify nothing cryptographic.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-sev-guest/abi"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvocsp"
)

// format is one of the three evidence formats, reduced to what these tests need.
type format struct {
	name   string
	encode func(gpus []nvgpu.Evidence) []byte
	decode func(raw []byte) ([]nvgpu.Evidence, error)
}

func formats(t *testing.T) []format {
	t.Helper()
	enc := func(v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	return []format{
		{"nvidia_gpu_snp",
			func(g []nvgpu.Evidence) []byte {
				return enc(Evidence{Version: Version, SNPReport: make([]byte, abi.ReportSize), GPUs: g})
			},
			func(raw []byte) ([]nvgpu.Evidence, error) {
				ev, err := Decode(raw)
				if err != nil {
					return nil, err
				}
				return ev.GPUs, nil
			}},
		{"nvidia_gpu_tdx",
			func(g []nvgpu.Evidence) []byte {
				return enc(TDXEvidence{Version: Version, TDXQuote: make([]byte, TDXQuoteMinSize), GPUs: g})
			},
			func(raw []byte) ([]nvgpu.Evidence, error) {
				ev, err := DecodeTDX(raw)
				if err != nil {
					return nil, err
				}
				return ev.GPUs, nil
			}},
		{"nvidia_gpu",
			func(g []nvgpu.Evidence) []byte { return enc(GPUOnlyEvidence{Version: GPUOnlyVersion, GPUs: g}) },
			func(raw []byte) ([]nvgpu.Evidence, error) {
				ev, err := DecodeGPUOnly(raw)
				if err != nil {
					return nil, err
				}
				return ev.GPUs, nil
			}},
	}
}

func gpuWith(ocsp ...[]byte) nvgpu.Evidence {
	return nvgpu.Evidence{Report: []byte("report"), CertChain: []byte("chain"), OCSP: ocsp}
}

// Evidence without responses is byte for byte what v0.2.0 agents send, so an agent that staples nothing still
// attests to a v0.2.0 server; evidence with them round-trips.
func TestOCSPFieldIsOptional(t *testing.T) {
	for _, f := range formats(t) {
		bare := f.encode([]nvgpu.Evidence{gpuWith()})
		if bytes.Contains(bare, []byte("ocsp")) {
			t.Errorf("%s: evidence without responses names the field: %s", f.name, bare)
		}
		if g, err := f.decode(bare); err != nil || len(g) != 1 || g[0].OCSP != nil {
			t.Errorf("%s: %v %v", f.name, g, err)
		}
		r0, r1 := []byte("response 0"), []byte("response 1")
		g, err := f.decode(f.encode([]nvgpu.Evidence{gpuWith(r0, r1), gpuWith()}))
		if err != nil {
			t.Fatalf("%s: %v", f.name, err)
		}
		if len(g) != 2 || len(g[0].OCSP) != 2 || !bytes.Equal(g[0].OCSP[0], r0) || !bytes.Equal(g[0].OCSP[1], r1) || g[1].OCSP != nil {
			t.Errorf("%s: decoded %+v", f.name, g)
		}
		// an explicit null or an empty list is "none"
		for _, v := range []string{"null", "[]"} {
			raw := bytes.Replace(f.encode([]nvgpu.Evidence{gpuWith()}), []byte(`"cert_chain":`), []byte(`"ocsp":`+v+`,"cert_chain":`), 1)
			if g, err := f.decode(raw); err != nil || len(g[0].OCSP) != 0 {
				t.Errorf("%s: ocsp %s: %v %v", f.name, v, g, err)
			}
		}
	}
}

func TestOCSPFieldBounds(t *testing.T) {
	max := bytes.Repeat([]byte{1}, nvocsp.MaxResponseSize)
	full := make([][]byte, nvocsp.MaxResponses)
	for i := range full {
		full[i] = []byte{byte(i + 1)}
	}
	for _, f := range formats(t) {
		// at the bounds: accepted
		if _, err := f.decode(f.encode([]nvgpu.Evidence{gpuWith(full...), gpuWith(max)})); err != nil {
			t.Errorf("%s: evidence at the bounds refused: %v", f.name, err)
		}
		for name, tc := range map[string]struct {
			gpus []nvgpu.Evidence
			want string
		}{
			"one response too many": {[]nvgpu.Evidence{gpuWith(), gpuWith(append(slices.Clone(full), []byte{9})...)},
				fmt.Sprintf("GPU 1 carries %d OCSP responses, limit %d", nvocsp.MaxResponses+1, nvocsp.MaxResponses)},
			"an empty response": {[]nvgpu.Evidence{gpuWith([]byte{1}, []byte{})}, "GPU 0 OCSP response 1 is 0 bytes"},
			"a response one byte too long": {[]nvgpu.Evidence{gpuWith(append(slices.Clone(max), 1))},
				fmt.Sprintf("GPU 0 OCSP response 0 is %d bytes (1-%d)", nvocsp.MaxResponseSize+1, nvocsp.MaxResponseSize)},
		} {
			if _, err := f.decode(f.encode(tc.gpus)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s, %s: got %v, want %q", f.name, name, err, tc.want)
			}
		}
	}
	// The whole evidence stays under MaxEvidenceSize with real chains: MaxGPUs cards with a 4 KiB report, a 5 KiB
	// chain and three responses of 1.2 KiB each.
	var gpus []nvgpu.Evidence
	for i := 0; i < MaxGPUs; i++ {
		gpus = append(gpus, nvgpu.Evidence{Report: make([]byte, 4200), CertChain: make([]byte, 5000),
			OCSP: [][]byte{make([]byte, 1200), make([]byte, 1200), make([]byte, 1200)}})
	}
	for _, f := range formats(t) {
		raw := f.encode(gpus)
		if len(raw) > MaxEvidenceSize/2 {
			t.Errorf("%s: %d GPUs with stapled responses encode to %d bytes, limit %d", f.name, MaxGPUs, len(raw), MaxEvidenceSize)
		}
		if _, err := f.decode(raw); err != nil {
			t.Errorf("%s: %v", f.name, err)
		}
	}
}

// The field has one spelling and one place, like every other key of the wire formats.
func TestOCSPFieldStrictness(t *testing.T) {
	for _, f := range formats(t) {
		ok := f.encode([]nvgpu.Evidence{gpuWith([]byte("r"))})
		field := []byte(`"ocsp":["cg=="]`)
		if !bytes.Contains(ok, field) {
			t.Fatalf("%s: encoding %s", f.name, ok)
		}
		for name, tc := range map[string]struct {
			raw  []byte
			want string
		}{
			"another case":      {bytes.Replace(ok, field, []byte(`"OCSP":["cg=="]`), 1), `unexpected key "OCSP"`},
			"a long s":          {bytes.Replace(ok, field, []byte(`"ocſp":["cg=="]`), 1), `unexpected key`},
			"given twice":       {bytes.Replace(ok, field, []byte(`"ocsp":["cg=="],"ocsp":[]`), 1), "appears more than once"},
			"twice, other case": {bytes.Replace(ok, field, []byte(`"ocsp":["cg=="],"Ocsp":[]`), 1), "appears more than once"},
			"at the top level":  {bytes.Replace(ok, []byte(`{"version"`), []byte(`{"ocsp":["cg=="],"version"`), 1), "unknown field"},
			"a string":          {bytes.Replace(ok, field, []byte(`"ocsp":"cg=="`), 1), "cannot unmarshal"},
			"an object inside":  {bytes.Replace(ok, field, []byte(`"ocsp":[{"report":"cg=="}]`), 1), "cannot unmarshal"},
			"not base64":        {bytes.Replace(ok, field, []byte(`"ocsp":["?"]`), 1), "illegal base64"},
			"a number inside":   {bytes.Replace(ok, field, []byte(`"ocsp":[1]`), 1), "cannot unmarshal"},
		} {
			if _, err := f.decode(tc.raw); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s, %s: got %v, want %q", f.name, name, err, tc.want)
			}
		}
	}
}

// stapleRecorder notes when it runs and what it sees.
type stapleRecorder struct {
	nonce []byte
	seen  int
	err   error
}

func (s *stapleRecorder) staple(nonce []byte, gpus []nvgpu.Evidence) error {
	s.nonce, s.seen = bytes.Clone(nonce), len(gpus)
	if s.err != nil {
		return s.err
	}
	for i := range gpus {
		gpus[i].OCSP = [][]byte{[]byte(fmt.Sprintf("response for GPU %d", i))}
	}
	return nil
}

// The stapling runs between the GPU evidence and the CPU report, with the GPU nonce; the CPU report commits to the
// reports and chains only, so it is the same with and without stapled responses.
func TestCollectWithOCSP(t *testing.T) {
	ch := bytes.Repeat([]byte{7}, ChallengeSize)
	two := func() []nvgpu.Evidence {
		return []nvgpu.Evidence{{Report: []byte("r0"), CertChain: []byte("c0")}, {Report: []byte("r1"), CertChain: []byte("c1")}}
	}
	wantNonce := GPUNonce(td, ch)
	check := func(name string, s *stapleRecorder, gpus []nvgpu.Evidence, reportData, wantReportData []byte) {
		t.Helper()
		if !bytes.Equal(s.nonce, wantNonce) || s.seen != 2 {
			t.Errorf("%s: stapler saw nonce %x and %d GPUs", name, s.nonce, s.seen)
		}
		if len(gpus) != 2 || len(gpus[0].OCSP) != 1 || string(gpus[1].OCSP[0]) != "response for GPU 1" {
			t.Errorf("%s: evidence %+v", name, gpus)
		}
		if !bytes.Equal(reportData, wantReportData) {
			t.Errorf("%s: the CPU report commits to something else with stapled responses", name)
		}
	}

	s := &stapleRecorder{}
	snp := &fakeCollector{gpus: two()}
	ev, err := Collect(snp, td, ch, WithOCSP(s.staple))
	if err != nil {
		t.Fatal(err)
	}
	check("snp", s, ev.GPUs, snp.gotReportData, SNPReportData(td, ch, two()))

	s = &stapleRecorder{}
	tdx := &fakeTDXCollector{gpus: two()}
	tev, err := CollectTDX(tdx, td, ch, WithOCSP(s.staple))
	if err != nil {
		t.Fatal(err)
	}
	check("tdx", s, tev.GPUs, tdx.gotReportData, TDXReportData(td, ch, two()))

	s = &stapleRecorder{}
	gev, err := CollectGPUOnly(&nonceCollector{gpus: two()}, td, ch, WithOCSP(s.staple))
	if err != nil {
		t.Fatal(err)
	}
	check("gpu", s, gev.GPUs, nil, nil)

	// a stapler that fails fails the collection, before any CPU report is requested
	s = &stapleRecorder{err: errors.New("the responder answered HTTP 503")}
	snp = &fakeCollector{gpus: two()}
	if _, err := Collect(snp, td, ch, WithOCSP(s.staple)); err == nil ||
		!strings.Contains(err.Error(), "OCSP responses for the GPU certificates: the responder answered HTTP 503") {
		t.Errorf("failing stapler: %v", err)
	}
	if snp.gotReportData != nil {
		t.Error("an SNP report was requested after the stapling failed")
	}
	tdx = &fakeTDXCollector{gpus: two()}
	if _, err := CollectTDX(tdx, td, ch, WithOCSP(s.staple)); err == nil || tdx.gotReportData != nil {
		t.Errorf("failing stapler, TDX: %v", err)
	}
	if _, err := CollectGPUOnly(&nonceCollector{gpus: two()}, td, ch, WithOCSP(s.staple)); err == nil {
		t.Error("failing stapler, GPU-only: no error")
	}
	// no GPU: the stapler is not called
	s = &stapleRecorder{}
	if _, err := Collect(&fakeCollector{}, td, ch, WithOCSP(s.staple)); err == nil || s.seen != 0 || s.nonce != nil {
		t.Errorf("no GPU: %v, stapler called %v", err, s.nonce != nil)
	}
	// without the option nothing is stapled
	ev, err = Collect(&fakeCollector{gpus: two()}, td, ch)
	if err != nil || ev.GPUs[0].OCSP != nil {
		t.Errorf("no option: %+v %v", ev, err)
	}
}

// INFO (docs/DESIGN.md §14): the CPU report does not commit to the stapled responses. They are NVIDIA's signed
// statements carrying this attestation's nonce; whoever relays the evidence can drop them (a server with gpu_ocsp =
// "require" then refuses) but cannot make one.
func TestINFO_BindingDoesNotCoverOCSP(t *testing.T) {
	ch := bytes.Repeat([]byte{7}, ChallengeSize)
	bare := []nvgpu.Evidence{gpuWith()}
	with := []nvgpu.Evidence{gpuWith([]byte("a response"))}
	if !bytes.Equal(SNPReportData(td, ch, bare), SNPReportData(td, ch, with)) ||
		!bytes.Equal(TDXReportData(td, ch, bare), TDXReportData(td, ch, with)) {
		t.Error("report_data changes with the stapled responses: update DESIGN §14 and the wire format version")
	}
}
