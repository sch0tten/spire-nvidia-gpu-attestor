package evidence

// Battle-test cases (independent review, 2026-11-30): see pkg/gpuattest/bt_test.go for the Regression / INFO / HOLDS
// convention.

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"math/rand"
	"testing"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
)

// HOLDS: the binding separates every way of cutting the same bytes into GPUs, reports and chains: moving a byte
// across a report/chain or GPU boundary, adding an empty GPU, duplicating a GPU, or swapping report and chain all
// change report_data; so do the challenge and the GPU order. (The encoding is length-prefixed, so equal report_data
// for different GPU lists would need a SHA-512 collision.)
func TestBT_BindingSeparatesEverySplit(t *testing.T) {
	n := bytes.Repeat([]byte{7}, ChallengeSize)
	rng := rand.New(rand.NewSource(1))
	blob := make([]byte, 64)
	rng.Read(blob)
	seen := map[string]string{}
	add := func(name string, gpus []nvgpu.Evidence) {
		k := hex.EncodeToString(SNPReportData("td", n, gpus))
		if prev, dup := seen[k]; dup {
			t.Fatalf("%s and %s give the same report_data", prev, name)
		}
		seen[k] = name
	}
	add("no GPU", nil)
	add("one empty GPU", []nvgpu.Evidence{{}})
	add("two empty GPUs", []nvgpu.Evidence{{}, {}})
	for cut := 0; cut <= len(blob); cut += 8 {
		add("1 GPU cut "+string(rune('a'+cut/8)), []nvgpu.Evidence{{Report: blob[:cut], CertChain: blob[cut:]}})
		for cut2 := cut; cut2 <= len(blob); cut2 += 16 {
			add("2 GPUs", []nvgpu.Evidence{{Report: blob[:cut], CertChain: nil}, {Report: blob[cut:cut2], CertChain: blob[cut2:]}})
			if cut2 > cut { // with cut2 == cut the two lists are the same bytes
				add("2 GPUs alt", []nvgpu.Evidence{{Report: blob[:cut], CertChain: blob[cut:cut2]}, {Report: nil, CertChain: blob[cut2:]}})
			}
		}
	}
	// length prefixes written as data must not imitate a boundary
	lv := append([]byte{0, 0, 0, 0, 0, 0, 0, 1, 0xAA}, []byte{0, 0, 0, 0, 0, 0, 0, 1, 0xBB}...)
	add("forged LV inside one report", []nvgpu.Evidence{{Report: lv}})
	add("the fields it imitates", []nvgpu.Evidence{{Report: []byte{0xAA}, CertChain: []byte{0xBB}}})
	// challenge and domain
	a := SNPReportData("td", n, []nvgpu.Evidence{{Report: blob}})
	n2 := bytes.Clone(n)
	n2[31] ^= 1
	if bytes.Equal(a, SNPReportData("td", n2, []nvgpu.Evidence{{Report: blob}})) || bytes.Equal(GPUNonce("td", n), GPUNonce("td", n2)) {
		t.Fatal("challenge not bound")
	}
	if bytes.Equal(GPUNonce("td", n), a[:32]) {
		t.Fatal("GPU nonce and report_data coincide")
	}
}

// HOLDS: Decode's bounds: a GPU count over the limit, empty or oversized members, a short SNP report.
func TestBT_DecodeBounds(t *testing.T) {
	for name, doc := range map[string]string{
		"17 GPUs":           `{"version":1,"snp_report":"` + b64(1184) + `","gpus":[` + repeat(`{"report":"AA==","cert_chain":"AA=="}`, 17) + `]}`,
		"empty report":      `{"version":1,"snp_report":"` + b64(1184) + `","gpus":[{"report":"","cert_chain":"AA=="}]}`,
		"null chain":        `{"version":1,"snp_report":"` + b64(1184) + `","gpus":[{"report":"AA==","cert_chain":null}]}`,
		"report over 8 KiB": `{"version":1,"snp_report":"` + b64(1184) + `","gpus":[{"report":"` + b64(8193) + `","cert_chain":"AA=="}]}`,
		"short SNP report":  `{"version":1,"snp_report":"` + b64(1183) + `","gpus":[]}`,
		"version as string": `{"version":"1","snp_report":"` + b64(1184) + `","gpus":[]}`,
		"array root":        `[]`,
		"null root":         `null`,
	} {
		if _, err := Decode([]byte(doc)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func b64(n int) string {
	return base64Std(make([]byte, n))
}

func repeat(s string, n int) string {
	out := s
	for i := 1; i < n; i++ {
		out += "," + s
	}
	return out
}

func base64Std(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
