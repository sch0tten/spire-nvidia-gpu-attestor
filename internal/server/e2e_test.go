package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	spb "github.com/google/go-sev-guest/proto/sevsnp"
	nodeattestorv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/nodeattestor/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/testrefs"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/snp"
)

// End-to-end fixtures: what the plugin's agent half (pkg/collector + evidence.Collect, run by tools/attest-probe inside
// an SEV-SNP guest) answered to a live SPIRE server's challenge, with the agent ID and selectors that server returned.
//
//   - testdata/fixtures/e2e/<name> (kind "e2e", M2): wire format 1 (the binding covered the challenge only), recorded
//     in disk-boot guests whose launch measurement covers the firmware only. Wire format 2 adds the trust domain
//     (battle-test F3), so the production plugin refuses them (TestE2EProductionRefusesFormat1); here the plugin
//     replays them with the format-1 decode, GPU nonce and report_data derivation swapped in.
//   - testdata/fixtures/e2e-v2/<name> (kind "e2e-v2", measured-boot guest): wire format 2, recorded against a live
//     server of trust domain example.org in the measured-boot guest (kernel, initrd and command line with the dm-verity root hash in the launch measurement,
//     host_data and an ID block set). They replay through the production plugin unchanged, configured with the
//     image identity the live server pinned (measurement, host_data, ID key digest, taken from the recorded selectors).
//
// Everything else is production in both: real SNP verification against AMD's roots with the recorded VCEK, real GPU
// verification, no stub. The only hooks are the challenge (the recorded one) and the clock. Vendor reference values
// are synthetic (internal/testrefs) and the owner values are our own enrolment: both give the same selectors NVIDIA's
// RIMs gave live.

type e2eCapture struct {
	name      string
	challenge []byte
	raw       []byte // the challenge response as sent
	ev        *evidence.Evidence
	agentID   string
	selectors []string // without the "nvidia_gpu_snp:" type prefix
	at        time.Time
	version   int    // wire format: evidence.VersionM2 (format 1) or evidence.Version
	allow     string // HCL pinning what the live server pinned: the measurement and, for format 2, the image identity
}

func e2eCaptures(t testing.TB) []e2eCapture {
	t.Helper()
	out := e2eCapturesOf(t, "e2e", evidence.VersionM2)
	out = append(out, e2eCapturesOf(t, "e2e-v2", evidence.Version)...)
	return out
}

// e2eV1 and e2eV2 return the captures of one wire format.
func e2eV1(t testing.TB) []e2eCapture { return e2eCapturesOf(t, "e2e", evidence.VersionM2) }
func e2eV2(t testing.TB) []e2eCapture { return e2eCapturesOf(t, "e2e-v2", evidence.Version) }

func e2eCapturesOf(t testing.TB, kind string, version int) []e2eCapture {
	t.Helper()
	var out []e2eCapture
	for _, g := range fixtures.Groups(t, kind) {
		c := e2eCapture{name: g.Dir, at: g.Time(t), version: version}
		var err error
		if c.challenge, err = hex.DecodeString(strings.TrimSpace(string(fixtures.Read(t, g.Dir, "challenge.hex")))); err != nil {
			t.Fatal(err)
		}
		c.raw = fixtures.Read(t, g.Dir, "evidence.json")
		if c.ev, err = evidence.DecodeVersion(c.raw, version); err != nil {
			t.Fatalf("%s: %v", g.Dir, err)
		}
		var res struct {
			SpiffeID string `json:"spiffe_id"`
		}
		if err := json.Unmarshal(fixtures.Read(t, g.Dir, "result.json"), &res); err != nil {
			t.Fatal(err)
		}
		c.agentID = res.SpiffeID
		for _, l := range strings.Split(strings.TrimSpace(string(fixtures.Read(t, g.Dir, "selectors.txt"))), "\n") {
			c.selectors = append(c.selectors, strings.TrimPrefix(strings.TrimSpace(l), PluginName+":"))
		}
		c.allow = allowM
		if version != evidence.VersionM2 {
			c.allow = pinsOf(t, c.selectors)
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		t.Fatalf("no %s fixtures in the manifest", kind)
	}
	return out
}

// pinsOf is the allow-list configuration the live server used for a format-2 capture: its measurement, host_data and
// ID key digest, read back from the selectors that server returned.
func pinsOf(t testing.TB, sels []string) string {
	t.Helper()
	get := func(prefix string) string {
		for _, s := range sels {
			if v, ok := strings.CutPrefix(s, prefix); ok {
				return v
			}
		}
		t.Fatalf("no %s selector in %v", prefix, sels)
		return ""
	}
	return fmt.Sprintf("allowed_snp_measurements = [%q]\nallowed_host_data = [%q]\nallowed_id_key_digests = [%q]\n",
		get("snp:measurement:"), get("snp:host_data:"), get("snp:id_key_digest:"))
}

// selector returns the value of the first selector with this prefix ("" if none).
func selector(sels []string, prefix string) string {
	for _, s := range sels {
		if v, ok := strings.CutPrefix(s, prefix); ok {
			return v
		}
	}
	return ""
}

// e2eTrustDomain is the trust domain of the live server that recorded the e2e-v2 captures (format 2 binds it into
// the GPU nonce and report_data). Format 1 does not bind it: the e2e result.json files give the agent ID the plugin
// issues when it replays them under this domain (the path is the SNP report_id).
const e2eTrustDomain = "example.org"

// realPlugin is the plugin a capture replays through: for format 2 the production plugin with the recorded challenge
// and clock; for format 1 the same with the format-1 decode and derivation swapped in.
func realPlugin(t testing.TB, c e2eCapture) *Plugin {
	t.Helper()
	p := productionPlugin(t, c)
	if c.version != evidence.VersionM2 {
		return p
	}
	p.decode = func(raw []byte) (*evidence.Evidence, error) { return evidence.DecodeVersion(raw, evidence.VersionM2) }
	p.gpuNonceFor = func(_ string, ch []byte, _ int) []byte { return evidence.GPUNonceV1(ch) }
	p.reportDataFor = func(_ string, ch []byte, gpus []nvgpu.Evidence) []byte { return evidence.SNPReportDataV1(ch, gpus) }
	return p
}

// productionPlugin is New() with only the recorded challenge and clock.
func productionPlugin(t testing.TB, c e2eCapture) *Plugin {
	t.Helper()
	p := New()
	p.challenge = func() ([]byte, error) { return bytes.Clone(c.challenge), nil }
	p.now = func() time.Time { return c.at }
	return p
}

func realHCL(t *testing.T, owner bool, allow string) string {
	t.Helper()
	return fmt.Sprintf("vcek_path = %q\nask_path = %q\nark_path = %q\namd_product = \"siena\"\ndetailed_refusals = true\n%s%s",
		fixtures.Path(t, "snp", "vcek.pem"), fixtures.Path(t, "snp", "ask.pem"), fixtures.Path(t, "snp", "ark.pem"),
		refsHCL(t, owner), allow)
}

func startReal(t *testing.T, c e2eCapture, owner bool, allow string) *harness {
	t.Helper()
	h := serve(t, realPlugin(t, c))
	if _, err := h.config.Configure(context.Background(), &configv1.ConfigureRequest{
		CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: e2eTrustDomain},
		HclConfiguration:  realHCL(t, owner, allow),
	}); err != nil {
		t.Fatalf("configure: %v", err)
	}
	return h
}

func (h *harness) send(t *testing.T, raw []byte) (*nodeattestorv1.AgentAttributes, error) {
	t.Helper()
	return h.attestRaw(t, hello(), func([]byte) []byte { return raw })
}

func TestE2ERecordedAttestations(t *testing.T) {
	for _, c := range e2eCaptures(t) {
		t.Run(c.name, func(t *testing.T) {
			h := startReal(t, c, true, c.allow)
			a, err := h.send(t, c.raw)
			if err != nil {
				t.Fatalf("recorded live attestation refused offline: %v", err)
			}
			if a.SpiffeId != c.agentID || !a.CanReattest {
				t.Errorf("agent ID %s (reattest %v), live server gave %s", a.SpiffeId, a.CanReattest, c.agentID)
			}
			want := slices.Clone(c.selectors)
			if c.version == evidence.VersionM2 {
				// the M2 server had no coverage selector; with the full owner enrolment every block is covered
				want = append(want, "gpu:coverage:full")
			}
			// the live servers predate gpu:device (v0.2.0: every attestor emits one per card)
			want = append(want, testrefs.DeviceSelectors(t, c.ev.GPUs)...)
			slices.Sort(want)
			if !slices.Equal(a.SelectorValues, want) {
				t.Errorf("selectors differ from the live server's (+ gpu:coverage:full, gpu:device):\n got  %v\n want %v", a.SelectorValues, want)
			}
		})
	}
}

// TestE2EBindingVerifiesOnItsOwn checks the binding with the library calls alone (no plugin): the SNP report verifies
// against AMD's roots and carries report_data = SNPReportData(trust domain, challenge, GPUs) (format 2), or
// SNPReportDataV1(challenge, GPUs) for the format-1 recordings.
func TestE2EBindingVerifiesOnItsOwn(t *testing.T) {
	for _, c := range e2eCaptures(t) {
		v, err := snp.NewCertVerifierFromFiles(fixtures.Path(t, "snp", "vcek.pem"), fixtures.Path(t, "snp", "ask.pem"),
			fixtures.Path(t, "snp", "ark.pem"), spb.SevProduct_SEV_PRODUCT_GENOA)
		if err != nil {
			t.Fatal(err)
		}
		v.Clock = func() time.Time { return c.at }
		rd := evidence.SNPReportData(e2eTrustDomain, c.challenge, c.ev.GPUs)
		if c.version == evidence.VersionM2 {
			rd = evidence.SNPReportDataV1(c.challenge, c.ev.GPUs)
		}
		r, err := v.Verify(c.ev.SNPReport, rd)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if r.Measurement != selector(c.selectors, "snp:measurement:") || !strings.HasSuffix(c.agentID, "/"+r.ReportID) {
			t.Errorf("%s: measurement %s report ID %s", c.name, r.Measurement, r.ReportID)
		}
	}
}

func flip(b []byte, i int) []byte {
	out := bytes.Clone(b)
	out[i] ^= 0x01
	return out
}

func encode(t *testing.T, ev *evidence.Evidence) []byte {
	t.Helper()
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func cloneEv(ev *evidence.Evidence) *evidence.Evidence {
	c := &evidence.Evidence{Version: ev.Version, SNPReport: bytes.Clone(ev.SNPReport)}
	for _, g := range ev.GPUs {
		g.Report, g.CertChain = bytes.Clone(g.Report), bytes.Clone(g.CertChain)
		c.GPUs = append(c.GPUs, g)
	}
	return c
}

// TestE2ENegative mutates the real recorded evidence. Every mutation must be refused with a clear reason, never a
// panic, never an identity.
func TestE2ENegative(t *testing.T) {
	caps := e2eCaptures(t)
	other := map[string]e2eCapture{}
	for _, c := range caps {
		other[c.name] = c
	}
	type mut struct {
		name string
		code codes.Code
		want string
		raw  func(t *testing.T, c e2eCapture) []byte
	}
	evMut := func(name string, code codes.Code, want string, f func(ev *evidence.Evidence)) mut {
		return mut{name, code, want, func(t *testing.T, c e2eCapture) []byte {
			ev := cloneEv(c.ev)
			f(ev)
			return encode(t, ev)
		}}
	}
	gpuReport := func(off func(n int) int) func(ev *evidence.Evidence) {
		return func(ev *evidence.Evidence) { ev.GPUs[0].Report = flip(ev.GPUs[0].Report, off(len(ev.GPUs[0].Report))) }
	}
	muts := []mut{
		evMut("GPU request nonce bit", codes.PermissionDenied, "signature", gpuReport(func(int) int { return 4 })),
		evMut("GPU measurement bit", codes.PermissionDenied, "signature", gpuReport(func(int) int { return 37 + 8 + 10 })),
		evMut("GPU opaque-data bit", codes.PermissionDenied, "", gpuReport(func(n int) int { return n - 96 - 40 })),
		evMut("GPU signature bit", codes.PermissionDenied, "signature", gpuReport(func(n int) int { return n - 1 })),
		evMut("GPU report truncated", codes.PermissionDenied, "GPU 0", func(ev *evidence.Evidence) { ev.GPUs[0].Report = ev.GPUs[0].Report[:200] }),
		evMut("GPU report empty", codes.InvalidArgument, "GPU 0 report is 0 bytes", func(ev *evidence.Evidence) { ev.GPUs[0].Report = nil }),
		evMut("GPU report oversized", codes.InvalidArgument, "(1-8192)", func(ev *evidence.Evidence) {
			ev.GPUs[0].Report = append(ev.GPUs[0].Report, make([]byte, 8<<10)...)
		}),
		evMut("GPU chain without leaf", codes.PermissionDenied, "GPU 0", func(ev *evidence.Evidence) {
			s := string(ev.GPUs[0].CertChain)
			i := strings.Index(s, "-----END CERTIFICATE-----") + len("-----END CERTIFICATE-----")
			ev.GPUs[0].CertChain = []byte(strings.TrimLeft(s[i:], "\r\n"))
		}),
		evMut("GPU chain cert bit", codes.PermissionDenied, "GPU 0", func(ev *evidence.Evidence) {
			ev.GPUs[0].CertChain = flip(ev.GPUs[0].CertChain, 200)
		}),
		evMut("GPU chain garbage", codes.PermissionDenied, "certificate chain has 0", func(ev *evidence.Evidence) {
			ev.GPUs[0].CertChain = []byte("not a chain")
		}),
		evMut("SNP measurement bit", codes.PermissionDenied, "SNP", func(ev *evidence.Evidence) { ev.SNPReport = flip(ev.SNPReport, 0x90) }),
		evMut("SNP report_data bit", codes.PermissionDenied, "SNP", func(ev *evidence.Evidence) { ev.SNPReport = flip(ev.SNPReport, 0x50) }),
		evMut("SNP policy bit (debug)", codes.PermissionDenied, "SNP", func(ev *evidence.Evidence) { ev.SNPReport[0x08] |= 1 << 3 }),
		evMut("SNP signature bit", codes.PermissionDenied, "SNP", func(ev *evidence.Evidence) { ev.SNPReport = flip(ev.SNPReport, 0x2A0) }),
		evMut("SNP report truncated", codes.InvalidArgument, "SNP report is 1000 bytes", func(ev *evidence.Evidence) { ev.SNPReport = ev.SNPReport[:1000] }),
		evMut("SNP report missing", codes.InvalidArgument, "SNP report is 0 bytes", func(ev *evidence.Evidence) { ev.SNPReport = nil }),
		evMut("no GPU", codes.PermissionDenied, "0 GPUs", func(ev *evidence.Evidence) { ev.GPUs = nil }),
		evMut("GPU duplicated", codes.PermissionDenied, "same device", func(ev *evidence.Evidence) { ev.GPUs = append(ev.GPUs, ev.GPUs[0]) }),
		evMut("17 GPUs", codes.InvalidArgument, "limit 16", func(ev *evidence.Evidence) {
			for len(ev.GPUs) < 17 {
				ev.GPUs = append(ev.GPUs, ev.GPUs[0])
			}
		}),
		{"wrong version", codes.InvalidArgument, "version", func(t *testing.T, c e2eCapture) []byte {
			ev := cloneEv(c.ev)
			ev.Version = 3 - c.version // the other format
			return encode(t, ev)
		}},
		{"unknown field", codes.InvalidArgument, "unexpected key", func(t *testing.T, c e2eCapture) []byte {
			return append([]byte(`{"extra":1,`), c.raw[1:]...)
		}},
		{"trailing data", codes.InvalidArgument, "trailing data", func(t *testing.T, c e2eCapture) []byte { return append(bytes.Clone(c.raw), '{', '}') }},
		{"garbage", codes.InvalidArgument, "challenge response", func(*testing.T, e2eCapture) []byte { return []byte("\x00\xff") }},
		{"oversized response (2 MiB)", codes.InvalidArgument, "limit", func(*testing.T, e2eCapture) []byte { return make([]byte, 2<<20) }},
	}
	for _, c := range caps {
		for _, m := range muts {
			t.Run(c.name+"/"+m.name, func(t *testing.T) {
				h := startReal(t, c, true, c.allow)
				a, err := h.send(t, m.raw(t, c))
				if err == nil {
					t.Fatalf("mutated evidence attested as %s", a.GetSpiffeId())
				}
				if status.Code(err) != m.code || !strings.Contains(status.Convert(err).Message(), m.want) {
					t.Fatalf("want %v containing %q, got %v", m.code, m.want, err)
				}
			})
		}
		// Replay: the recorded evidence against any other challenge.
		t.Run(c.name+"/replay against a new challenge", func(t *testing.T) {
			c2 := c
			c2.challenge = flip(c.challenge, 0)
			h := startReal(t, c2, true, c2.allow)
			_, err := h.send(t, c.raw)
			denied(t, err, "replay", "nonce does not match")
		})
		// Another capture's GPU in this capture's evidence (genuine, but for another challenge and not in the SNP report).
		for _, o := range caps {
			if o.name == c.name {
				continue
			}
			t.Run(c.name+"/GPU from "+o.name, func(t *testing.T) {
				ev := cloneEv(c.ev)
				ev.GPUs[0] = o.ev.GPUs[0]
				h := startReal(t, c, true, c.allow)
				_, err := h.send(t, encode(t, ev))
				denied(t, err, "foreign GPU evidence", "GPU 0")
			})
		}
		t.Run(c.name+"/chain of another card", func(t *testing.T) {
			ev := cloneEv(c.ev)
			for _, o := range caps {
				if g := o.ev.GPUs[0]; !bytes.Equal(g.CertChain, ev.GPUs[0].CertChain) && !strings.Contains(o.name, c.name) {
					if dev := deviceOf(t, g.CertChain); dev != deviceOf(t, ev.GPUs[0].CertChain) {
						ev.GPUs[0].CertChain = g.CertChain
						break
					}
				}
			}
			h := startReal(t, c, true, c.allow)
			_, err := h.send(t, encode(t, ev))
			denied(t, err, "swapped chain", "GPU 0")
		})
		if len(c.ev.GPUs) >= 2 {
			t.Run(c.name+"/GPUs reordered", func(t *testing.T) {
				ev := cloneEv(c.ev)
				ev.GPUs[0], ev.GPUs[1] = ev.GPUs[1], ev.GPUs[0]
				h := startReal(t, c, true, c.allow)
				_, err := h.send(t, encode(t, ev))
				denied(t, err, "reordered GPUs (the SNP report commits to the order)", "binding value")
			})
			t.Run(c.name+"/one GPU dropped", func(t *testing.T) {
				ev := cloneEv(c.ev)
				ev.GPUs = ev.GPUs[:1]
				h := startReal(t, c, true, c.allow)
				_, err := h.send(t, encode(t, ev))
				denied(t, err, "a GPU the SNP report covers is missing", "binding value")
			})
		}
		// Policy-side refusals on genuine, unmodified evidence.
		t.Run(c.name+"/measurement not allowed", func(t *testing.T) {
			h := startReal(t, c, true, strings.Replace(c.allow, selector(c.selectors, "snp:measurement:"), strings.Repeat("ab", 48), 1))
			_, err := h.send(t, c.raw)
			denied(t, err, "measurement", "not in allowed_snp_measurements")
		})
		t.Run(c.name+"/clock after the VCEK expires", func(t *testing.T) {
			c2 := c
			c2.at = c.at.AddDate(10, 0, 0)
			h := startReal(t, c2, true, c2.allow)
			_, err := h.send(t, c.raw)
			if status.Code(err) != codes.PermissionDenied {
				t.Fatalf("expired certificates accepted: %v", err)
			}
		})
		hasOwner := slices.Contains(c.selectors, "gpu:endorser:owner")
		if hasOwner {
			t.Run(c.name+"/owner enrolment missing", func(t *testing.T) {
				h := startReal(t, c, false, c.allow)
				_, err := h.send(t, c.raw)
				denied(t, err, "no owner enrolment", "no usable VBIOS reference value")
			})
			t.Run(c.name+"/owner value tampered", func(t *testing.T) {
				h := serve(t, realPlugin(t, c))
				hcl := realHCL(t, false, c.allow)
				hcl = strings.Replace(hcl, `reference_values = ["`, `reference_values = ["`+tamperedOwner(t)+`", "`, 1)
				h.configure(t, e2eTrustDomain, hcl)
				_, err := h.send(t, c.raw)
				denied(t, err, "tampered owner value", "measurement mismatch in blocks [2]")
			})
		}
	}
}

// deviceOf returns the start of a chain's second certificate (the GSP BROM device-identity certificate), which
// differs per card: enough to pick another card's chain for the swap test.
func deviceOf(t *testing.T, chain []byte) string {
	t.Helper()
	i := strings.Index(string(chain), "-----END CERTIFICATE-----")
	return string(chain[i : i+200])
}

// tamperedOwner writes the full owner enrolment with one hex digit changed in block 2 (the lab's n2 case).
func tamperedOwner(t *testing.T) string {
	t.Helper()
	st := testrefs.OwnerFull(t)
	for id, v := range st {
		d := []byte(v[2][0])
		if d[0] == '0' {
			d[0] = '1'
		} else {
			d[0] = '0'
		}
		v[2] = []string{string(d)}
		st[id] = v
	}
	return testrefs.Write(t, st)
}
