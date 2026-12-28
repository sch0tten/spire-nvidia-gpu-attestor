// attest-probe is a lab tool, not part of the plugin: it plays a SPIRE agent's node attestation against a live SPIRE
// server (AgentService.AttestAgent) with the evidence of one of the three attestors (-attestor snp: nvidia_gpu_snp,
// the default; gpu: nvidia_gpu, GPU only; tdx: nvidia_gpu_tdx), so the server half can be tested with inputs a real
// agent would never send.
//
//	attest-probe -server host:port -bundle bundle.pem -td example.org -out dir       live: collect for the server's
//	                                                                                  challenge (pkg/collector, the
//	                                                                                  agent half's code) and save it
//	attest-probe -server host:port -bundle bundle.pem -td example.org -replay ev.json replay a recorded response
//	attest-probe ... -td example.org -evidence-td other.example -out dir             live, but the evidence is bound
//	                                                                                  to another trust domain (the
//	                                                                                  server must refuse it)
//	attest-probe ... -ocsp -out dir                                                   live, with NVIDIA's OCSP
//	                                                                                  responses stapled as an agent
//	                                                                                  with gpu_ocsp = true does
//	attest-probe ... -ocsp -ocsp-tamper MODE                                          the same, then the stapled
//	                                                                                  responses altered (a server that
//	                                                                                  checks them must refuse)
//	attest-probe ... -ocsp-from old/evidence.json                                     live evidence with the responses
//	                                                                                  of an earlier attestation
//	attest-probe -raw -attestor tdx -td example.org -out dir                          no server: evidence for a
//	                                                                                  challenge of the probe's own,
//	                                                                                  with the TDX quote and a capture
//	                                                                                  directory per GPU (raw.go)
//
// -ocsp-tamper modes: drop (GPU 0 loses the response for its device certificate), swap (GPU 0's first two responses
// change places), flip (one bit of GPU 0's first response), other-nonce (genuine fresh responses asked with another
// nonce than this attestation's), partial (only GPU 0 keeps its responses; needs two GPUs).
//
// -out writes challenge.hex, evidence.json and result.json: an end-to-end fixture (the evidence answers exactly that
// challenge). Exit status: 0 attested, 1 refused, 2 usage or transport error.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	agentv1 "github.com/spiffe/spire-api-sdk/proto/spire/api/server/agent/v1"
	"github.com/spiffe/spire-api-sdk/proto/spire/api/types"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/version"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/collector"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/collector/tdxcollector"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/gpuattest"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvocsp"
)

func main() {
	server := flag.String("server", "", "SPIRE server address host:port")
	bundlePath := flag.String("bundle", "", "PEM trust bundle of the SPIRE server")
	td := flag.String("td", "", "trust domain")
	replay := flag.String("replay", "", "send this recorded challenge response instead of collecting")
	out := flag.String("out", "", "directory for challenge.hex, evidence.json, result.json")
	evTD := flag.String("evidence-td", "", "bind the collected evidence to this trust domain instead of -td (negative test)")
	att := flag.String("attestor", "snp", "snp (nvidia_gpu_snp), gpu (nvidia_gpu) or tdx (nvidia_gpu_tdx)")
	var o ocspOptions
	flag.BoolVar(&o.staple, "ocsp", false, "staple NVIDIA's OCSP responses for the GPU certificates, as an agent with gpu_ocsp = true")
	flag.StringVar(&o.url, "ocsp-url", nvocsp.ResponderURL, "OCSP responder (https)")
	flag.StringVar(&o.tamper, "ocsp-tamper", "", "alter the stapled responses: drop, swap, flip, other-nonce or partial (negative tests; needs -ocsp)")
	flag.StringVar(&o.from, "ocsp-from", "", "staple the OCSP responses of this recorded evidence file instead of asking the responder (negative test)")
	flag.BoolVar(&tlsClassical, "tls-classical", false, "offer the server only classical key exchange groups (X25519, P-256, P-384), "+
		"no post-quantum hybrid: a server that requires one must refuse the connection")
	rawMode := flag.Bool("raw", false, "no server: collect evidence for a challenge of the probe's own and write it to -out, "+
		"with the TDX quote and one capture directory per GPU for the offline tools (needs -td and -out)")
	showVersion := flag.Bool("version", false, "print the version and commit and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("attest-probe", version.Get())
		return
	}
	if _, ok := attestors[*att]; !ok {
		fmt.Fprintf(os.Stderr, "attest-probe: -attestor %q: want snp, gpu or tdx\n", *att)
		os.Exit(2)
	}
	if *rawMode {
		if *td == "" || *out == "" || *replay != "" || *server != "" {
			fmt.Fprintln(os.Stderr, "attest-probe: -raw needs -td and -out, and takes no -server or -replay")
			os.Exit(2)
		}
		if err := o.check(""); err != nil {
			fmt.Fprintln(os.Stderr, "attest-probe:", err)
			os.Exit(2)
		}
		if err := raw(attestors[*att], *td, *out, o); err != nil {
			fmt.Fprintln(os.Stderr, "attest-probe:", err)
			os.Exit(2)
		}
		return
	}
	if *server == "" || *bundlePath == "" || *td == "" {
		flag.Usage()
		os.Exit(2)
	}
	if err := o.check(*replay); err != nil {
		fmt.Fprintln(os.Stderr, "attest-probe:", err)
		os.Exit(2)
	}
	if *evTD == "" {
		*evTD = *td
	}
	res, err := run(attestors[*att], *server, *bundlePath, *td, *evTD, *replay, *out, o)
	if res != nil && *out != "" {
		b, _ := json.MarshalIndent(res, "", " ")
		_ = os.WriteFile(filepath.Join(*out, "result.json"), append(b, '\n'), 0o600)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "attest-probe:", err)
		if res != nil && res.Refused {
			os.Exit(1)
		}
		os.Exit(2)
	}
	fmt.Printf("attested: %s (reattestable %v) in %s\n", res.SpiffeID, res.Reattestable, res.Duration)
}

// attestor is one node attestor's protocol as the agent half speaks it.
type attestor struct {
	name    string
	hello   func() ([]byte, error)
	collect func(td string, challenge []byte, opts ...evidence.Option) (any, error)
}

var attestors = map[string]attestor{
	"snp": {"nvidia_gpu_snp",
		func() ([]byte, error) { return json.Marshal(evidence.Hello{Version: evidence.Version}) },
		func(td string, ch []byte, opts ...evidence.Option) (any, error) {
			return evidence.Collect(collector.New(), td, ch, opts...)
		}},
	"gpu": {"nvidia_gpu",
		func() ([]byte, error) {
			return json.Marshal(evidence.GPUOnlyHello{Version: evidence.GPUOnlyVersion, TEE: evidence.TEENone})
		},
		func(td string, ch []byte, opts ...evidence.Option) (any, error) {
			return evidence.CollectGPUOnly(collector.New(), td, ch, opts...)
		}},
	"tdx": {"nvidia_gpu_tdx",
		func() ([]byte, error) { return json.Marshal(evidence.Hello{Version: evidence.Version}) },
		func(td string, ch []byte, opts ...evidence.Option) (any, error) {
			return evidence.CollectTDX(tdxcollector.New(), td, ch, opts...)
		}},
}

// ocspOptions are the probe's OCSP stapling settings: what an agent with gpu_ocsp = true does, and the ways a
// client can get it wrong on purpose.
type ocspOptions struct {
	staple bool
	url    string
	tamper string
	from   string
}

var tamperModes = map[string]bool{"": true, "drop": true, "swap": true, "flip": true, "other-nonce": true, "partial": true}

func (o ocspOptions) check(replay string) error {
	switch {
	case !tamperModes[o.tamper]:
		return fmt.Errorf("-ocsp-tamper %q: want drop, swap, flip, other-nonce or partial", o.tamper)
	case o.tamper != "" && !o.staple:
		return errors.New("-ocsp-tamper needs -ocsp")
	case o.staple && o.from != "":
		return errors.New("-ocsp and -ocsp-from exclude each other")
	case (o.staple || o.from != "") && replay != "":
		return errors.New("-replay sends a recorded response as it is: -ocsp and -ocsp-from do not apply")
	}
	if o.staple {
		return nvocsp.CheckURL(o.url)
	}
	return nil
}

func (o ocspOptions) mode() string {
	switch {
	case o.from != "":
		return "from " + filepath.Base(filepath.Dir(o.from))
	case o.staple && o.tamper != "":
		return "stapled, " + o.tamper
	case o.staple:
		return "stapled"
	}
	return ""
}

// option returns the collection option for these settings (none when there is nothing to staple); ms receives the
// time the exchange with the responder took.
func (o ocspOptions) option(ms *int64) ([]evidence.Option, error) {
	if o.from != "" {
		raw, err := os.ReadFile(o.from)
		if err != nil {
			return nil, err
		}
		var old struct {
			GPUs []nvgpu.Evidence `json:"gpus"`
		}
		if err := json.Unmarshal(raw, &old); err != nil {
			return nil, fmt.Errorf("%s: %w", o.from, err)
		}
		return []evidence.Option{evidence.WithOCSP(func(_ []byte, gpus []nvgpu.Evidence) error {
			if len(old.GPUs) != len(gpus) {
				return fmt.Errorf("%s holds %d GPUs, this node has %d", o.from, len(old.GPUs), len(gpus))
			}
			for i := range gpus {
				if len(old.GPUs[i].OCSP) == 0 {
					return fmt.Errorf("%s: GPU %d has no OCSP responses", o.from, i)
				}
				gpus[i].OCSP = old.GPUs[i].OCSP
			}
			return nil
		})}, nil
	}
	if !o.staple {
		return nil, nil
	}
	s := &gpuattest.Stapler{Client: nvocsp.NewClient(10 * time.Second), URL: o.url}
	return []evidence.Option{evidence.WithOCSP(func(gpuNonce []byte, gpus []nvgpu.Evidence) error {
		nonce := gpuNonce
		if o.tamper == "other-nonce" {
			// genuine, fresh, good responses that answer a request this attestation did not make
			nonce = append([]byte(nil), gpuNonce...)
			nonce[0] ^= 0x01
		}
		start := time.Now()
		if err := s.Staple(context.Background(), nonce, gpus); err != nil {
			return err
		}
		*ms = time.Since(start).Milliseconds()
		first := gpus[0].OCSP
		switch o.tamper {
		case "drop":
			gpus[0].OCSP = first[1:]
		case "swap":
			if len(first) < 2 {
				return errors.New("-ocsp-tamper swap: GPU 0 has one response")
			}
			gpus[0].OCSP = append([][]byte{first[1], first[0]}, first[2:]...)
		case "flip":
			b := append([]byte(nil), first[0]...)
			b[len(b)/2] ^= 0x01
			gpus[0].OCSP = append([][]byte{b}, first[1:]...)
		case "partial":
			if len(gpus) < 2 {
				return errors.New("-ocsp-tamper partial: this node has one GPU")
			}
			for i := 1; i < len(gpus); i++ {
				gpus[i].OCSP = nil
			}
		}
		return nil
	})}, nil
}

type result struct {
	Time         string `json:"time"`
	Attestor     string `json:"attestor"`
	Mode         string `json:"mode"`
	EvidenceTD   string `json:"evidence_trust_domain,omitempty"`
	Challenge    string `json:"challenge,omitempty"`
	SpiffeID     string `json:"spiffe_id,omitempty"`
	Reattestable bool   `json:"reattestable,omitempty"`
	Refused      bool   `json:"refused"`
	Error        string `json:"error,omitempty"`
	Code         string `json:"code,omitempty"`
	Duration     string `json:"duration"`
	CollectMs    int64  `json:"collect_ms,omitempty"`
	// OCSP says what was stapled ("stapled", "stapled, <tamper mode>", "from <recording>"); OCSPMs is the time the
	// exchanges with the responder took, part of CollectMs.
	OCSP   string `json:"ocsp,omitempty"`
	OCSPMs int64  `json:"ocsp_ms,omitempty"`
	// TLS and TLSGroup are what the handshake with the SPIRE server negotiated: the protocol version and the key
	// exchange group (X25519MLKEM768 is the hybrid post-quantum group that Go offers first since 1.24).
	TLS      string `json:"tls,omitempty"`
	TLSGroup string `json:"tls_group,omitempty"`
}

func run(a attestor, server, bundlePath, td, evTD, replay, out string, o ocspOptions) (*result, error) {
	t0 := time.Now()
	res := &result{Time: t0.UTC().Format(time.RFC3339Nano), Attestor: a.name, Mode: "live", OCSP: o.mode()}
	opts, err := o.option(&res.OCSPMs)
	if err != nil {
		return nil, err
	}
	if replay != "" {
		res.Mode = "replay"
	} else if evTD != td {
		res.EvidenceTD = evTD
	}
	conn, err := dial(server, bundlePath, td, func(version, group string) { res.TLS, res.TLSGroup = version, group })
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	stream, err := agentv1.NewAgentClient(conn).AttestAgent(ctx)
	if err != nil {
		return nil, err
	}
	csr, err := newCSR()
	if err != nil {
		return nil, err
	}
	hello, err := a.hello()
	if err != nil {
		return nil, err
	}
	if err := stream.Send(&agentv1.AttestAgentRequest{Step: &agentv1.AttestAgentRequest_Params_{Params: &agentv1.AttestAgentRequest_Params{
		Data:   &types.AttestationData{Type: a.name, Payload: hello},
		Params: &agentv1.AgentX509SVIDParams{Csr: csr},
	}}}); err != nil {
		return nil, err
	}
	finish := func(err error) (*result, error) {
		res.Duration = time.Since(t0).Round(time.Millisecond).String()
		if err != nil {
			s := status.Convert(err)
			res.Refused, res.Error, res.Code = true, s.Message(), s.Code().String()
			return res, err
		}
		return res, nil
	}
	r, err := stream.Recv()
	if err != nil {
		return finish(err)
	}
	ch := r.GetChallenge()
	if len(ch) == 0 {
		return finish(errors.New("server sent no challenge"))
	}
	res.Challenge = hex.EncodeToString(ch)
	var raw []byte
	if replay != "" {
		if raw, err = os.ReadFile(replay); err != nil {
			return nil, err
		}
	} else {
		tc := time.Now()
		ev, err := a.collect(evTD, ch, opts...)
		if err != nil {
			return nil, fmt.Errorf("collect: %w", err)
		}
		res.CollectMs = time.Since(tc).Milliseconds()
		if raw, err = json.Marshal(ev); err != nil {
			return nil, err
		}
	}
	if out != "" {
		if err := os.MkdirAll(out, 0o750); err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(out, "challenge.hex"), []byte(res.Challenge+"\n"), 0o600); err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(out, "evidence.json"), raw, 0o600); err != nil {
			return nil, err
		}
	}
	if err := stream.Send(&agentv1.AttestAgentRequest{Step: &agentv1.AttestAgentRequest_ChallengeResponse{ChallengeResponse: raw}}); err != nil {
		return finish(err)
	}
	r, err = stream.Recv()
	if err != nil {
		return finish(err)
	}
	svid := r.GetResult().GetSvid()
	if svid == nil || svid.Id == nil {
		return finish(errors.New("no SVID in the result"))
	}
	res.SpiffeID = fmt.Sprintf("spiffe://%s%s", svid.Id.TrustDomain, svid.Id.Path)
	res.Reattestable = r.GetResult().GetReattestable()
	return finish(nil)
}

// tlsClassical (-tls-classical) offers the server no post-quantum key exchange group.
var tlsClassical bool

// dial connects with TLS, verifying the server's chain against the bundle and its SPIFFE ID (spiffe://td/spire/server).
// negotiated, when not nil, is called with the TLS version and the key exchange group of each handshake (for example
// "TLS 1.3", "X25519MLKEM768"): what protects the attestation RPC in transit.
func dial(addr, bundlePath, td string, negotiated func(version, group string)) (*grpc.ClientConn, error) {
	pemBytes, err := os.ReadFile(bundlePath)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pemBytes) {
		return nil, errors.New("no certificate in the bundle")
	}
	want := "spiffe://" + td + "/spire/server"
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, //nolint:gosec // replaced by VerifyConnection: SPIFFE IDs are not host names
		// VerifyConnection runs on every handshake, resumed sessions included.
		VerifyConnection: func(cs tls.ConnectionState) error {
			certs := cs.PeerCertificates
			if len(certs) == 0 {
				return errors.New("no server certificate")
			}
			inter := x509.NewCertPool()
			for _, c := range certs[1:] {
				inter.AddCert(c)
			}
			if _, err := certs[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter}); err != nil {
				return err
			}
			for _, u := range certs[0].URIs {
				if u.String() == want {
					if negotiated != nil {
						negotiated(tls.VersionName(cs.Version), cs.CurveID.String())
					}
					return nil
				}
			}
			return fmt.Errorf("server certificate is not %s", want)
		},
	}
	if tlsClassical {
		// What a client without the hybrid groups offers. A server that requires a post-quantum key exchange
		// (SPIRE's experimental require_pq_kem) must refuse the handshake.
		cfg.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}
	}
	return grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(cfg)))
}

func newCSR() ([]byte, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
	if err != nil {
		return nil, err
	}
	return der, nil
}
