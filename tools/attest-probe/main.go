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
)

func main() {
	server := flag.String("server", "", "SPIRE server address host:port")
	bundlePath := flag.String("bundle", "", "PEM trust bundle of the SPIRE server")
	td := flag.String("td", "", "trust domain")
	replay := flag.String("replay", "", "send this recorded challenge response instead of collecting")
	out := flag.String("out", "", "directory for challenge.hex, evidence.json, result.json")
	evTD := flag.String("evidence-td", "", "bind the collected evidence to this trust domain instead of -td (negative test)")
	att := flag.String("attestor", "snp", "snp (nvidia_gpu_snp), gpu (nvidia_gpu) or tdx (nvidia_gpu_tdx)")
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
	if *server == "" || *bundlePath == "" || *td == "" {
		flag.Usage()
		os.Exit(2)
	}
	if *evTD == "" {
		*evTD = *td
	}
	res, err := run(attestors[*att], *server, *bundlePath, *td, *evTD, *replay, *out)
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
	collect func(td string, challenge []byte) (any, error)
}

var attestors = map[string]attestor{
	"snp": {"nvidia_gpu_snp",
		func() ([]byte, error) { return json.Marshal(evidence.Hello{Version: evidence.Version}) },
		func(td string, ch []byte) (any, error) { return evidence.Collect(collector.New(), td, ch) }},
	"gpu": {"nvidia_gpu",
		func() ([]byte, error) {
			return json.Marshal(evidence.GPUOnlyHello{Version: evidence.GPUOnlyVersion, TEE: evidence.TEENone})
		},
		func(td string, ch []byte) (any, error) { return evidence.CollectGPUOnly(collector.New(), td, ch) }},
	"tdx": {"nvidia_gpu_tdx",
		func() ([]byte, error) { return json.Marshal(evidence.Hello{Version: evidence.Version}) },
		func(td string, ch []byte) (any, error) { return evidence.CollectTDX(tdxcollector.New(), td, ch) }},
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
}

func run(a attestor, server, bundlePath, td, evTD, replay, out string) (*result, error) {
	t0 := time.Now()
	res := &result{Time: t0.UTC().Format(time.RFC3339Nano), Attestor: a.name, Mode: "live"}
	if replay != "" {
		res.Mode = "replay"
	} else if evTD != td {
		res.EvidenceTD = evTD
	}
	conn, err := dial(server, bundlePath, td)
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
		ev, err := a.collect(evTD, ch)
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

// dial connects with TLS, verifying the server's chain against the bundle and its SPIFFE ID (spiffe://td/spire/server).
func dial(addr, bundlePath, td string) (*grpc.ClientConn, error) {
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
					return nil
				}
			}
			return fmt.Errorf("server certificate is not %s", want)
		},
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
