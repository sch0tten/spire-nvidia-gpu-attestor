// nvgpu-ocsp asks NVIDIA's OCSP responder whether the certificates of GPU attestation chains are revoked, and
// verifies saved responses offline, with the code the node attestors use (pkg/nvocsp, docs/DESIGN.md §14).
//
//	nvgpu-ocsp check  [-url URL] [nonce flags] [-o DIR] INPUT...   ask the responder now
//	nvgpu-ocsp verify [nonce flags] [-at TIME] INPUT [RESPONSE...]  verify saved responses, no network
//
// An INPUT is a capture directory (attestation-cert-chain.bin, and nonce.hex when it has one), a PEM certificate
// chain (leaf first), or an evidence file of one of the node attestors (JSON, gpus[].cert_chain). For every GPU the
// certificates between the leaf and NVIDIA's root are checked: the device identity certificate and NVIDIA's
// intermediate CAs.
//
// Exit status: 0 no certificate is revoked, 1 a check failed (revoked, unknown, a response that does not verify, the
// responder not reachable), 2 usage.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/version"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/gpuattest"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvocsp"
)

const usage = `usage:
  nvgpu-ocsp check  [-url URL] [nonce flags] [-o DIR] INPUT...
      Ask NVIDIA's OCSP responder about the certificates of every GPU chain in the inputs, verify each response and
      print the statuses. -o DIR also writes the raw responses (gpu<N>-<M>.ocsp, in chain order from the device
      identity certificate up) and the OCSP nonce (ocsp-nonce.hex); it takes one INPUT.
  nvgpu-ocsp verify [nonce flags] [-at TIME] INPUT [RESPONSE...]
      Verify saved responses as a server does, without the network: the RESPONSE files for the one GPU of INPUT in
      chain order, or, with no RESPONSE, the responses stapled in an evidence file. -at is the time to verify at
      (RFC 3339; default now).

  INPUT: a capture directory (attestation-cert-chain.bin; its nonce.hex is the GPU nonce), a PEM chain (leaf
  first), or an evidence file (JSON) of nvidia_gpu_snp, nvidia_gpu_tdx or nvidia_gpu.

  nonce flags (the nonce a response must carry; at most one way):
    -challenge HEX -trust-domain TD   as an agent derives it for that server challenge
    -gpu-nonce HEX                    from the nonce the GPU reports were requested with
    -nonce HEX                        the OCSP nonce itself
  With none: the capture directory's nonce.hex as the GPU nonce, else (check only) a random nonce.

  nvgpu-ocsp -version
`

type deps struct {
	client   *http.Client
	verifier *nvgpu.Verifier
	url      string // default responder
	now      func() time.Time
	random   io.Reader
}

func main() {
	v, err := nvgpu.NewVerifier()
	if err != nil {
		fmt.Fprintln(os.Stderr, "nvgpu-ocsp:", err)
		os.Exit(1)
	}
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, deps{nvocsp.NewClient(30 * time.Second), v, nvocsp.ResponderURL, time.Now, rand.Reader}))
}

func run(args []string, stdout, stderr io.Writer, d deps) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "-version", "--version", "version":
		fmt.Fprintln(stdout, "nvgpu-ocsp", version.Get())
		return 0
	case "-h", "-help", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	case "check", "verify":
	default:
		fmt.Fprintf(stderr, "nvgpu-ocsp: unknown command %q\n%s", args[0], usage)
		return 2
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var n nonceFlags
	fs.StringVar(&n.challenge, "challenge", "", "")
	fs.StringVar(&n.trustDomain, "trust-domain", "", "")
	fs.StringVar(&n.gpuNonce, "gpu-nonce", "", "")
	fs.StringVar(&n.nonce, "nonce", "", "")
	url := fs.String("url", d.url, "")
	out := fs.String("o", "", "")
	at := fs.String("at", "", "")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() == 0 {
		if err != nil {
			fmt.Fprintln(stderr, "nvgpu-ocsp:", err)
		}
		fmt.Fprint(stderr, usage)
		return 2
	}
	var err error
	if args[0] == "check" {
		if *at != "" {
			err = usageError("-at belongs to verify")
		} else {
			err = check(fs.Args(), n, *url, *out, stdout, d)
		}
	} else {
		if *out != "" || *url != d.url {
			err = usageError("-o and -url belong to check")
		} else {
			err = verify(fs.Args(), n, *at, stdout, d)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, "nvgpu-ocsp:", err)
		var u usageError
		if errors.As(err, &u) {
			return 2
		}
		return 1
	}
	return 0
}

type usageError string

func (e usageError) Error() string { return string(e) }

type nonceFlags struct{ challenge, trustDomain, gpuNonce, nonce string }

func hex32(name, s string) ([]byte, error) {
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != 32 {
		return nil, usageError(fmt.Sprintf("%s: want 32 bytes in hex (64 digits)", name))
	}
	return b, nil
}

// resolve returns the OCSP nonce the flags name; nil when they name none.
func (n nonceFlags) resolve() ([]byte, error) {
	ways := 0
	for _, set := range []bool{n.challenge != "" || n.trustDomain != "", n.gpuNonce != "", n.nonce != ""} {
		if set {
			ways++
		}
	}
	switch {
	case ways > 1:
		return nil, usageError("give the nonce one way: -challenge with -trust-domain, -gpu-nonce, or -nonce")
	case n.nonce != "":
		return hex32("-nonce", n.nonce)
	case n.gpuNonce != "":
		g, err := hex32("-gpu-nonce", n.gpuNonce)
		if err != nil {
			return nil, err
		}
		return gpuattest.OCSPNonce(g), nil
	case ways == 1:
		if n.challenge == "" || n.trustDomain == "" || len(n.trustDomain) > evidence.MaxTrustDomainLen {
			return nil, usageError("-challenge and -trust-domain go together")
		}
		ch, err := hex32("-challenge", n.challenge)
		if err != nil {
			return nil, err
		}
		return gpuattest.OCSPNonce(gpuattest.Nonce(n.trustDomain, ch)), nil
	}
	return nil, nil
}

// input is what one INPUT argument holds.
type input struct {
	name     string
	gpus     []nvgpu.Evidence // CertChain, and OCSP when an evidence file carries it
	gpuNonce []byte           // a capture directory's nonce.hex
}

func load(path string) (*input, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	in := &input{name: path}
	if fi.IsDir() {
		chain, err := os.ReadFile(filepath.Join(path, "attestation-cert-chain.bin"))
		if err != nil {
			return nil, err
		}
		in.gpus = []nvgpu.Evidence{{CertChain: chain}}
		if nh, err := os.ReadFile(filepath.Join(path, "nonce.hex")); err == nil {
			if in.gpuNonce, err = hex32(filepath.Join(path, "nonce.hex"), string(nh)); err != nil {
				return nil, err
			}
		}
		return in, nil
	}
	if fi.Size() > evidence.MaxEvidenceSize {
		return nil, fmt.Errorf("%s is %d bytes, limit %d", path, fi.Size(), evidence.MaxEvidenceSize)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) {
		// The GPU part is the same in the three evidence formats; nothing else of the file is looked at.
		var ev struct {
			GPUs []nvgpu.Evidence `json:"gpus"`
		}
		if err := json.Unmarshal(raw, &ev); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if len(ev.GPUs) == 0 || len(ev.GPUs) > evidence.MaxGPUs {
			return nil, fmt.Errorf("%s: %d GPUs in the evidence (1-%d)", path, len(ev.GPUs), evidence.MaxGPUs)
		}
		in.gpus = ev.GPUs
		return in, nil
	}
	in.gpus = []nvgpu.Evidence{{CertChain: raw}}
	return in, nil
}

func deviceOf(chain []*x509.Certificate) string {
	return gpuattest.DeviceSelectorValue(chain[1].Subject.SerialNumber)
}

func describe(w io.Writer, gpu int, chain []*x509.Certificate, st []nvocsp.Status) {
	fmt.Fprintf(w, "  GPU %d, device %s:\n", gpu, deviceOf(chain))
	for _, s := range st {
		until := "no nextUpdate"
		if !s.NextUpdate.IsZero() {
			until = "valid until " + s.NextUpdate.UTC().Format(time.RFC3339)
		}
		fmt.Fprintf(w, "    %s (serial %s): good, signed by %q at %s, %s\n", s.Subject, s.Serial, s.Responder,
			s.ProducedAt.UTC().Format(time.RFC3339), until)
	}
}

func check(paths []string, nf nonceFlags, url, out string, stdout io.Writer, d deps) error {
	if out != "" && len(paths) != 1 {
		return usageError("-o takes one INPUT")
	}
	fixed, err := nf.resolve()
	if err != nil {
		return err
	}
	if err := nvocsp.CheckURL(url); err != nil {
		return usageError(err.Error())
	}
	failed := 0
	for _, path := range paths {
		in, err := load(path)
		if err != nil {
			return err
		}
		nonce := fixed
		switch {
		case nonce != nil:
		case in.gpuNonce != nil:
			nonce = gpuattest.OCSPNonce(in.gpuNonce)
		default:
			nonce = make([]byte, nvocsp.NonceLen)
			if _, err := io.ReadFull(d.random, nonce); err != nil {
				return err
			}
		}
		fmt.Fprintf(stdout, "%s (OCSP nonce %s):\n", in.name, hex.EncodeToString(nonce))
		f := &nvocsp.Fetcher{Client: d.client, URL: url, Nonce: nonce, Now: d.now}
		for i, g := range in.gpus {
			chain, err := d.verifier.VerifiedChain(g.CertChain)
			if err != nil {
				return fmt.Errorf("%s: GPU %d: %w", in.name, i, err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			resp, err := f.Chain(ctx, chain)
			cancel()
			if err != nil {
				failed++
				fmt.Fprintf(stdout, "  GPU %d, device %s: FAILED: %v\n", i, deviceOf(chain), err)
				continue
			}
			st, err := nvocsp.Verify(chain, resp, nonce, d.now())
			if err != nil { // the fetcher verified them already
				return fmt.Errorf("%s: GPU %d: %w", in.name, i, err)
			}
			describe(stdout, i, chain, st)
			if out != "" {
				if err := os.MkdirAll(out, 0o750); err != nil {
					return err
				}
				for j, r := range resp {
					if err := os.WriteFile(filepath.Join(out, fmt.Sprintf("gpu%d-%d.ocsp", i, j)), r, 0o600); err != nil {
						return err
					}
				}
			}
		}
		if out != "" && failed == 0 {
			if err := os.WriteFile(filepath.Join(out, "ocsp-nonce.hex"), []byte(hex.EncodeToString(nonce)+"\n"), 0o600); err != nil {
				return err
			}
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d GPU(s) failed the revocation check", failed)
	}
	return nil
}

func verify(args []string, nf nonceFlags, at string, stdout io.Writer, d deps) error {
	now := d.now()
	if at != "" {
		t, err := time.Parse(time.RFC3339, at)
		if err != nil {
			return usageError("-at: want a time such as 2026-12-28T02:00:00Z")
		}
		now = t
	}
	in, err := load(args[0])
	if err != nil {
		return err
	}
	nonce, err := nf.resolve()
	if err != nil {
		return err
	}
	if nonce == nil {
		if in.gpuNonce == nil {
			return usageError("verify needs the nonce the responses were asked with (-challenge and -trust-domain, -gpu-nonce or -nonce)")
		}
		nonce = gpuattest.OCSPNonce(in.gpuNonce)
	}
	if files := args[1:]; len(files) > 0 {
		if len(in.gpus) != 1 {
			return usageError(fmt.Sprintf("%s holds %d GPUs: RESPONSE files go with one GPU", in.name, len(in.gpus)))
		}
		if len(files) > nvocsp.MaxResponses {
			return usageError(fmt.Sprintf("%d RESPONSE files, at most %d", len(files), nvocsp.MaxResponses))
		}
		in.gpus[0].OCSP = nil
		for _, f := range files {
			fi, err := os.Stat(f)
			if err != nil {
				return err
			}
			if fi.Size() > nvocsp.MaxResponseSize {
				return fmt.Errorf("%s is %d bytes, limit %d", f, fi.Size(), nvocsp.MaxResponseSize)
			}
			r, err := os.ReadFile(f)
			if err != nil {
				return err
			}
			in.gpus[0].OCSP = append(in.gpus[0].OCSP, r)
		}
	}
	// The chain is verified at the same time as the responses: a recorded attestation is checked as it was then.
	v := &nvgpu.Verifier{Roots: d.verifier.Roots, Clock: func() time.Time { return now }}
	fmt.Fprintf(stdout, "%s (OCSP nonce %s, at %s):\n", in.name, hex.EncodeToString(nonce), now.UTC().Format(time.RFC3339))
	for i, g := range in.gpus {
		chain, err := v.VerifiedChain(g.CertChain)
		if err != nil {
			return fmt.Errorf("%s: GPU %d: %w", in.name, i, err)
		}
		if len(g.OCSP) == 0 {
			return fmt.Errorf("%s: GPU %d (device %s) has no OCSP responses", in.name, i, deviceOf(chain))
		}
		st, err := nvocsp.Verify(chain, g.OCSP, nonce, now)
		if err != nil {
			return fmt.Errorf("%s: GPU %d (device %s): %w", in.name, i, deviceOf(chain), err)
		}
		describe(stdout, i, chain, st)
	}
	return nil
}
