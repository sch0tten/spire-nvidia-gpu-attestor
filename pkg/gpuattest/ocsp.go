package gpuattest

// The revocation check of the GPU half (docs/DESIGN.md §14): NVIDIA's OCSP responses for every GPU's certificate
// chain, fetched by the agent for this attestation and stapled into its evidence (pkg/nvocsp).

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvocsp"
)

const ocspNonceDomain = "spire-nvidia-gpu-attestor/v2/ocsp-nonce"

// OCSPNonce is the 32-byte nonce the OCSP requests and responses of an attestation carry: SHA-256(domain ‖
// len‖gpuNonce), where gpuNonce is the nonce the GPU reports carry (Nonce: bound to the trust domain and the server's
// challenge). A response with it was therefore produced by NVIDIA's responder after the server issued the challenge,
// and for no other attestation. The GPU nonce itself is not sent to the responder.
func OCSPNonce(gpuNonce []byte) []byte {
	h := sha256.New()
	h.Write([]byte(ocspNonceDomain))
	writeLV(h, gpuNonce)
	return h.Sum(nil)
}

// OCSPMode is what an Appraiser does with the OCSP responses in the evidence.
type OCSPMode int

const (
	// OCSPOff ignores them: no revocation check, no gpu:ocsp selector. The zero value.
	OCSPOff OCSPMode = iota
	// OCSPAccept verifies them when the evidence carries them (for every GPU, or for none) and refuses the node when
	// one does not verify; evidence without them is accepted, without the gpu:ocsp:good selector.
	OCSPAccept
	// OCSPRequire refuses evidence without them.
	OCSPRequire
)

// The spellings of the modes in the servers' gpu_ocsp setting.
const (
	OCSPOffName     = "off"
	OCSPAcceptName  = "accept"
	OCSPRequireName = "require"
)

// ParseOCSPMode reads a gpu_ocsp value; the empty string is off.
func ParseOCSPMode(s string) (OCSPMode, error) {
	switch s {
	case "", OCSPOffName:
		return OCSPOff, nil
	case OCSPAcceptName:
		return OCSPAccept, nil
	case OCSPRequireName:
		return OCSPRequire, nil
	}
	return OCSPOff, fmt.Errorf("gpu_ocsp = %q: want %q (default), %q or %q", s, OCSPOffName, OCSPAcceptName, OCSPRequireName)
}

// OCSPSelector is the selector of a node whose GPUs all passed the revocation check in this attestation.
const OCSPSelector = "gpu:ocsp:good"

// checkOCSP is Appraise's revocation step for GPU i, after its evidence verified: it returns the verified statuses,
// or nil when the evidence carries no responses and the mode allows that.
func (a *Appraiser) checkOCSP(i int, ev nvgpu.Evidence, f *nvgpu.Result, gpuNonce []byte, now time.Time) ([]nvocsp.Status, error) {
	if a.OCSP == OCSPOff {
		return nil, nil
	}
	if len(ev.OCSP) == 0 {
		if a.OCSP == OCSPRequire {
			return nil, fmt.Errorf("GPU %d (device %s): the evidence carries no OCSP responses and gpu_ocsp = %q requires them "+
				"(set gpu_ocsp = true in the agent's plugin_data)", i, DeviceSelectorValue(f.DeviceID), OCSPRequireName)
		}
		return nil, nil
	}
	st, err := nvocsp.Verify(f.Chain, ev.OCSP, OCSPNonce(gpuNonce), now)
	if err != nil {
		return nil, fmt.Errorf("GPU %d (device %s): revocation check: %w", i, DeviceSelectorValue(f.DeviceID), err)
	}
	return st, nil
}

// Stapler fetches the OCSP responses for GPU evidence on the agent's side.
type Stapler struct {
	// Client makes the requests (nvocsp.NewClient) and URL names the responder (nvocsp.ResponderURL).
	Client *http.Client
	URL    string
	// Timeout bounds the whole of one Staple call (0: DefaultStapleTimeout).
	Timeout time.Duration
	// Verifier checks each chain to the NVIDIA root before anything is asked (nil: the embedded root, wall clock).
	Verifier *nvgpu.Verifier
}

// DefaultStapleTimeout bounds the OCSP exchanges of one attestation: well inside the server's challenge timeout.
const DefaultStapleTimeout = 30 * time.Second

// Staple fills in OCSP for every GPU of gpus, whose reports were requested with gpuNonce: the responses for its
// chain's certificates between the leaf and the root, asked with OCSPNonce(gpuNonce) and verified as the server will
// verify them. Any failure is an error: evidence with responses for some GPUs only is refused by every server.
func (s *Stapler) Staple(ctx context.Context, gpuNonce []byte, gpus []nvgpu.Evidence) error {
	if s == nil || s.Client == nil {
		return errors.New("no OCSP client")
	}
	v := s.Verifier
	if v == nil {
		var err error
		if v, err = nvgpu.NewVerifier(); err != nil {
			return err
		}
	}
	timeout := s.Timeout
	if timeout == 0 {
		timeout = DefaultStapleTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	now := v.Clock
	f := &nvocsp.Fetcher{Client: s.Client, URL: s.URL, Nonce: OCSPNonce(gpuNonce), Now: now}
	for i := range gpus {
		chain, err := v.VerifiedChain(gpus[i].CertChain)
		if err != nil {
			return fmt.Errorf("GPU %d: %w", i, err)
		}
		resp, err := f.Chain(ctx, chain)
		if err != nil {
			return fmt.Errorf("GPU %d: %w", i, err)
		}
		gpus[i].OCSP = resp
	}
	return nil
}
