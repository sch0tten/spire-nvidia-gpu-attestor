// Package agentkit is what the three agent plugins (nvidia_gpu_snp in internal/agent, nvidia_gpu_tdx in
// internal/tdxagent, nvidia_gpu in internal/gpuagent) share: the settings of the OCSP stapling and the collection
// option made from them, so that the three agents fetch and staple NVIDIA's OCSP responses the same way.
package agentkit

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/hashicorp/go-hclog"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/gpuattest"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvocsp"
)

// RequestTimeout bounds one exchange with the OCSP responder; gpuattest.DefaultStapleTimeout bounds all of them.
const RequestTimeout = 10 * time.Second

// OCSP are the agents' stapling settings.
type OCSP struct {
	// Enabled is gpu_ocsp: fetch NVIDIA's OCSP responses for every GPU certificate chain at each attestation and
	// staple them into the evidence. Off by default: the agent then makes no network call of its own.
	Enabled bool
	// URL is gpu_ocsp_url: another responder address than NVIDIA's (a forwarding proxy). HTTPS only. A response is
	// verified by its signature wherever it came from; the request names the device.
	URL string
}

// Check validates the settings.
func (o OCSP) Check() error {
	if o.URL == "" {
		return nil
	}
	if !o.Enabled {
		return errors.New("gpu_ocsp_url is set but gpu_ocsp is not true")
	}
	if err := nvocsp.CheckURL(o.URL); err != nil {
		return fmt.Errorf("gpu_ocsp_url: %w", err)
	}
	return nil
}

// Hooks replace, in tests, what the stapling takes from outside the plugin: the HTTP client (nil: a client with
// RequestTimeout that follows redirects over HTTPS only) and the verifier of the chains and of the responses (nil:
// the embedded NVIDIA root and the wall clock). The plugins leave both nil.
type Hooks struct {
	Client   *http.Client
	Verifier *nvgpu.Verifier
}

// Stapler returns the stapler for these settings, or nil when stapling is off.
func (o OCSP) Stapler(h Hooks) *gpuattest.Stapler {
	if !o.Enabled {
		return nil
	}
	client := h.Client
	if client == nil {
		client = nvocsp.NewClient(RequestTimeout)
	}
	u := o.URL
	if u == "" {
		u = nvocsp.ResponderURL
	}
	return &gpuattest.Stapler{Client: client, URL: u, Verifier: h.Verifier}
}

// Options are the evidence.Collect options for a stapler (none when it is nil). The stapling is logged at debug level
// with its duration: it is the one step of the collection that leaves the node.
func Options(ctx context.Context, s *gpuattest.Stapler, log hclog.Logger) []evidence.Option {
	if s == nil {
		return nil
	}
	return []evidence.Option{evidence.WithOCSP(func(gpuNonce []byte, gpus []nvgpu.Evidence) error {
		start := time.Now()
		if err := s.Staple(ctx, gpuNonce, gpus); err != nil {
			return err
		}
		n := 0
		for _, g := range gpus {
			n += len(g.OCSP)
		}
		log.Debug("OCSP responses stapled", "gpus", len(gpus), "responses", n, "responder", s.URL,
			"elapsed", time.Since(start).Round(time.Millisecond).String())
		return nil
	})}
}
