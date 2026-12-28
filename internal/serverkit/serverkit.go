// Package serverkit is what the three server plugins (nvidia_gpu_snp in internal/server, nvidia_gpu_tdx in
// internal/tdxserver, nvidia_gpu in internal/gpuserver) share, so that a fix to one is a fix to all:
//
//   - the attestation exchange (Exchange): hello, challenge, expiry, decoding, and the refusal handling (a bounded
//     reason; terse refusals by default, docs/DESIGN.md §8 decision 8);
//   - the GPU half's settings (GPUSettings: reference_values, min_gpus, uncovered_blocks, owner_values), checked and
//     turned into a pkg/gpuattest Appraiser the same way by every plugin;
//   - the log line for GPUs accepted with uncovered blocks.
//
// Each plugin keeps its own configuration, CPU-TEE verification, policy and agent ID.
package serverkit

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/hashicorp/go-hclog"
	nodeattestorv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/nodeattestor/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/evidence"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/gpuattest"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/refvals"
)

// MaxReasonLen bounds a refusal reason in the log and in the gRPC status (recheck R3: a 1 MiB response used to make
// a 4 MiB log line).
const MaxReasonLen = 512

// DefaultChallengeTimeout bounds the time between the challenge and its response. Collecting the evidence takes
// ~0.1 s per attestation on the lab's hardware; a minute leaves room for slow NVML initialisation on large nodes.
const DefaultChallengeTimeout = time.Minute

// Bounded cuts s to MaxReasonLen bytes (on a UTF-8 boundary) and says how long it was.
func Bounded(s string) string {
	if len(s) <= MaxReasonLen {
		return s
	}
	return strings.ToValidUTF8(s[:MaxReasonLen], "") + fmt.Sprintf("… (%d bytes in all)", len(s))
}

// RefusalRef is a random reference that ties the agent's terse refusal to the reason in the server log.
func RefusalRef() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// NewChallenge returns evidence.ChallengeSize random bytes.
func NewChallenge() ([]byte, error) {
	b := make([]byte, evidence.ChallengeSize)
	_, err := rand.Read(b)
	return b, err
}

// Exchange is one plugin's attestation exchange: payload (hello) -> challenge -> response -> attributes. E is the
// plugin's decoded evidence.
type Exchange[E any] struct {
	// Name is the plugin's name (its selector type), for messages that name the server; Note follows it there
	// (e.g. " (GPU-only, tee none)").
	Name string
	Note string
	// Logger gets the refusal reasons (Warn) and the attested nodes (Debug).
	Logger hclog.Logger
	// CheckHello decodes and checks the agent's first message.
	CheckHello func(raw []byte) error
	// Challenge makes the challenge; Timeout is how long it stays answerable.
	Challenge func() ([]byte, error)
	Timeout   time.Duration
	// Decode parses the challenge response; its errors describe the public wire format and reach the agent in full.
	Decode func(raw []byte) (E, error)
	// Appraise verifies the decoded evidence against the challenge; its errors are refusals (terse unless
	// DetailedRefusals).
	Appraise func(challenge []byte, ev E) (*nodeattestorv1.AgentAttributes, error)
	// DetailedRefusals sends the reason to the agent too (detailed_refusals).
	DetailedRefusals bool
}

// Run carries out the exchange on one Attest stream.
func (x Exchange[E]) Run(stream nodeattestorv1.NodeAttestor_AttestServer) error {
	req, err := stream.Recv()
	if err != nil {
		return err
	}
	if err := x.CheckHello(req.GetPayload()); err != nil {
		reason := Bounded(x.wireError(err))
		x.Logger.Warn("node attestation refused", "reason", reason)
		return status.Errorf(codes.InvalidArgument, "attestation payload: %s", reason)
	}
	ch, err := x.Challenge()
	if err != nil {
		return status.Errorf(codes.Internal, "challenge: %v", err)
	}
	if err := stream.Send(&nodeattestorv1.AttestResponse{Response: &nodeattestorv1.AttestResponse_Challenge{Challenge: ch}}); err != nil {
		return err
	}
	resp, err := RecvWithin(stream, x.Timeout)
	if err != nil {
		return err
	}
	ev, err := x.Decode(resp.GetChallengeResponse())
	if err != nil {
		reason := Bounded(x.wireError(err)) // attacker-chosen bytes (a quoted JSON key) can be in it
		x.Logger.Warn("node attestation refused", "reason", reason)
		return status.Errorf(codes.InvalidArgument, "challenge response: %s", reason)
	}
	attrs, err := x.Appraise(ch, ev)
	if err != nil {
		ref := RefusalRef()
		reason := Bounded(err.Error())
		x.Logger.Warn("node attestation refused", "ref", ref, "reason", reason)
		if x.DetailedRefusals {
			return status.Errorf(codes.PermissionDenied, "attestation refused (ref %s): %s", ref, reason)
		}
		// The caller is not authenticated: the reason (which measurement, block or RIM id failed) stays in the
		// server log, under the reference the agent's log shows (DESIGN §8, decision 8).
		return status.Errorf(codes.PermissionDenied, "attestation refused (ref %s; the reason is in the SPIRE server log)", ref)
	}
	x.Logger.Debug("node attested", "agent_id", attrs.SpiffeId, "selectors", strings.Join(attrs.SelectorValues, " "))
	return stream.Send(&nodeattestorv1.AttestResponse{Response: &nodeattestorv1.AttestResponse_AgentAttributes{AgentAttributes: attrs}})
}

// wireError is a decoding error's message; when the message is another attestor's, it names this server first:
// "this is an nvidia_gpu_tdx server; the agent speaks nvidia_gpu (GPU-only, tee none) (<decoding error>)".
func (x Exchange[E]) wireError(err error) string {
	var m *evidence.MismatchError
	if errors.As(err, &m) {
		return "this is an " + x.Name + " server" + x.Note + "; " + err.Error()
	}
	return err.Error()
}

// RecvWithin receives the challenge response, or gives up after d: a challenge expires.
func RecvWithin(stream nodeattestorv1.NodeAttestor_AttestServer, d time.Duration) (*nodeattestorv1.AttestRequest, error) {
	type result struct {
		req *nodeattestorv1.AttestRequest
		err error
	}
	c := make(chan result, 1)
	go func() {
		r, err := stream.Recv()
		c <- result{r, err}
	}()
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case r := <-c:
		return r.req, r.err
	case <-t.C:
		// returning ends the RPC; the pending Recv then returns and the goroutine exits
		return nil, status.Errorf(codes.DeadlineExceeded, "no challenge response within %s", d)
	}
}

// GPUSettings are the GPU half's configuration keys, the same in every server plugin.
type GPUSettings struct {
	// ReferenceValues are the reference-value files (reference_values).
	ReferenceValues []string
	// MinGPUs is min_gpus (0 means 1).
	MinGPUs int
	// UncoveredBlocks is uncovered_blocks: "refuse" (default, also "") or "report".
	UncoveredBlocks string
	// OwnerValues is owner_values: "fallback" (default, also "": an owner VBIOS value is used only where no usable
	// vendor value exists) or "supplement" (also checked on top of a vendor VBIOS value; refvals.Options).
	OwnerValues string
	// OCSP is gpu_ocsp, the revocation check on the OCSP responses the agent staples (docs/DESIGN.md §14): "off"
	// (default, also ""), "accept" (verified when present) or "require" (evidence without them is refused).
	OCSP string
}

// Check validates the settings without loading anything.
func (s GPUSettings) Check() error {
	switch s.UncoveredBlocks {
	case "", "refuse", "report":
	default:
		return fmt.Errorf("uncovered_blocks = %q: want \"refuse\" (default) or \"report\"", s.UncoveredBlocks)
	}
	switch s.OwnerValues {
	case "", "fallback", "supplement":
	default:
		return fmt.Errorf("owner_values = %q: want \"fallback\" (default) or \"supplement\"", s.OwnerValues)
	}
	if s.MinGPUs < 0 || s.MinGPUs > evidence.MaxGPUs {
		return fmt.Errorf("min_gpus = %d: want 0-%d (0 means 1)", s.MinGPUs, evidence.MaxGPUs)
	}
	if _, err := gpuattest.ParseOCSPMode(s.OCSP); err != nil {
		return err
	}
	return nil
}

// LoadRefs loads the reference values; a set with no value is an error.
func (s GPUSettings) LoadRefs() (refvals.Refs, error) {
	refs, err := refvals.LoadRefs(s.ReferenceValues...)
	if err != nil {
		return refvals.Refs{}, fmt.Errorf("reference_values: %w", err)
	}
	if len(refs.Values) == 0 {
		return refvals.Refs{}, errors.New("reference_values: no reference value in the files")
	}
	return refs, nil
}

// Appraiser returns the GPU appraiser for refs (from LoadRefs) with the embedded NVIDIA root, the given clock and
// these settings.
func (s GPUSettings) Appraiser(refs refvals.Refs, now func() time.Time) (*gpuattest.Appraiser, error) {
	ga, err := gpuattest.NewRefs(refs)
	if err != nil {
		return nil, fmt.Errorf("GPU appraiser: %w", err)
	}
	ga.Verifier.Clock = now
	if s.MinGPUs > 0 {
		ga.MinGPUs = s.MinGPUs
	}
	ga.AllowUncovered = s.UncoveredBlocks == "report"
	ga.OwnerSupplement = s.OwnerValues == "supplement"
	if ga.OCSP, err = gpuattest.ParseOCSPMode(s.OCSP); err != nil {
		return nil, err
	}
	return ga, nil
}

// Warnings are the GPU settings a server warns about at Configure (and returns from Validate). With gpu_ocsp =
// "accept" a node whose agent staples nothing is still admitted, so the check holds only for entries that name the
// selector.
func (s GPUSettings) Warnings() []string {
	if s.OCSP == gpuattest.OCSPAcceptName {
		return []string{"gpu_ocsp = \"accept\": NVIDIA's OCSP responses are verified when an agent staples them, and a node " +
			"whose agent staples none is still admitted. Entries must name the selector " + gpuattest.OCSPSelector +
			" to exclude such a node; gpu_ocsp = \"require\" refuses it"}
	}
	return nil
}

// LogOCSP logs, at Debug, the revocation statuses verified for each GPU; kv names the node.
func LogOCSP(l hclog.Logger, gpus []gpuattest.GPU, kv ...any) {
	for i, gpu := range gpus {
		for _, st := range gpu.OCSP {
			args := append(append([]any{}, kv...), "gpu", i, "certificate", st.Subject, "serial", st.Serial,
				"responder", st.Responder, "produced_at", st.ProducedAt.UTC().Format(time.RFC3339))
			l.Debug("GPU certificate not revoked (OCSP)", args...)
		}
	}
}

// LogUncovered logs, at Info, every GPU accepted with blocks no reference value covers (uncovered_blocks = "report");
// kv names the node (e.g. "report_id", id).
func LogUncovered(l hclog.Logger, gpus []gpuattest.GPU, kv ...any) {
	for i, gpu := range gpus {
		if len(gpu.Appraisal.Uncovered) > 0 {
			args := append(append([]any{}, kv...), "gpu", i, "device", gpu.Facts.DeviceID, "vbios_rim", gpu.Facts.VbiosRimID,
				"uncovered_blocks", fmt.Sprint(gpu.Appraisal.Uncovered))
			l.Info("GPU measurements accepted with blocks no reference value covers (uncovered_blocks = report)", args...)
		}
	}
}
