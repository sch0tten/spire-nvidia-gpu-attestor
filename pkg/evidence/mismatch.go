package evidence

// Telling the three attestors' messages apart. nvidia_gpu_snp and nvidia_gpu_tdx share the hello ({version: 2}) and
// differ in the challenge response (snp_report or tdx_quote); nvidia_gpu has its own hello ({version: 1, tee:
// "none"}) and response ({version: 1, gpus}). Each decoder that refuses a message which is another attestor's says
// so (MismatchError), so an agent pointed at the wrong server, or a server given the wrong plugin, gets "this is an X
// server; the agent speaks Y" instead of a JSON detail. The wire format is unchanged.

import (
	"bytes"
	"encoding/json"
)

// Protocols a message can belong to, as MismatchError.Agent names them.
const (
	SpeaksSNP     = "nvidia_gpu_snp (an SEV-SNP report)"
	SpeaksTDX     = "nvidia_gpu_tdx (a TDX quote)"
	SpeaksGPUOnly = "nvidia_gpu (GPU-only, tee none)"
	// SpeaksFormat2 is the hello nvidia_gpu_snp and nvidia_gpu_tdx share: which of the two only the response shows.
	SpeaksFormat2 = "wire format 2 of nvidia_gpu_snp or nvidia_gpu_tdx"
)

// MismatchError is a refusal of a message that belongs to another attestor's protocol.
type MismatchError struct {
	// Agent is the protocol the message belongs to (one of the Speaks constants).
	Agent string
	// Err is the decoding error.
	Err error
}

// Error is "the agent speaks <Agent> (<Err>)".
func (e *MismatchError) Error() string {
	return "the agent speaks " + e.Agent + " (" + e.Err.Error() + ")"
}

// Unwrap returns the decoding error.
func (e *MismatchError) Unwrap() error { return e.Err }

// speaker says which protocol a message that failed decoding belongs to, from its top-level keys and version ("" when
// it is none of them, or not a JSON object). raw has passed the caller's size bound.
func speaker(raw []byte) string {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return ""
	}
	_, snp := m["snp_report"]
	_, tdx := m["tdx_quote"]
	_, gpus := m["gpus"]
	version := string(bytes.TrimSpace(m["version"]))
	switch {
	case snp && !tdx:
		return SpeaksSNP
	case tdx && !snp:
		return SpeaksTDX
	case snp || tdx:
		return ""
	case string(bytes.TrimSpace(m["tee"])) == `"none"` && version == "1" && !gpus:
		return SpeaksGPUOnly // the GPU-only hello
	case version == "1" && gpus && len(m) == 2:
		return SpeaksGPUOnly // the GPU-only response
	case version == "2" && len(m) == 1:
		return SpeaksFormat2 // the format-2 hello
	}
	return ""
}

// mismatch wraps err in a MismatchError when raw belongs to a protocol other than own.
func mismatch(raw []byte, err error, own ...string) error {
	s := speaker(raw)
	if s == "" {
		return err
	}
	for _, o := range own {
		if s == o {
			return err
		}
	}
	return &MismatchError{Agent: s, Err: err}
}
