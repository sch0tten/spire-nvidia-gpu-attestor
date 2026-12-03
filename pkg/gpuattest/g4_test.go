package gpuattest

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/testrefs"
)

// TestG4NonceIsTheRecorderChallenge: each G4 capture answered its recorder challenge for trust domain example.org
// (nonce.hex = Nonce("example.org", challenge.hex)), so the server tests can replay it through the GPU-only plugin.
func TestG4NonceIsTheRecorderChallenge(t *testing.T) {
	for _, name := range []string{testrefs.G4Capture, testrefs.G4ReadyCapture} {
		ch, err := hex.DecodeString(strings.TrimSpace(string(fixtures.Read(t, "gpu", name, "challenge.hex"))))
		if err != nil {
			t.Fatal(err)
		}
		_, _, n := fixtures.GPU(t, name)
		if !bytes.Equal(Nonce("example.org", ch), n) {
			t.Errorf("%s: nonce.hex is not Nonce(example.org, challenge.hex)", name)
		}
	}
}
