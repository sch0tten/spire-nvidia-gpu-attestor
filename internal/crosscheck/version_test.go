package crosscheck

import (
	"bytes"
	"strings"
	"testing"

	"github.com/hashicorp/go-hclog"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/agent"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/gpuagent"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/gpuserver"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/server"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/tdxagent"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/tdxserver"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/version"
)

// TestPluginsLogVersion: each of the six plugins logs its name, version and commit when SPIRE hands it a logger
// (at load), so a server or agent log says which build attested.
func TestPluginsLogVersion(t *testing.T) {
	v := version.Get()
	check(t, "nvidia_gpu_snp", server.New().SetLogger, v)
	check(t, "nvidia_gpu_tdx", tdxserver.New().SetLogger, v)
	check(t, "nvidia_gpu", gpuserver.New().SetLogger, v)
	check(t, "nvidia_gpu_snp", agent.New().SetLogger, v)
	check(t, "nvidia_gpu_tdx", tdxagent.New().SetLogger, v)
	check(t, "nvidia_gpu", gpuagent.New().SetLogger, v)
}

func check(t *testing.T, name string, set func(hclog.Logger), v version.Info) {
	t.Helper()
	var buf bytes.Buffer
	set(hclog.New(&hclog.LoggerOptions{Output: &buf, Level: hclog.Info}))
	line := buf.String()
	for _, want := range []string{"plugin loaded", "plugin=" + name, "version=" + v.Version, "commit=" + v.Commit} {
		if !strings.Contains(line, want) {
			t.Errorf("%s: log %q lacks %q", name, line, want)
		}
	}
}
