// Agent half of the GPU-only nvidia_gpu node attestor (SPIRE external plugin). Runs on the node with the GPUs.
package main

import (
	"os"

	"github.com/spiffe/spire-plugin-sdk/pluginmain"
	nodeattestorv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/agent/nodeattestor/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/gpuagent"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/version"
)

func main() {
	if version.Asked("nvidia-gpu-agent", os.Args) {
		return
	}
	p := gpuagent.New()
	pluginmain.Serve(
		nodeattestorv1.NodeAttestorPluginServer(p),
		configv1.ConfigServiceServer(p),
	)
}
