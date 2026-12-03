// Server half of the GPU-only nvidia_gpu node attestor (SPIRE external plugin): GPU evidence, no CPU TEE.
package main

import (
	"os"

	"github.com/spiffe/spire-plugin-sdk/pluginmain"
	nodeattestorv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/nodeattestor/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/gpuserver"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/version"
)

func main() {
	if version.Asked("nvidia-gpu-server", os.Args) {
		return
	}
	p := gpuserver.New()
	pluginmain.Serve(
		nodeattestorv1.NodeAttestorPluginServer(p),
		configv1.ConfigServiceServer(p),
	)
}
