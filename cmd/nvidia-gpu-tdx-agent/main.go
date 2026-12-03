// Agent half of the nvidia_gpu_tdx node attestor (SPIRE external plugin). Runs inside the Intel TDX guest (TD).
package main

import (
	"os"

	"github.com/spiffe/spire-plugin-sdk/pluginmain"
	nodeattestorv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/agent/nodeattestor/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/tdxagent"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/version"
)

func main() {
	if version.Asked("nvidia-gpu-tdx-agent", os.Args) {
		return
	}
	p := tdxagent.New()
	pluginmain.Serve(
		nodeattestorv1.NodeAttestorPluginServer(p),
		configv1.ConfigServiceServer(p),
	)
}
