// Agent half of the nvidia_gpu_snp node attestor (SPIRE external plugin). Runs inside the SEV-SNP guest.
package main

import (
	"os"

	"github.com/spiffe/spire-plugin-sdk/pluginmain"
	nodeattestorv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/agent/nodeattestor/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/agent"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/version"
)

func main() {
	if version.Asked("nvidia-gpu-snp-agent", os.Args) {
		return
	}
	p := agent.New()
	pluginmain.Serve(
		nodeattestorv1.NodeAttestorPluginServer(p),
		configv1.ConfigServiceServer(p),
	)
}
