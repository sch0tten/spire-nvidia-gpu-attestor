#!/bin/sh
# Build the release archive for this machine's Linux architecture into dist/:
#   dist/spire-nvidia-gpu-attestor_<version>_linux_<arch>.tar.gz
# with the three servers, the three agents (cgo: NVML), the CLIs and attest-probe, plus LICENSE and README.md.
# The release workflow (.github/workflows/release.yml) runs it on an amd64 and an arm64 runner; it also runs in a
# golang container. Every binary is stamped with the release and commit (scripts/version-ldflags.sh).
set -eu
cd "$(dirname "$0")/.."
[ "$(go env GOOS)" = linux ] || { echo "release-build.sh: Linux only (the agents need cgo and NVML)" >&2; exit 2; }
arch=$(go env GOARCH)
v=${VERSION:-$(cat VERSION)}
LDFLAGS=$(scripts/version-ldflags.sh)
name=spire-nvidia-gpu-attestor_${v}_linux_${arch}
stage=dist/$name
rm -rf "$stage" && mkdir -p "$stage"
export GOFLAGS=-trimpath
for c in nvidia-gpu-snp-server nvidia-gpu-tdx-server nvidia-gpu-server nvgpu-inspect nvgpu-refvals tdx-collateral snp-crl nvgpu-ocsp; do
  CGO_ENABLED=0 go build -ldflags "$LDFLAGS" -o "$stage/$c" "./cmd/$c"
done
for c in nvidia-gpu-snp-agent nvidia-gpu-tdx-agent nvidia-gpu-agent; do
  CGO_ENABLED=1 go build -ldflags "$LDFLAGS" -o "$stage/$c" "./cmd/$c"
done
(cd tools/attest-probe && CGO_ENABLED=1 go build -ldflags "$LDFLAGS" -o "../../$stage/attest-probe" .)
cp LICENSE README.md "$stage/"
"$stage/nvidia-gpu-tdx-server" -version | grep -F "$v (commit "
tar -C dist -czf "dist/$name.tar.gz" "$name"
echo "dist/$name.tar.gz"
