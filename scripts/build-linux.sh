#!/bin/sh
# Build the Linux binaries into bin/linux-<arch>/ inside a golang container (podman or docker), so a Mac or any host
# gets the same toolchain as CI. The agent half and attest-probe need cgo (go-nvml), so they are built for amd64 only.
#   scripts/build-linux.sh            # amd64 (server, agent, tools) + arm64 (server)
set -eu
cd "$(dirname "$0")/.."
ENGINE=${ENGINE:-$(command -v podman || command -v docker)}
IMG=${GO_IMAGE:-docker.io/library/golang:1.27.4}
MODCACHE=$(go env GOMODCACHE 2>/dev/null || echo "$HOME/go/pkg/mod")
mkdir -p bin "$MODCACHE" "${GOCACHE_DIR:-$HOME/.cache/spire-nvgpu-linux-gocache}"
"$ENGINE" run --rm --platform linux/amd64 -v "$PWD":/src -v "$MODCACHE":/go/pkg/mod -w /src \
  -v "${GOCACHE_DIR:-$HOME/.cache/spire-nvgpu-linux-gocache}":/gocache -e GOTOOLCHAIN=local -e GOCACHE=/gocache -e GOFLAGS=-trimpath "$IMG" sh -euc '
  o=bin/linux-amd64; mkdir -p $o
  CGO_ENABLED=0 go build -o $o/nvidia-gpu-snp-server ./cmd/server
  CGO_ENABLED=1 go build -o $o/nvidia-gpu-snp-agent ./cmd/agent
  CGO_ENABLED=0 go build -o $o/nvgpu-inspect ./cmd/nvgpu-inspect
  CGO_ENABLED=0 go build -o $o/nvgpu-refvals ./cmd/nvgpu-refvals
  (cd tools/attest-probe && CGO_ENABLED=1 go build -o ../../$o/attest-probe .)
  mkdir -p bin/linux-arm64
  CGO_ENABLED=0 GOARCH=arm64 go build -o bin/linux-arm64/nvidia-gpu-snp-server ./cmd/server
  go version > bin/go-version.txt
  cd bin && sha256sum linux-*/* > SHA256SUMS && cat SHA256SUMS'
