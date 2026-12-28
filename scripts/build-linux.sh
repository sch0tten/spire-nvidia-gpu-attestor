#!/bin/sh
# Build the Linux binaries into bin/linux-<arch>/ inside a golang container (podman or docker), so a Mac or any host
# gets the same toolchain as CI. The agent halves and attest-probe need cgo (go-nvml), so they are built for amd64 only.
#   scripts/build-linux.sh            # amd64 (SNP and TDX servers and agents, tools) + arm64 (servers)
# Every binary is stamped with the VERSION file's release and the git commit (scripts/version-ldflags.sh; override
# with VERSION= / COMMIT=); `<binary> -version` prints them, the plugins log them when loaded.
set -eu
cd "$(dirname "$0")/.."
ENGINE=${ENGINE:-$(command -v podman || command -v docker)}
IMG=${GO_IMAGE:-docker.io/library/golang:1.27.5}
MODCACHE=$(go env GOMODCACHE 2>/dev/null || echo "$HOME/go/pkg/mod")
LDFLAGS=$(scripts/version-ldflags.sh)
mkdir -p bin "$MODCACHE" "${GOCACHE_DIR:-$HOME/.cache/spire-nvgpu-linux-gocache}"
"$ENGINE" run --rm --platform linux/amd64 -v "$PWD":/src -v "$MODCACHE":/go/pkg/mod -w /src \
  -v "${GOCACHE_DIR:-$HOME/.cache/spire-nvgpu-linux-gocache}":/gocache -e GOTOOLCHAIN=local -e GOCACHE=/gocache -e GOFLAGS=-trimpath -e LDFLAGS="$LDFLAGS" "$IMG" sh -euc '
  o=bin/linux-amd64; mkdir -p $o
  CGO_ENABLED=0 go build -ldflags "$LDFLAGS" -o $o/nvidia-gpu-snp-server ./cmd/nvidia-gpu-snp-server
  CGO_ENABLED=1 go build -ldflags "$LDFLAGS" -o $o/nvidia-gpu-snp-agent ./cmd/nvidia-gpu-snp-agent
  CGO_ENABLED=0 go build -ldflags "$LDFLAGS" -o $o/nvidia-gpu-server ./cmd/nvidia-gpu-server
  CGO_ENABLED=1 go build -ldflags "$LDFLAGS" -o $o/nvidia-gpu-agent ./cmd/nvidia-gpu-agent
  CGO_ENABLED=0 go build -ldflags "$LDFLAGS" -o $o/nvgpu-inspect ./cmd/nvgpu-inspect
  CGO_ENABLED=0 go build -ldflags "$LDFLAGS" -o $o/nvgpu-refvals ./cmd/nvgpu-refvals
  CGO_ENABLED=0 go build -ldflags "$LDFLAGS" -o $o/nvidia-gpu-tdx-server ./cmd/nvidia-gpu-tdx-server
  CGO_ENABLED=1 go build -ldflags "$LDFLAGS" -o $o/nvidia-gpu-tdx-agent ./cmd/nvidia-gpu-tdx-agent
  CGO_ENABLED=0 go build -ldflags "$LDFLAGS" -o $o/tdx-collateral ./cmd/tdx-collateral
  CGO_ENABLED=0 go build -ldflags "$LDFLAGS" -o $o/snp-crl ./cmd/snp-crl
  CGO_ENABLED=0 go build -ldflags "$LDFLAGS" -o $o/nvgpu-ocsp ./cmd/nvgpu-ocsp
  (cd tools/attest-probe && CGO_ENABLED=1 go build -ldflags "$LDFLAGS" -o ../../$o/attest-probe .)
  mkdir -p bin/linux-arm64
  CGO_ENABLED=0 GOARCH=arm64 go build -ldflags "$LDFLAGS" -o bin/linux-arm64/nvidia-gpu-snp-server ./cmd/nvidia-gpu-snp-server
  CGO_ENABLED=0 GOARCH=arm64 go build -ldflags "$LDFLAGS" -o bin/linux-arm64/nvidia-gpu-server ./cmd/nvidia-gpu-server
  CGO_ENABLED=0 GOARCH=arm64 go build -ldflags "$LDFLAGS" -o bin/linux-arm64/nvidia-gpu-tdx-server ./cmd/nvidia-gpu-tdx-server
  bin/linux-amd64/nvidia-gpu-tdx-server -version
  go version > bin/go-version.txt
  cd bin && sha256sum linux-*/* > SHA256SUMS && cat SHA256SUMS'
