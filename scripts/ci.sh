#!/bin/sh
# The CI steps, in order. GitHub Actions (.github/workflows/ci.yml) runs this script; `make ci` runs it locally in a
# golang container. Fixtures (testdata/fixtures) are required: the server half is tested on real evidence.
# Env: FUZZTIME (per fuzz target, default 20s), SKIP_LINT=1, NVGPU_FETCH_RIMS=1 (opt-in, needs network to NVIDIA),
#      BUILD_ONLY=1 (only the Linux builds; `make ci` uses it for the amd64 cgo build on a non-amd64 machine).
set -eu
cd "$(dirname "$0")/.."
GOLANGCI_LINT_VERSION=${GOLANGCI_LINT_VERSION:-v2.15.0}
GOVULNCHECK_VERSION=${GOVULNCHECK_VERSION:-v1.10.0}
MIN_COVERAGE=${MIN_COVERAGE:-50}
OUT=${CI_OUT:-/tmp/ci-out}
mkdir -p "$OUT"
step() { printf '\n=== %s  %s\n' "$(date -u +%T)" "$*"; }
ARCH=$(go env GOARCH)
LDFLAGS=$(scripts/version-ldflags.sh)

builds() {
  step "builds ($ARCH host): $LDFLAGS"
  if [ "$ARCH" = amd64 ]; then
    # the agent half and the probe need cgo (go-nvml); they target linux/amd64 guests
    CGO_ENABLED=1 GOOS=linux go build -trimpath -ldflags "$LDFLAGS" -o "$OUT/bin/linux-amd64/" ./cmd/...
    (cd tools/attest-probe && CGO_ENABLED=1 GOOS=linux go build -trimpath -ldflags "$LDFLAGS" -o "$OUT/bin/linux-amd64/attest-probe" .)
  else
    echo "not an amd64 host: the cgo agent build runs separately (make ci does it in a linux/amd64 container)"
  fi
  for a in amd64 arm64; do
    CGO_ENABLED=0 GOOS=linux GOARCH=$a go build -trimpath -ldflags "$LDFLAGS" -o "$OUT/bin/linux-$a-static/" ./cmd/nvidia-gpu-snp-server ./cmd/nvidia-gpu-server ./cmd/nvgpu-inspect ./cmd/nvgpu-refvals ./cmd/nvidia-gpu-tdx-server ./cmd/tdx-collateral ./cmd/snp-crl ./cmd/nvgpu-ocsp
  done
  ls -l "$OUT"/bin/*/
  "$OUT/bin/linux-$ARCH-static/nvidia-gpu-tdx-server" -version | grep -F "$(cat VERSION) (commit "
}

step "toolchain"; go version; go env GOOS GOARCH CGO_ENABLED
if [ "${BUILD_ONLY:-0}" = 1 ]; then builds; step "BUILDS PASSED"; exit 0; fi
step "fixtures (manifest)"; grep -c '"dir"' testdata/fixtures/manifest.json
step "gofmt"; test -z "$(gofmt -l . | tee /dev/stderr)"
step "go mod verify / tidy"
go mod verify
cp go.mod "$OUT/go.mod.before"; cp go.sum "$OUT/go.sum.before"
go mod tidy
diff -u "$OUT/go.mod.before" go.mod
diff -u "$OUT/go.sum.before" go.sum
step "go vet (cgo and no cgo)"
CGO_ENABLED=1 go vet ./...
CGO_ENABLED=0 go vet ./...
(cd tools/attest-probe && CGO_ENABLED=1 go vet ./...)
if [ "${SKIP_LINT:-0}" != 1 ]; then
  step "golangci-lint $GOLANGCI_LINT_VERSION"
  command -v golangci-lint >/dev/null || go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@"$GOLANGCI_LINT_VERSION"
  L=$(command -v golangci-lint || echo "$(go env GOPATH)/bin/golangci-lint")
  "$L" run ./...
  (cd tools/attest-probe && "$L" run -c ../../.golangci.yml ./...)
fi
step "go test -race (fixtures required)"
# -json: count the tests that actually passed. Under amd64 emulation on an ARM host ThreadSanitizer aborts at start
# and `go test` still says "ok" (seen 2026-11-30); the counts and the coverage floor below turn that into a failure.
CGO_ENABLED=1 go test -race -count=1 -json -coverprofile="$OUT/cover.out" -covermode=atomic ./... > "$OUT/test.json" || {
  grep -E '"Action":"fail"' "$OUT/test.json" | head -20
  # What each failed test printed, and what a failed package printed outside its tests (a build error, a panic):
  # the log of a remote runner is all there is to diagnose a failure that does not happen locally.
  text='s/.*"Output":"((\\.|[^"\\])*)".*/\1/' # the Output string of an event, JSON escapes left as they are
  grep -E '"Action":"fail".*"Test":' "$OUT/test.json" | sed -E 's/.*("Package":"[^"]*","Test":"[^"]*").*/\1/' | sort -u | head -20 |
    while IFS= read -r key; do
      echo "--- output of $key"
      grep -F "\"Action\":\"output\",$key,\"Output\"" "$OUT/test.json" | sed -E "$text" | head -60
    done
  grep -E '"Action":"fail"' "$OUT/test.json" | grep -v '"Test":' | sed -E 's/.*("Package":"[^"]*").*/\1/' | sort -u | head -10 |
    while IFS= read -r key; do
      echo "--- output of $key outside its tests"
      grep -F "\"Action\":\"output\",$key,\"Output\"" "$OUT/test.json" | sed -E "$text" | head -40
    done
  if grep -q -F '"Action":"build-output"' "$OUT/test.json"; then
    echo "--- build output"
    grep -F '"Action":"build-output"' "$OUT/test.json" | sed -E "$text" | head -40
  fi
  exit 1; }
passed=$(grep -c '"Action":"pass","Package":"[^"]*","Test":' "$OUT/test.json" || true)
failed=$(grep -c '"Action":"fail"' "$OUT/test.json" || true)
skipped=$(grep -c '"Action":"skip","Package":"[^"]*","Test":' "$OUT/test.json" || true)
echo "tests passed $passed, failed $failed, skipped $skipped (skips allowed: the opt-in NVIDIA RIM tests)"
[ "$failed" -eq 0 ] && [ "$passed" -ge 150 ] || { echo "too few tests ran ($passed): race detector broken here?"; exit 1; }
step "coverage"
total=$(go tool cover -func="$OUT/cover.out" | awk '/^total:/ {sub("%","",$3); print $3}')
echo "total $total% (all packages, incl. cmd/ and the hardware collector)"
awk -v t="$total" -v m="$MIN_COVERAGE" 'BEGIN { exit !(t+0 >= m+0) }' || { echo "coverage $total% < $MIN_COVERAGE%"; exit 1; }
go test -count=1 -coverpkg=./pkg/nvgpu,./pkg/refvals,./pkg/nvocsp,./pkg/gpuattest,./pkg/snp,./pkg/tdx,./pkg/evidence,./internal/server,./internal/agent,./internal/tdxserver,./internal/tdxagent,./internal/gpuserver,./internal/gpuagent,./internal/serverkit,./internal/agentkit,./internal/pluginconf,./internal/jsonstrict \
  -coverprofile="$OUT/cover-verifier.out" ./... > /dev/null
echo "verifying code (pkg/ minus the hardware collector; the three servers and agents, serverkit, agentkit, pluginconf, jsonstrict), all tests: $(go tool cover -func="$OUT/cover-verifier.out" | awk '/^total:/ {print $3}')"
step "fuzz smoke (${FUZZTIME:-20s} per target)"
FUZZTIME=${FUZZTIME:-20s} scripts/fuzz.sh
step "govulncheck $GOVULNCHECK_VERSION"
command -v govulncheck >/dev/null || go install golang.org/x/vuln/cmd/govulncheck@"$GOVULNCHECK_VERSION"
PATH=$(go env GOPATH)/bin:$PATH
govulncheck ./...
(cd tools/attest-probe && govulncheck ./...)
builds
if [ "${NVGPU_FETCH_RIMS:-0}" = 1 ]; then
  step "NVIDIA RIM service (opt-in)"
  go test -count=1 -run NVIDIA -v ./pkg/refvals
fi
step "CI PASSED"
