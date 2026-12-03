# make test | make ci (scripts/ci.sh in a golang container: the same steps as GitHub Actions) | make build-linux | make fuzz
GO_IMAGE ?= docker.io/library/golang:1.27.4
ENGINE   ?= $(shell command -v podman || command -v docker)
MODCACHE ?= $(shell go env GOMODCACHE)
GOCACHE_DIR ?= $(HOME)/.cache/spire-nvgpu-linux-gocache
GOBIN_DIR   ?= $(HOME)/.cache/spire-nvgpu-linux-gobin
# the host's own architecture, named explicitly: a local image tag holds one architecture at a time, and the last
# --platform linux/amd64 pull would otherwise make the "native" run an emulated one (seen 2026-11-30)
NATIVE_PLATFORM ?= linux/$(shell uname -m | sed -e 's/x86_64/amd64/' -e 's/aarch64/arm64/')

# Release and commit stamped into every binary (scripts/version-ldflags.sh): the VERSION file and git HEAD.
LDFLAGS ?= $(shell scripts/version-ldflags.sh)

.PHONY: test ci ci-native build build-linux fuzz
test:
	go vet ./... && go test -race ./...

# Full CI in a container of this machine's own architecture (the race detector does not run under amd64 emulation on
# an ARM host), then the linux/amd64 cgo build (agent half, probe) in an amd64 container. On an amd64 machine the
# second run repeats only the builds.
CI_RUN = $(ENGINE) run --rm -v $(CURDIR):/src -v $(MODCACHE):/go/pkg/mod -e GOTOOLCHAIN=local \
	  -e FUZZTIME -e SKIP_LINT -e NVGPU_FETCH_RIMS -w /src
ci:
	mkdir -p $(GOCACHE_DIR)-native $(GOBIN_DIR)-native $(GOCACHE_DIR) $(GOBIN_DIR)
	$(CI_RUN) --platform $(NATIVE_PLATFORM) -v $(GOCACHE_DIR)-native:/gocache -v $(GOBIN_DIR)-native:/go/bin -e GOCACHE=/gocache $(GO_IMAGE) \
	  sh -c 'git config --global --add safe.directory /src && scripts/ci.sh'
	$(CI_RUN) --platform linux/amd64 -v $(GOCACHE_DIR):/gocache -v $(GOBIN_DIR):/go/bin -e GOCACHE=/gocache -e BUILD_ONLY=1 \
	  $(GO_IMAGE) sh -c 'git config --global --add safe.directory /src && scripts/ci.sh'

ci-native:
	scripts/ci.sh

# host-platform binaries in bin/ (the Linux release binaries: build-linux)
build:
	mkdir -p bin && go build -trimpath -ldflags "$(LDFLAGS)" -o bin/ ./cmd/...

build-linux:
	scripts/build-linux.sh

fuzz:
	FUZZTIME=$${FUZZTIME:-1m} scripts/fuzz.sh
