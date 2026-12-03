#!/bin/sh
# Prints the -ldflags that stamp a build with its release (VERSION file, or $VERSION) and git commit (or $COMMIT;
# "+dirty" when tracked files differ from HEAD). Used by build-linux.sh, ci.sh and the Makefile; internal/version
# reads the values, -version and the plugins' first log line print them.
set -eu
cd "$(dirname "$0")/.."
v=${VERSION:-$(cat VERSION)}
c=${COMMIT:-}
if [ -z "$c" ]; then
  c=$(git rev-parse HEAD 2>/dev/null || echo unknown)
  if [ "$c" != unknown ] && ! git diff --quiet HEAD -- 2>/dev/null; then c="$c+dirty"; fi
fi
p=github.com/sch0tten/spire-nvidia-gpu-attestor/internal/version
echo "-X $p.version=$v -X $p.commit=$c"
