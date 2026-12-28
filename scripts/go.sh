#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
VERSION=1.27.5
if [ -n "${AUTH_GO_HOME:-}" ]; then
  GO_HOME="$AUTH_GO_HOME"
elif [ -n "${XDG_CACHE_HOME:-}" ]; then
  GO_HOME="$XDG_CACHE_HOME/routeforge/toolchains/go$VERSION"
elif [ "$(uname -s)" = "Darwin" ]; then
  GO_HOME="$HOME/Library/Caches/routeforge/toolchains/go$VERSION"
else
  GO_HOME="$HOME/.cache/routeforge/toolchains/go$VERSION"
fi
GO_BIN="${AUTH_GO_BIN:-$GO_HOME/bin/go}"
if [ ! -x "$GO_BIN" ]; then
  echo "Pinned Go $VERSION is not installed. Run: make bootstrap-go" >&2
  exit 127
fi
actual=$("$GO_BIN" version | awk '{print $3}')
if [ "$actual" != "go$VERSION" ]; then
  echo "Expected go$VERSION, found $actual at $GO_BIN" >&2
  exit 2
fi
export GOTOOLCHAIN=local
exec "$GO_BIN" "$@"
