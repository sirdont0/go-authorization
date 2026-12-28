#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
GO_ROOT=$("$ROOT/scripts/go.sh" env GOROOT)
export PATH="$GO_ROOT/bin:$ROOT/.tools/bin:$PATH"
export GOTOOLCHAIN=local
exec "$@"
