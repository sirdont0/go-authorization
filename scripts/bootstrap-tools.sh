#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
GO="$ROOT/scripts/go.sh"
BIN="$ROOT/.tools/bin"
mkdir -p "$BIN"
export GOBIN="$BIN"
# Keep tool-build artifacts inside the ignored project cache. CI runners have
# limited disk, and `go clean -cache` must never clear another Go project's cache.
export GOCACHE="$ROOT/.tools/go-build-cache"
export GOTOOLCHAIN=local
export GOSUMDB=sum.golang.org
export GOPROXY=https://proxy.golang.org,direct
"$GO" install honnef.co/go/tools/cmd/staticcheck@v0.8.2
"$GO" install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0
"$GO" install github.com/securego/gosec/v2/cmd/gosec@v2.31.0
"$GO" install golang.org/x/vuln/cmd/govulncheck@v1.11.0
"$GO" install github.com/zricethezav/gitleaks/v8@v8.30.1
"$GO" install github.com/bufbuild/buf/cmd/buf@v1.76.0
# Trivy has a very large dependency graph. Drop compile artifacts accumulated
# by earlier tools before linking it, then release its build cache for CI checks.
"$GO" clean -cache
"$GO" install github.com/aquasecurity/trivy/cmd/trivy@v0.77.0
"$GO" clean -cache
"$GO" install github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@v1.12.0
"$GO" install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.12
"$GO" install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.5.1
"$GO" clean -cache
"$ROOT/scripts/verify-tools.sh"
