#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
GO="$ROOT/scripts/go.sh"
BIN="$ROOT/.tools/bin"
check_module() {
  name=$1 module=$2 version=$3 sum=$4
  path="$BIN/$name"
  if [ ! -x "$path" ]; then echo "MISSING: $name ($path)" >&2; return 1; fi
  if ! "$GO" version -m "$path" | awk -v m="$module" -v v="$version" -v s="$sum" '$1 == "mod" && $2 == m && $3 == v && $4 == s { found=1 } END { exit !found }'; then
    echo "VERSION MISMATCH: $name; expected $module $version" >&2
    "$GO" version -m "$path" >&2
    return 1
  fi
  echo "PASS: $name $version"
}
"$GO" version | grep -F 'go1.27.5' >/dev/null
check_module staticcheck honnef.co/go/tools v0.8.2 h1:+jPbCzuYxYrcoOvCecYUFDj+XJQRmzIhJmlbpps21Zk=
check_module golangci-lint github.com/golangci/golangci-lint/v2 v2.16.0 h1:Er6YTUyprObczJMwYGBKo1VGQQL8SkVxeDUWCXrGnl8=
check_module gosec github.com/securego/gosec/v2 v2.31.0 h1:IuH8Xg0aDCMfuKzbmObKKHxnjqaWBfpY5SXfGajp/i8=
check_module govulncheck golang.org/x/vuln v1.11.0 h1:iRXbH7VKDQgmgSut6EX60AYCaBK9i5DWWe7jpwj7QWw=
check_module gitleaks github.com/zricethezav/gitleaks/v8 v8.30.1 h1:PmEvCfVI7ti9dV3s5aMZUY7sS2GxRvG3yzih7E+cS3w=
check_module buf github.com/bufbuild/buf v1.76.0 h1:JIDtcizi7AGOXaAkolrFn8O6OCdeELyIVv05ivy7w9U=
check_module trivy github.com/aquasecurity/trivy v0.77.0 h1:B3EW+sy125g++U1Qp6L4WUd1Yw4JKMM1KI7hQxH+oIA=
check_module cyclonedx-gomod github.com/CycloneDX/cyclonedx-gomod v1.12.0 h1:OuFUYNhnjpju7RNArOVPPchFPWNobGfhrHODDPKcgZs=
check_module protoc-gen-go google.golang.org/protobuf v1.36.12 h1:pJOKDDOyeXErUroCihFAd5LQuwXBSpVnKGrj5o/fwxc=
check_module protoc-gen-go-grpc google.golang.org/grpc/cmd/protoc-gen-go-grpc v1.5.1 h1:F29+wU6Ee6qgu9TddPgooOdaqsxTMunOoj8KA5yuS5A=
