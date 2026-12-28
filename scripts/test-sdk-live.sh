#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
umask 077
. ./.env.local
mkdir -p .local
tmp=$(mktemp -d "$ROOT/.local/sdk-test.XXXXXXXX")
trap 'rm -f "$tmp/client.csr" "$tmp/client.key" "$tmp/client.crt" "$tmp/extensions"; if [ -d "$tmp/other" ]; then find "$tmp/other" -type f -delete; rmdir "$tmp/other"; fi; rmdir "$tmp"' EXIT
export AUTHZ_TEST_PEP_ID="sdk-test-$$"
export AUTHZ_TEST_PEP_DIR="$tmp"
export AUTHZ_TEST_PKI_DIR="$ROOT/deploy/pki/generated"
export AUTHZ_TEST_MIGRATION_DATABASE_URL="postgres://authz_migrator:${AUTHZ_MIGRATOR_PASSWORD}@127.0.0.1:54329/authz?sslmode=disable"
export DEMO_CLIENT_A_PASSWORD
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$AUTHZ_TEST_PEP_ID" -keyout "$tmp/client.key" -out "$tmp/client.csr" >/dev/null 2>&1
printf 'subjectAltName=URI:spiffe://demo.local/workload/%s\nextendedKeyUsage=clientAuth\nkeyUsage=digitalSignature\n' "$AUTHZ_TEST_PEP_ID" > "$tmp/extensions"
openssl x509 -req -in "$tmp/client.csr" -CA "$AUTHZ_TEST_PKI_DIR/ca.crt" -CAkey "$AUTHZ_TEST_PKI_DIR/ca.key" -set_serial "0x$(openssl rand -hex 16)" -days 1 -extfile "$tmp/extensions" -out "$tmp/client.crt" >/dev/null 2>&1
./scripts/go.sh run ./cmd/dev-pki -out "$tmp/other"
./scripts/go.sh test -count=1 -v ./sdk/pep -run '^TestLiveSDKWorkload$'
