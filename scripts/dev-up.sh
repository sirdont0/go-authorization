#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

./scripts/dev-env.sh
# shellcheck disable=SC1091
. ./.env.local

umask 077
mkdir -p .local
chmod 700 .local

sh scripts/postgres-image.sh build
docker compose --env-file .env.local -f deploy/compose.yaml up -d postgres
ready=0
attempt=0
while [ "$attempt" -lt 45 ]; do
  if docker compose --env-file .env.local -f deploy/compose.yaml exec -T postgres pg_isready -U postgres -d postgres >/dev/null 2>&1; then
    ready=1
    break
  fi
  attempt=$((attempt + 1))
  sleep 2
done
if [ "$ready" -ne 1 ]; then
  echo "ERROR: PostgreSQL did not become ready" >&2
  exit 1
fi

sh scripts/harden-postgres-acl.sh

make build
make pki

export AUTHZ_DATABASE_URL="postgres://authz_runtime:${AUTHZ_RUNTIME_PASSWORD}@127.0.0.1:54329/authz?sslmode=disable"
export AUTHZ_LOCAL_DEMO=1
export DEMO_CLIENT_A_PASSWORD DEMO_CLIENT_B_PASSWORD
export TLS_CA_CERT="$ROOT/deploy/pki/generated/ca.crt"
export TLS_CLIENT_CRL_FILE="$ROOT/deploy/pki/generated/ca.crl"
export AUTH_SERVER_CERT="$ROOT/deploy/pki/generated/auth-server.crt"
export AUTH_SERVER_KEY="$ROOT/deploy/pki/generated/auth-server.key"
export ORDERS_SERVER_CERT="$ROOT/deploy/pki/generated/orders-server.crt"
export ORDERS_SERVER_KEY="$ROOT/deploy/pki/generated/orders-server.key"
export EDGE_SERVER_CERT="$ROOT/deploy/pki/generated/edge-server.crt"
export EDGE_SERVER_KEY="$ROOT/deploy/pki/generated/edge-server.key"
export EDGE_CLIENT_CERT="$ROOT/deploy/pki/generated/edge-client.crt"
export EDGE_CLIENT_KEY="$ROOT/deploy/pki/generated/edge-client.key"
export ORDERS_CLIENT_CERT="$ROOT/deploy/pki/generated/orders-client.crt"
export ORDERS_CLIENT_KEY="$ROOT/deploy/pki/generated/orders-client.key"
export AUTH_EDGE_URI_SAN="spiffe://demo.local/workload/demo-edge"
export ORDERS_EDGE_URI_SAN="spiffe://demo.local/workload/demo-edge"
export AUTH_HTTP_LISTEN_ADDR="127.0.0.1:8444"
export AUTH_GRPC_LISTEN_ADDR="127.0.0.1:9443"
export ORDERS_HTTP_LISTEN_ADDR="127.0.0.1:8445"
export EDGE_LISTEN_ADDR="127.0.0.1:8443"
export AUTH_GRPC_TARGET="127.0.0.1:9443"
export AUTH_GRPC_SERVER_NAME="auth-service"
export EDGE_AUTH_BACKEND_URL="https://127.0.0.1:8444"
export EDGE_ORDERS_BACKEND_URL="https://127.0.0.1:8445"
export EDGE_AUTH_SERVER_NAME="auth-service"
export EDGE_ORDERS_SERVER_NAME="orders-service"
export EDGE_PUBLIC_ORIGIN="https://localhost:8443"
export PEP_AUDIT_PATH="$ROOT/.local/pep-audit.jsonl"
export POLICY_VERSION="demo-policy-v1"
export SESSION_TTL="30m"
export PDP_TIMEOUT="300ms"
export AUTH_HASH_CONCURRENCY="2"
export AUTH_LOGIN_LIMIT="10"
export AUTH_LOGIN_WINDOW="1m"

AUTHZ_MIGRATION_DATABASE_URL="postgres://authz_migrator:${AUTHZ_MIGRATOR_PASSWORD}@127.0.0.1:54329/authz?sslmode=disable" ./dist/migrate-auth

AUTH_PID=
ORDERS_PID=
EDGE_PID=
cleanup() {
  trap - EXIT HUP INT TERM
  for pid in "$EDGE_PID" "$ORDERS_PID" "$AUTH_PID"; do
    if [ -n "$pid" ]; then kill -TERM "$pid" 2>/dev/null || true; fi
  done
  for pid in "$EDGE_PID" "$ORDERS_PID" "$AUTH_PID"; do
    if [ -n "$pid" ]; then wait "$pid" 2>/dev/null || true; fi
  done
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

: > .local/auth-service.log
: > .local/orders-service.log
: > .local/edge.log
chmod 600 .local/auth-service.log .local/orders-service.log .local/edge.log
./dist/auth-service >> .local/auth-service.log 2>&1 &
AUTH_PID=$!

attempt=0
while [ "$attempt" -lt 30 ]; do
  if curl --silent --show-error --fail --max-time 2 \
    --cacert "$TLS_CA_CERT" --cert "$EDGE_CLIENT_CERT" --key "$EDGE_CLIENT_KEY" \
    --resolve auth-service:8444:127.0.0.1 https://auth-service:8444/healthz >/dev/null 2>&1; then
    break
  fi
  if ! kill -0 "$AUTH_PID" 2>/dev/null; then
    echo "ERROR: auth-service exited during startup; see .local/auth-service.log" >&2
    tail -n 30 .local/auth-service.log >&2
    exit 1
  fi
  attempt=$((attempt + 1))
  sleep 1
done
if [ "$attempt" -ge 30 ]; then
  echo "ERROR: auth-service did not become ready; see .local/auth-service.log" >&2
  exit 1
fi

./dist/demo-orders-service >> .local/orders-service.log 2>&1 &
ORDERS_PID=$!
attempt=0
while [ "$attempt" -lt 30 ]; do
  if curl --silent --show-error --fail --max-time 2 \
    --cacert "$TLS_CA_CERT" --cert "$EDGE_CLIENT_CERT" --key "$EDGE_CLIENT_KEY" \
    --resolve orders-service:8445:127.0.0.1 https://orders-service:8445/healthz >/dev/null 2>&1; then
    break
  fi
  if ! kill -0 "$ORDERS_PID" 2>/dev/null; then
    echo "ERROR: demo-orders-service exited during startup; see .local/orders-service.log" >&2
    tail -n 30 .local/orders-service.log >&2
    exit 1
  fi
  attempt=$((attempt + 1))
  sleep 1
done
if [ "$attempt" -ge 30 ]; then
  echo "ERROR: demo-orders-service did not become ready; see .local/orders-service.log" >&2
  exit 1
fi

./dist/demo-edge >> .local/edge.log 2>&1 &
EDGE_PID=$!
attempt=0
while [ "$attempt" -lt 30 ]; do
  status=$(curl --silent --output /dev/null --write-out '%{http_code}' --max-time 2 --cacert "$TLS_CA_CERT" "$EDGE_PUBLIC_ORIGIN/__readiness_probe" 2>/dev/null || true)
  if [ "$status" = "404" ]; then
    break
  fi
  if ! kill -0 "$EDGE_PID" 2>/dev/null; then
    echo "ERROR: demo-edge exited during startup; see .local/edge.log" >&2
    tail -n 30 .local/edge.log >&2
    exit 1
  fi
  attempt=$((attempt + 1))
  sleep 1
done
if [ "$attempt" -ge 30 ]; then
  echo "ERROR: demo-edge did not become ready; see .local/edge.log" >&2
  exit 1
fi

echo "Authorization demo is ready at $EDGE_PUBLIC_ORIGIN"
echo "Synthetic users: client-a and client-b; generated passwords are stored in .env.local (mode 0600)."
echo "Press Ctrl-C to stop application processes; use 'make db-down' to stop PostgreSQL."
wait "$EDGE_PID"
