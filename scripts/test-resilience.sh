#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
. ./.env.local
umask 077
tmp=$(mktemp -d "$ROOT/.local/resilience.XXXXXXXX")
CA="$ROOT/deploy/pki/generated/ca.crt"
BASE="https://localhost:8443"
AUTH_PID=$(lsof -nP -iTCP:9443 -sTCP:LISTEN -t | sort -u)
test -n "$AUTH_PID"
test "$(ps -p "$AUTH_PID" -o command=)" = "./dist/auth-service"
test "$(lsof -a -p "$AUTH_PID" -d cwd -Fn | sed -n 's/^n//p')" = "$ROOT"
db_paused=0
auth_paused=0
compose() { docker compose --env-file "$ROOT/.env.local" -f "$ROOT/deploy/compose.yaml" "$@"; }
cleanup() {
  if [ "$auth_paused" = 1 ]; then kill -CONT "$AUTH_PID" 2>/dev/null || true; fi
  if [ "$db_paused" = 1 ]; then compose unpause postgres >/dev/null 2>&1 || true; fi
  rm -f "$tmp/a" "$tmp/revoked" "$tmp/body"
  rmdir "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
status() { curl --noproxy '*' --silent --show-error --max-time 3 --cacert "$CA" --output "$tmp/body" --write-out '%{http_code}' "$@"; }
expect() {
  wanted=$1; label=$2; shift 2
  actual=$(status "$@")
  if [ "$actual" != "$wanted" ]; then echo "FAIL: $label HTTP $actual != $wanted" >&2; exit 1; fi
  if [ "$wanted" != 200 ] && grep -q '"view_mode"' "$tmp/body"; then echo "FAIL: protected DTO on failure" >&2; exit 1; fi
  echo "PASS: $label -> HTTP $actual"
}
login() {
  jar=$1
  payload=$(printf '{"username":"client-a","password":"%s"}' "$DEMO_CLIENT_A_PASSWORD")
  expect 204 "synthetic login" -c "$jar" -H "Origin: $BASE" -H 'Content-Type: application/json' --data "$payload" "$BASE/v1/login"
}
recover() {
  label=$1
  start=$(date +%s)
  while :; do
    code=$(status -b "$tmp/a" "$BASE/v1/orders/order-a/confirmation" 2>/dev/null || true)
    if [ "$code" = 200 ]; then
      seconds=$(($(date +%s) - start))
      echo "PASS: $label recovered in ${seconds}s"
      return
    fi
    if [ $(($(date +%s) - start)) -ge 30 ]; then echo "FAIL: $label recovery exceeded 30s" >&2; exit 1; fi
    sleep 1
  done
}
login "$tmp/revoked"
login "$tmp/a"
expect 401 "old rotated cookie" -b "$tmp/revoked" "$BASE/v1/orders/order-a/confirmation"
expect 200 "baseline owner access" -b "$tmp/a" "$BASE/v1/orders/order-a/confirmation"

kill -STOP "$AUTH_PID"
auth_paused=1
expect 503 "PDP suspended; no cached allow" -b "$tmp/a" "$BASE/v1/orders/order-a/confirmation"
kill -CONT "$AUTH_PID"
auth_paused=0
recover "PDP"

compose pause postgres >/dev/null
db_paused=1
expect 503 "DB suspended; no protected DTO" -b "$tmp/a" "$BASE/v1/orders/order-a/confirmation"
expect 503 "auth DB readiness degraded" --cert "$ROOT/deploy/pki/generated/edge-client.crt" --key "$ROOT/deploy/pki/generated/edge-client.key" --resolve auth-service:8444:127.0.0.1 https://auth-service:8444/healthz
compose unpause postgres >/dev/null
db_paused=0
recover "database"

compose restart postgres >/dev/null
recover "database restart"
expect 401 "revoked token remains revoked after DB restart" -b "$tmp/revoked" "$BASE/v1/orders/order-a/confirmation"
expect 200 "active token persists after DB restart" -b "$tmp/a" "$BASE/v1/orders/order-a/confirmation"
echo "PASS: local failure/recovery drill (no external targets)"
