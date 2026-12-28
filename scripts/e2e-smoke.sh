#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
"$ROOT/scripts/dev-env.sh" >/dev/null
# shellcheck disable=SC1091
. ./.env.local
export DEMO_CLIENT_A_PASSWORD DEMO_CLIENT_B_PASSWORD

BASE="https://localhost:8443"
CA="$ROOT/deploy/pki/generated/ca.crt"
EDGE_CLIENT_CERT="$ROOT/deploy/pki/generated/edge-client.crt"
EDGE_CLIENT_KEY="$ROOT/deploy/pki/generated/edge-client.key"
ORDERS_CLIENT_CERT="$ROOT/deploy/pki/generated/orders-client.crt"
ORDERS_CLIENT_KEY="$ROOT/deploy/pki/generated/orders-client.key"
BODY="$ROOT/.local/e2e-body.json"
HEADERS="$ROOT/.local/e2e-headers.txt"
COOKIE_A="$ROOT/.local/e2e-client-a.cookies"
COOKIE_B="$ROOT/.local/e2e-client-b.cookies"
COOKIE_REVOKED="$ROOT/.local/e2e-revoked.cookies"
umask 077
mkdir -p .local
trap 'rm -f "$COOKIE_A" "$COOKIE_B" "$COOKIE_REVOKED" "$HEADERS" "$BODY" "$ROOT/.local/e2e-foreign.json"' EXIT

status() {
  curl --silent --show-error --max-time 5 --cacert "$CA" --output "$BODY" --write-out '%{http_code}' "$@"
}

expect_status() {
  expected=$1
  label=$2
  shift 2
  actual=$(status "$@")
  if [ "$actual" != "$expected" ]; then
    echo "FAIL: $label returned HTTP $actual, expected $expected" >&2
    exit 1
  fi
  echo "PASS: $label -> HTTP $actual"
}

# Anonymous requests and caller-supplied identity headers must not grant access.
expect_status 401 "anonymous order read" "$BASE/v1/orders/order-a/confirmation"
expect_status 401 "spoofed identity headers" -H 'X-User-ID: subject-a' -H 'X-Trusted-Client-IP: 203.0.113.10' "$BASE/v1/orders/order-a/confirmation"

payload=$(printf '{"username":"client-a","password":"%s"}' "$DEMO_CLIENT_A_PASSWORD")
expect_status 204 "client-a login" -D "$HEADERS" -c "$COOKIE_A" -H 'Origin: https://localhost:8443' -H 'Content-Type: application/json' --data "$payload" "$BASE/v1/login"
for attribute in 'Secure' 'HttpOnly' 'SameSite=Strict' 'Path=/'; do
  if ! grep -qi "$attribute" "$HEADERS"; then
    echo "FAIL: session cookie is missing $attribute" >&2
    exit 1
  fi
done
if grep -i '^set-cookie:' "$HEADERS" | grep -qi 'domain='; then
  echo "FAIL: session cookie is not host-only" >&2
  exit 1
fi
echo "PASS: session cookie has Secure, HttpOnly, SameSite=Strict and host-only Path=/ attributes"

payload=$(printf '{"username":"client-b","password":"%s"}' "$DEMO_CLIENT_B_PASSWORD")
expect_status 204 "client-b login" -c "$COOKIE_B" -H 'Origin: https://localhost:8443' -H 'Content-Type: application/json' --data "$payload" "$BASE/v1/login"

expect_status 200 "owner A reads order A" -b "$COOKIE_A" "$BASE/v1/orders/order-a/confirmation"
grep -q '"order_id":"order-a"' "$BODY"
grep -q '"view_mode":"read_only"' "$BODY"
if grep -Eq 'owner_subject_id|tenant_id|password|session' "$BODY"; then
  echo "FAIL: confirmation DTO exposed internal authorization fields" >&2
  exit 1
fi
echo "PASS: confirmation response is a minimal read-only DTO"

expect_status 404 "owner A cannot read order B" -b "$COOKIE_A" "$BASE/v1/orders/order-b/confirmation"
cp "$BODY" "$ROOT/.local/e2e-foreign.json"
expect_status 404 "unknown order indistinguishable" -b "$COOKIE_A" "$BASE/v1/orders/order-absent/confirmation"
python3 - "$ROOT/.local/e2e-foreign.json" "$BODY" <<'PYTEST'
import json,sys
a,b=(json.load(open(p)) for p in sys.argv[1:])
for obj in (a,b):
    obj.pop("request_id",None)
assert a==b, "foreign/missing error bodies differ"
print("PASS: foreign and missing normalized error bodies identical")
PYTEST
rm -f "$ROOT/.local/e2e-foreign.json"

expect_status 200 "owner B reads order B" -b "$COOKIE_B" "$BASE/v1/orders/order-b/confirmation"
expect_status 404 "owner B cannot read order A" -b "$COOKIE_B" "$BASE/v1/orders/order-a/confirmation"
expect_status 404 "unknown order" -b "$COOKIE_A" "$BASE/v1/orders/order-absent/confirmation"
expect_status 401 "malformed session" -H 'Cookie: session=invalid' "$BASE/v1/orders/order-a/confirmation"
expect_status 405 "write method is not supported" -X POST -b "$COOKIE_A" "$BASE/v1/orders/order-a/confirmation"

expect_status 400 "duplicate JSON keys rejected" -H 'Origin: https://localhost:8443' -H 'Content-Type: application/json' --data '{"username":"client-a","username":"client-b","password":"invalid"}' "$BASE/v1/login"
expect_status 403 "untrusted browser origin rejected" -H 'Origin: https://attacker.invalid' -H 'Content-Type: application/json' --data '{"username":"client-a","password":"invalid"}' "$BASE/v1/login"

cp "$COOKIE_A" "$COOKIE_REVOKED"
expect_status 204 "client A logout" -b "$COOKIE_A" -c "$COOKIE_A" -H 'Origin: https://localhost:8443' -X POST "$BASE/v1/logout"
expect_status 401 "replayed copy of revoked cookie cannot read order A" -b "$COOKIE_REVOKED" "$BASE/v1/orders/order-a/confirmation"
expect_status 204 "logout without a cookie is idempotent" -H 'Origin: https://localhost:8443' -X POST "$BASE/v1/logout"

# A trusted CA alone is not enough: the backend also checks the exact edge URI SAN.
wrong_identity_status=$(curl --silent --show-error --max-time 5 --output "$BODY" --write-out '%{http_code}' \
  --cacert "$CA" --cert "$ORDERS_CLIENT_CERT" --key "$ORDERS_CLIENT_KEY" \
  --resolve auth-service:8444:127.0.0.1 https://auth-service:8444/healthz)
if [ "$wrong_identity_status" != "403" ]; then
  echo "FAIL: non-edge workload certificate returned HTTP $wrong_identity_status, expected 403" >&2
  exit 1
fi
echo "PASS: backend rejects a CA-valid but unauthorized workload URI SAN"

python3 - "$ROOT/.local/pep-audit.jsonl" <<'PY'
import json
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
events = [json.loads(line) for line in path.read_text().splitlines() if line]
outcomes = {event.get("outcome") for event in events}
required = {"allow", "denied", "unauthenticated"}
if not required.issubset(outcomes):
    raise SystemExit(f"PEP audit outcomes missing: {sorted(required - outcomes)}")
for event in events:
    forbidden = {"session", "session_token", "token", "password", "cookie"}
    if forbidden.intersection(event):
        raise SystemExit("PEP audit contains a forbidden credential field")
    if event.get("stage") != "pep_enforcement":
        raise SystemExit("PEP audit event has an unexpected stage")
print(f"PASS: PEP audit has {len(events)} fsynced events and no credential fields")
PY

python3 - "$COOKIE_REVOKED" "$COOKIE_B" <<'PY'
import os
import pathlib
import sys

secrets = [os.environ.get("DEMO_CLIENT_A_PASSWORD"), os.environ.get("DEMO_CLIENT_B_PASSWORD")]
for jar in sys.argv[1:]:
    for line in pathlib.Path(jar).read_text().splitlines():
        columns = line.split("\t")
        if len(columns) == 7 and columns[5] == "session":
            secrets.append(columns[6])
for name in ("auth-service.log", "orders-service.log", "edge.log", "pep-audit.jsonl"):
    content = pathlib.Path(".local", name).read_text()
    if any(secret and secret in content for secret in secrets):
        raise SystemExit("FAIL: credential leakage in " + name)
print("PASS: no synthetic passwords or raw session tokens in application logs or PEP audit")
PY

echo "PASS: end-to-end authorization smoke suite"
