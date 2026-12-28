#!/bin/sh
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
PATH="$ROOT/.tools/bin:$PATH"
export PATH

command -v buf >/dev/null 2>&1 || {
  echo "ERROR: pinned buf binary is required; run make tools" >&2
  exit 1
}

buf lint "$ROOT/api/proto"
buf build "$ROOT/api/proto" >/dev/null
buf breaking "$ROOT/api/proto" --against "$ROOT/docs/contracts/authz-v1.binpb"
echo "PASS: compatibility against frozen local v1 baseline"
python3 -m json.tool "$ROOT/api/openapi/auth.v1.json" >/dev/null
python3 -m json.tool "$ROOT/api/openapi/orders.v1.json" >/dev/null
python3 "$ROOT/scripts/validate-contracts.py"

echo "PASS: protobuf and OpenAPI v1 contracts are syntactically and semantically valid"
