#!/bin/sh
# Verify the tests detect removal of owner checks, in a disposable source copy.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
umask 077
. ./.env.local
mkdir -p .local evidence
tmp=$(mktemp -d "$ROOT/.local/authz-mutation.XXXXXXXX")
db="authz_mutation_$$"
created=0
admin() { docker compose --env-file "$ROOT/.env.local" -f "$ROOT/deploy/compose.yaml" exec -T postgres psql -U postgres -d postgres -v ON_ERROR_STOP=1 "$@"; }
cleanup() {
  if [ "$created" = 1 ]; then admin -c "DROP DATABASE $db" >/dev/null || echo 'WARNING: disposable mutation database cleanup failed' >&2; fi
  rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cp -R go.mod go.sum internal gen sdk "$tmp/"
GO_ROOT=$(./scripts/go.sh env GOROOT)
export GOTOOLCHAIN=local GOWORK=off
admin -c "CREATE DATABASE $db OWNER authz_migrator" >/dev/null
created=1
export AUTHZ_TEST_MIGRATION_DATABASE_URL="postgres://authz_migrator:${AUTHZ_MIGRATOR_PASSWORD}@127.0.0.1:54329/$db?sslmode=disable"
export AUTHZ_TEST_DATABASE_URL="postgres://authz_runtime:${AUTHZ_RUNTIME_PASSWORD}@127.0.0.1:54329/$db?sslmode=disable"
(
  cd "$tmp"
  "$GO_ROOT/bin/go" test -count=1 ./internal/auth/store/postgres -run '^TestPostgresSessionAndDecisionLifecycle$'
  "$GO_ROOT/bin/go" test -count=1 ./internal/orders/pep -run '^TestPEPEnforcement$'
  python3 - <<'PY'
from pathlib import Path
p=Path('internal/auth/store/postgres/store.go')
s=p.read_text(); old='else if input.Resource.OwnerSubjectID != subjectID {'
assert s.count(old)==1
p.write_text(s.replace(old,'else if false {'))
p=Path('internal/orders/repository/memory.go')
s=p.read_text(); old=' || order.OwnerSubjectID != subjectID'
assert s.count(old)==1
p.write_text(s.replace(old,''))
PY
  if "$GO_ROOT/bin/go" test -count=1 -v ./internal/auth/store/postgres -run '^TestPostgresSessionAndDecisionLifecycle$/^pdp-foreign-owner$' > pdp.log 2>&1; then echo 'FAIL: weakened PDP passed' >&2; exit 1; fi
  grep -F 'PDP outcome="allow" reason="", want deny/policy_deny' pdp.log >/dev/null
  if "$GO_ROOT/bin/go" test -count=1 -v ./internal/orders/pep -run '^TestPEPEnforcement$' > pep.log 2>&1; then echo 'FAIL: weakened PEP passed' >&2; exit 1; fi
  grep -F 'status=200 want 404' pep.log >/dev/null
)
echo 'PASS: original tests pass; both isolated owner-check mutations are detected'
python3 - <<'PY'
import datetime,json,pathlib
p=pathlib.Path('evidence/authorization-mutations.json')
p.write_text(json.dumps({'passed':True,'utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'scope':'disposable source copy and separate synthetic database','baseline_tests_passed':True,'pdp_owner_mutation_detected':True,'pep_owner_mutation_detected':True},indent=2)+'\n')
PY
