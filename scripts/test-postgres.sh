#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
"$ROOT/scripts/dev-env.sh"
# shellcheck disable=SC1091
. "$ROOT/.env.local"

sh "$ROOT/scripts/postgres-image.sh" build
docker compose --env-file "$ROOT/.env.local" -f "$ROOT/deploy/compose.yaml" up -d postgres

ready=0
attempt=0
while [ "$attempt" -lt 45 ]; do
  if docker compose --env-file "$ROOT/.env.local" -f "$ROOT/deploy/compose.yaml" exec -T postgres pg_isready -U postgres -d postgres >/dev/null 2>&1; then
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
sh "$ROOT/scripts/harden-postgres-acl.sh"

export AUTHZ_TEST_MIGRATION_DATABASE_URL="postgres://authz_migrator:${AUTHZ_MIGRATOR_PASSWORD}@127.0.0.1:54329/authz?sslmode=disable"
export AUTHZ_TEST_DATABASE_URL="postgres://authz_runtime:${AUTHZ_RUNTIME_PASSWORD}@127.0.0.1:54329/authz?sslmode=disable"
cd "$ROOT"
./scripts/go.sh test -count=1 ./internal/auth/store/postgres -run '^TestPostgresSessionAndDecisionLifecycle$' -v

# Exercise a clean installation without deleting the existing demo database.
test_db="authz_clean_$$"
compose() { docker compose --env-file "$ROOT/.env.local" -f "$ROOT/deploy/compose.yaml" "$@"; }
compose exec -T postgres psql -U postgres -d postgres -v ON_ERROR_STOP=1 -c "CREATE DATABASE $test_db OWNER authz_migrator"
trap 'compose exec -T postgres psql -U postgres -d postgres -v ON_ERROR_STOP=1 -c "DROP DATABASE IF EXISTS $test_db" >/dev/null' EXIT
export AUTHZ_TEST_MIGRATION_DATABASE_URL="postgres://authz_migrator:${AUTHZ_MIGRATOR_PASSWORD}@127.0.0.1:54329/$test_db?sslmode=disable"
export AUTHZ_TEST_DATABASE_URL="postgres://authz_runtime:${AUTHZ_RUNTIME_PASSWORD}@127.0.0.1:54329/$test_db?sslmode=disable"
./scripts/go.sh test -count=1 ./internal/auth/store/postgres -run '^TestPostgresSessionAndDecisionLifecycle$' -v
echo "PASS: existing schema and isolated clean installation"
