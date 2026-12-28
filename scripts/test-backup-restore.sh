#!/bin/sh
# Disposable logical backup/restore drill. Never touch the demo authz database.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
umask 077
./scripts/dev-env.sh >/dev/null
. ./.env.local
mkdir -p .local evidence
tmp=$(mktemp -d "$ROOT/.local/backup-restore.XXXXXXXX")
source_db="authz_backup_src_$$"
restore_db="authz_backup_restore_$$"
source_created=0
restore_created=0
compose() { docker compose --env-file .env.local -f deploy/compose.yaml "$@"; }
admin() { compose exec -T postgres psql -U postgres -d postgres -v ON_ERROR_STOP=1 "$@"; }
cleanup() {
  if [ "$restore_created" = 1 ]; then admin -c "DROP DATABASE $restore_db" >/dev/null || echo "WARNING: isolated restore DB cleanup failed" >&2; fi
  if [ "$source_created" = 1 ]; then admin -c "DROP DATABASE $source_db" >/dev/null || echo "WARNING: isolated source DB cleanup failed" >&2; fi
  rm -f "$tmp/backup.dump"
  rmdir "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
make db-up >/dev/null
attempt=0
until compose exec -T postgres pg_isready -U postgres -d postgres >/dev/null 2>&1; do
  attempt=$((attempt + 1)); test "$attempt" -lt 45; sleep 1
done
sh scripts/harden-postgres-acl.sh
admin -c "CREATE DATABASE $source_db OWNER authz_migrator" >/dev/null
source_created=1
admin -c "CREATE DATABASE $restore_db OWNER authz_migrator" >/dev/null
restore_created=1
export AUTHZ_TEST_BACKUP_TOKEN="$(openssl rand -hex 32)"
phase() {
  export AUTHZ_TEST_BACKUP_PHASE="$1"
  export AUTHZ_TEST_MIGRATION_DATABASE_URL="postgres://authz_migrator:${AUTHZ_MIGRATOR_PASSWORD}@127.0.0.1:54329/$2?sslmode=disable"
  export AUTHZ_TEST_DATABASE_URL="postgres://authz_runtime:${AUTHZ_RUNTIME_PASSWORD}@127.0.0.1:54329/$2?sslmode=disable"
  ./scripts/go.sh test -count=1 -v ./internal/auth/store/postgres -run '^TestBackupRestoreLifecycle$'
}
start=$(date +%s)
phase seed "$source_db"
compose exec -T postgres pg_dump -U postgres -Fc -d "$source_db" > "$tmp/backup.dump"
test -s "$tmp/backup.dump"
phase revoke-source "$source_db"
compose exec -T postgres pg_restore -U postgres --exit-on-error --single-transaction -d "$restore_db" < "$tmp/backup.dump"
phase restored-before-invalidation "$restore_db"
# Before admitting any traffic, revoke all sessions in the isolated restore.
invalidated=$(compose exec -T postgres psql -U postgres -d "$restore_db" -At -v ON_ERROR_STOP=1 -c 'WITH revoked AS (UPDATE sessions SET revoked_at=clock_timestamp() WHERE revoked_at IS NULL RETURNING 1) SELECT count(*) FROM revoked')
test "$invalidated" = 1
phase restored-after-invalidation "$restore_db"
export DRILL_SECONDS="$(($(date +%s) - start))" DRILL_INVALIDATED="$invalidated"
python3 - <<'PY'
import datetime, json, os, pathlib
report = {"passed": True, "scope": "two disposable logical databases; no application ingress", "utc": datetime.datetime.now(datetime.timezone.utc).isoformat(), "elapsed_seconds": int(os.environ["DRILL_SECONDS"]), "invalidated_sessions": int(os.environ["DRILL_INVALIDATED"]), "source_revoked": True, "rollback_hazard_reproduced": True, "restored_old_token_denied": True, "new_token_allowed": True, "old_token_still_denied": True}
pathlib.Path('evidence/backup-restore.json').write_text(json.dumps(report, indent=2)+'\n')
print(json.dumps(report, indent=2))
PY
