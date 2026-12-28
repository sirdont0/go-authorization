#!/bin/sh
# Verify a truly fresh cluster under the same runtime restrictions as Compose.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
sh scripts/postgres-image.sh build
image=$(sh scripts/postgres-image.sh name)
name="authz-db-hardening-test-$$"
started=0
cleanup() { if [ "$started" = 1 ]; then docker rm -f "$name" >/dev/null 2>&1 || true; fi; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
export POSTGRES_PASSWORD="$(openssl rand -hex 32)"
export AUTHZ_MIGRATOR_PASSWORD="$(openssl rand -hex 32)"
export AUTHZ_RUNTIME_PASSWORD="$(openssl rand -hex 32)"
docker run -d --rm --name "$name" --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true --memory 1g --cpus 1 --pids-limit 256 \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,mode=1777 \
  --tmpfs /var/run/postgresql:rw,noexec,nosuid,nodev,uid=70,gid=70,mode=0775 \
  --env POSTGRES_PASSWORD --env AUTHZ_MIGRATOR_PASSWORD --env AUTHZ_RUNTIME_PASSWORD \
  --env POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256 \
  --mount "type=bind,source=$ROOT/deploy/postgres/init/001-roles.sh,target=/docker-entrypoint-initdb.d/001-roles.sh,readonly" "$image" >/dev/null
started=1
attempt=0
until docker exec "$name" pg_isready -h 127.0.0.1 -U postgres -d authz >/dev/null 2>&1; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 45 ]; then echo "FAIL: isolated hardened cluster did not start" >&2; exit 1; fi
  sleep 1
done
docker exec "$name" sh -ec '
  test "$(id -u)" = 70
  test "$(awk "/^Uid:/{print \$2}" /proc/1/status)" = 70
  test "$(awk "/^CapEff:/{print \$2}" /proc/1/status)" = 0000000000000000
  test "$(awk "/^NoNewPrivs:/{print \$2}" /proc/1/status)" = 1
  if touch /usr/local/share/authz-rootfs-write-probe 2>/dev/null; then echo "FAIL: root filesystem writable" >&2; exit 1; fi
  test "$(psql -U postgres -d authz -At -c "SELECT count(*) FROM pg_roles WHERE rolname IN ('\''authz_migrator'\'','\''authz_runtime'\'')")" = 2
  test "$(psql -U postgres -d authz -At -c "SELECT count(*) FROM pg_roles WHERE rolname IN ('\''authz_migrator'\'','\''authz_runtime'\'') AND NOT rolsuper AND rolinherit AND NOT rolcreaterole AND NOT rolcreatedb AND rolcanlogin AND NOT rolreplication AND NOT rolbypassrls")" = 2
  test "$(psql -U postgres -d authz -At -c "SELECT count(*) FROM pg_auth_members WHERE member IN (SELECT oid FROM pg_roles WHERE rolname IN ('\''authz_migrator'\'','\''authz_runtime'\'')) OR roleid IN (SELECT oid FROM pg_roles WHERE rolname IN ('\''authz_migrator'\'','\''authz_runtime'\''))")" = 0
  PGPASSWORD="$AUTHZ_RUNTIME_PASSWORD" psql -h 127.0.0.1 -U authz_runtime -d authz -At -c 'SELECT 1' >/dev/null
  for database in postgres template1; do
    if PGPASSWORD="$AUTHZ_RUNTIME_PASSWORD" psql -h 127.0.0.1 -U authz_runtime -d "$database" -At -c 'SELECT 1' >/dev/null 2>&1; then
      echo "FAIL: runtime role connected to $database" >&2
      exit 1
    fi
  done
  echo "PASS: fresh PostgreSQL cluster; UID 70, zero effective capabilities, no-new-privileges, read-only rootfs, nonprivileged DB roles and no role memberships"
'
test "$(docker inspect "$name" --format '{{.HostConfig.ReadonlyRootfs}}')" = true
test "$(docker inspect "$name" --format '{{.HostConfig.NetworkMode}}')" = none
mkdir -p evidence
export VERIFIED_POSTGRES_IMAGE_ID="$(docker image inspect "$image" --format '{{.Id}}')"
python3 - <<'PY'
import datetime, json, os, pathlib
report = {"passed": True, "utc": datetime.datetime.now(datetime.timezone.utc).isoformat(), "image_id": os.environ["VERIFIED_POSTGRES_IMAGE_ID"], "fresh_cluster": True, "uid": 70, "effective_capabilities": 0, "no_new_privileges": True, "read_only_rootfs": True, "network": "none", "database_roles": 2, "roles_nonprivileged": True, "role_memberships": 0}
pathlib.Path('evidence/postgres-hardening.json').write_text(json.dumps(report, indent=2)+'\n')
print(json.dumps(report, indent=2))
PY
