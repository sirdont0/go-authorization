#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
umask 077
mkdir -p .local
tmp=$(mktemp -d "$ROOT/.local/db-tls.XXXXXXXX")
name="authz-db-tls-test-$$"
started=0
cleanup() {
  if [ "$started" = 1 ]; then docker rm -f "$name" >/dev/null 2>&1 || true; fi
  rm -f "$tmp/server.crt" "$tmp/server.key" "$tmp/other.crt" "$tmp/other.key"
  rmdir "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=authz-db-test \
  -addext 'subjectAltName=IP:127.0.0.1' -keyout "$tmp/server.key" -out "$tmp/server.crt" >/dev/null 2>&1
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=untrusted-db-test \
  -keyout "$tmp/other.key" -out "$tmp/other.crt" >/dev/null 2>&1
export POSTGRES_PASSWORD="$(openssl rand -hex 32)"
sh scripts/postgres-image.sh build
image=$(sh scripts/postgres-image.sh name)
test -n "$image"
docker run -d --rm --name "$name" --publish 127.0.0.1::5432 \
  --env POSTGRES_PASSWORD --env POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256 \
  --mount "type=bind,source=$tmp,target=/tls-input,readonly" \
  --user 0:0 \
  --entrypoint /bin/sh "$image" -ec '
    install -o postgres -g postgres -m 600 /tls-input/server.key /tmp/authz-server.key
    install -o postgres -g postgres -m 644 /tls-input/server.crt /tmp/authz-server.crt
    exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tmp/authz-server.crt -c ssl_key_file=/tmp/authz-server.key -c ssl_min_protocol_version=TLSv1.2
  ' >/dev/null
started=1
attempt=0
until docker exec "$name" pg_isready -h 127.0.0.1 -U postgres -d postgres >/dev/null 2>&1; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 45 ]; then echo "FAIL: TLS test database not ready" >&2; exit 1; fi
  sleep 1
done
# This isolated fixture uses root only to stage temporary cert files; the
# actual PostgreSQL server must have dropped to the postgres account.
test "$(docker exec "$name" sh -c 'awk "/^Uid:/{print \$2}" /proc/1/status')" = 70
export AUTHZ_TEST_TLS_PORT="$(docker port "$name" 5432/tcp | awk -F: '{print $NF; exit}')"
export AUTHZ_TEST_TLS_CA="$tmp/server.crt"
export AUTHZ_TEST_TLS_BAD_CA="$tmp/other.crt"
export AUTHZ_TEST_TLS_PASSWORD="$POSTGRES_PASSWORD"
./scripts/go.sh test -count=1 -v ./internal/platform/dbconfig -run '^TestLivePostgresTLS$'
