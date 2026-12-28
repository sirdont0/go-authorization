#!/bin/sh
# Keep deployment, TLS tests and scanning on the same Compose image reference.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
./scripts/dev-env.sh >/dev/null
compose() { docker compose --env-file .env.local -f deploy/compose.yaml "$@"; }
case "${1:-name}" in
  build|rebuild)
    image=$(compose config --images postgres)
    build_id=$(python3 -c 'import hashlib,pathlib; print(hashlib.sha256(pathlib.Path("deploy/postgres/Dockerfile").read_bytes()+pathlib.Path("deploy/compose.yaml").read_bytes()).hexdigest())')
    actual=$(docker image inspect "$image" --format '{{ index .Config.Labels "org.authz.postgres.build-id" }}' 2>/dev/null || true)
    if [ "${1:-build}" = rebuild ]; then
      compose build --no-cache --build-arg "AUTHZ_POSTGRES_BUILD_ID=$build_id" postgres
    elif [ "$actual" != "$build_id" ]; then
      compose build --build-arg "AUTHZ_POSTGRES_BUILD_ID=$build_id" postgres
    else
      echo "Using existing pinned PostgreSQL build: $image"
    fi
    test "$(docker image inspect "$image" --format '{{ index .Config.Labels "org.authz.postgres.build-id" }}')" = "$build_id"
    ;;
  name) compose config --images postgres ;;
  *) echo "usage: $0 [build|rebuild|name]" >&2; exit 2 ;;
esac
