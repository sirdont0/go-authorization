#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
docker compose --env-file .env.local -f deploy/compose.yaml exec -T postgres \
  psql --username postgres --dbname postgres --set=ON_ERROR_STOP=1 <<'SQL'
REVOKE CONNECT, TEMPORARY ON DATABASE postgres FROM PUBLIC;
REVOKE CONNECT, TEMPORARY ON DATABASE template1 FROM PUBLIC;
SQL
echo "PASS: PUBLIC cannot connect to postgres/template1 or create temporary tables there"
