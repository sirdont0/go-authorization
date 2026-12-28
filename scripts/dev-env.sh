#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ENV_FILE="$ROOT/.env.local"

if [ -f "$ENV_FILE" ]; then
  chmod 600 "$ENV_FILE"
  echo "Using existing .env.local"
  exit 0
fi

command -v openssl >/dev/null 2>&1 || {
  echo "ERROR: openssl is required to generate local-only demo credentials" >&2
  exit 1
}

umask 077
temporary="$ENV_FILE.tmp.$$"
trap 'rm -f "$temporary"' EXIT HUP INT TERM
{
  printf 'POSTGRES_ADMIN_PASSWORD=%s\n' "$(openssl rand -hex 32)"
  printf 'AUTHZ_MIGRATOR_PASSWORD=%s\n' "$(openssl rand -hex 32)"
  printf 'AUTHZ_RUNTIME_PASSWORD=%s\n' "$(openssl rand -hex 32)"
  printf 'DEMO_CLIENT_A_PASSWORD=%s\n' "$(openssl rand -hex 16)"
  printf 'DEMO_CLIENT_B_PASSWORD=%s\n' "$(openssl rand -hex 16)"
} > "$temporary"
mv "$temporary" "$ENV_FILE"
chmod 600 "$ENV_FILE"
echo "Created .env.local with random local-only credentials (mode 0600)."
