#!/bin/sh
set -eu

: "${AUTHZ_MIGRATOR_PASSWORD:?AUTHZ_MIGRATOR_PASSWORD is required}"
: "${AUTHZ_RUNTIME_PASSWORD:?AUTHZ_RUNTIME_PASSWORD is required}"

psql --username "$POSTGRES_USER" --dbname postgres \
  --set=ON_ERROR_STOP=1 <<'SQL'
\getenv migrator_password AUTHZ_MIGRATOR_PASSWORD
\getenv runtime_password AUTHZ_RUNTIME_PASSWORD

SELECT format('CREATE ROLE authz_migrator LOGIN PASSWORD %L', :'migrator_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authz_migrator')
\gexec

SELECT format('CREATE ROLE authz_runtime LOGIN PASSWORD %L', :'runtime_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authz_runtime')
\gexec

SELECT 'CREATE DATABASE authz OWNER authz_migrator'
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'authz')
\gexec

GRANT CONNECT ON DATABASE authz TO authz_runtime;
REVOKE CONNECT, TEMPORARY ON DATABASE postgres FROM PUBLIC;
REVOKE CONNECT, TEMPORARY ON DATABASE template1 FROM PUBLIC;
SQL
