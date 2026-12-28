REVOKE UPDATE ON users FROM authz_runtime;
REVOKE UPDATE ON sessions FROM authz_runtime;
GRANT UPDATE (revoked_at) ON sessions TO authz_runtime;
