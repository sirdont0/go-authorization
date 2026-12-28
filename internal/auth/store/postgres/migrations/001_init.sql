REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO authz_runtime;

CREATE TABLE users (
    subject_id text PRIMARY KEY CHECK (subject_id ~ '^[a-z0-9][a-z0-9-]{0,63}$'),
    username text NOT NULL UNIQUE CHECK (username = lower(username) AND length(username) BETWEEN 1 AND 64),
    password_salt bytea NOT NULL CHECK (octet_length(password_salt) = 16),
    password_hash bytea NOT NULL CHECK (octet_length(password_hash) = 32),
    active boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE sessions (
    token_digest bytea PRIMARY KEY CHECK (octet_length(token_digest) = 32),
    subject_id text NOT NULL REFERENCES users(subject_id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    request_id text NOT NULL CHECK (length(request_id) BETWEEN 16 AND 64),
    CHECK (expires_at > created_at)
);
CREATE INDEX sessions_subject_active_idx ON sessions(subject_id, expires_at) WHERE revoked_at IS NULL;

CREATE TABLE workload_callers (
    caller_id text PRIMARY KEY CHECK (length(caller_id) BETWEEN 1 AND 64),
    uri_san text NOT NULL UNIQUE,
    enabled boolean NOT NULL DEFAULT true
);

CREATE TABLE workload_permissions (
    caller_id text NOT NULL REFERENCES workload_callers(caller_id),
    namespace text NOT NULL,
    action text NOT NULL,
    tenant_id text NOT NULL,
    PRIMARY KEY (caller_id, namespace, action, tenant_id)
);

CREATE TABLE policy_state (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    version text NOT NULL CHECK (length(version) BETWEEN 1 AND 64),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
INSERT INTO policy_state(singleton, version) VALUES (true, 'demo-policy-v1');

INSERT INTO workload_callers(caller_id, uri_san, enabled)
VALUES ('orders-pep', 'spiffe://demo.local/workload/orders-pep', true);
INSERT INTO workload_permissions(caller_id, namespace, action, tenant_id)
VALUES ('orders-pep', 'demo.orders', 'read_confirmation', 'demo-tenant');

CREATE TABLE decision_audit (
    decision_id text PRIMARY KEY CHECK (length(decision_id) BETWEEN 16 AND 64),
    request_id text NOT NULL CHECK (length(request_id) BETWEEN 16 AND 64),
    caller_id text NOT NULL,
    caller_uri_san text NOT NULL,
    subject_id text,
    action text NOT NULL,
    resource_namespace text NOT NULL,
    resource_id text NOT NULL,
    owner_subject_id text,
    tenant_id text,
    resource_version bigint NOT NULL CHECK (resource_version >= 0),
    outcome text NOT NULL CHECK (outcome IN ('allow', 'deny', 'unauthenticated')),
    deny_reason text,
    policy_version text NOT NULL,
    evaluated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX decision_audit_request_idx ON decision_audit(request_id);
CREATE INDEX decision_audit_time_idx ON decision_audit(evaluated_at);

CREATE TABLE auth_audit (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    request_id text NOT NULL CHECK (length(request_id) BETWEEN 16 AND 64),
    subject_id text,
    event_type text NOT NULL CHECK (event_type IN ('login', 'logout')),
    outcome text NOT NULL CHECK (outcome IN ('success', 'denied', 'revoked', 'no_op')),
    source_ip text,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX auth_audit_time_idx ON auth_audit(occurred_at);

GRANT SELECT, INSERT, UPDATE ON users TO authz_runtime;
GRANT SELECT, INSERT, UPDATE ON sessions TO authz_runtime;
GRANT SELECT ON workload_callers, workload_permissions, policy_state TO authz_runtime;
GRANT INSERT ON decision_audit, auth_audit TO authz_runtime;
GRANT SELECT (evaluated_at) ON decision_audit TO authz_runtime;
GRANT USAGE, SELECT ON SEQUENCE auth_audit_id_seq TO authz_runtime;
