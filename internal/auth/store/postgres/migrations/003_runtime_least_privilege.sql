REVOKE INSERT ON users FROM authz_runtime;
REVOKE SELECT ON users FROM authz_runtime;
GRANT SELECT (subject_id, username, password_salt, password_hash, active) ON users TO authz_runtime;
REVOKE INSERT ON sessions FROM authz_runtime;
GRANT INSERT (token_digest, subject_id, expires_at, request_id) ON sessions TO authz_runtime;
REVOKE SELECT ON sessions FROM authz_runtime;
GRANT SELECT (token_digest, subject_id, expires_at, revoked_at) ON sessions TO authz_runtime;
REVOKE SELECT ON policy_state FROM authz_runtime;
GRANT SELECT (singleton, version) ON policy_state TO authz_runtime;
REVOKE INSERT ON decision_audit FROM authz_runtime;
GRANT INSERT (decision_id, request_id, caller_id, caller_uri_san, subject_id, action,
              resource_namespace, resource_id, owner_subject_id, tenant_id,
              resource_version, outcome, deny_reason, policy_version)
    ON decision_audit TO authz_runtime;
REVOKE INSERT ON auth_audit FROM authz_runtime;
GRANT INSERT (request_id, subject_id, event_type, outcome, source_ip)
    ON auth_audit TO authz_runtime;
REVOKE SELECT ON SEQUENCE auth_audit_id_seq FROM authz_runtime;
CREATE FUNCTION public.authz_enforce_session_lifecycle()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.created_at := clock_timestamp();
        IF NEW.revoked_at IS NOT NULL THEN
            RAISE EXCEPTION 'new sessions cannot start revoked'
                USING ERRCODE = 'check_violation';
        END IF;
        IF NEW.expires_at <= NEW.created_at
           OR NEW.expires_at > NEW.created_at + interval '30 minutes' THEN
            RAISE EXCEPTION 'session expiry must be in the future and no more than 30 minutes after creation'
                USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;

    IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
        RAISE EXCEPTION 'session revocation is immutable'
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL THEN
        NEW.revoked_at := clock_timestamp();
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER sessions_lifecycle_guard
BEFORE INSERT OR UPDATE OF revoked_at ON sessions
FOR EACH ROW EXECUTE FUNCTION public.authz_enforce_session_lifecycle();

REVOKE ALL ON FUNCTION public.authz_enforce_session_lifecycle() FROM PUBLIC;
