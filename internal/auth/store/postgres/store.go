package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sirdont0/order-confirmation-authorization/internal/auth/domain"
	"github.com/sirdont0/order-confirmation-authorization/internal/platform/timing"
)

type Store struct {
	pool *pgxpool.Pool
}

func New(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

func (s *Store) acquire(ctx context.Context) (*pgxpool.Conn, error) {
	span := timing.Default.Start(timing.PGAcquire)
	conn, err := s.pool.Acquire(ctx)
	span.End()
	return conn, err
}

func (s *Store) FindUserByUsername(ctx context.Context, username string) (domain.User, error) {
	conn, err := s.acquire(ctx)
	if err != nil {
		return domain.User{}, fmt.Errorf("acquire connection to find user: %w", err)
	}
	defer conn.Release()
	queryTiming := timing.Default.Start(timing.PGUserLookup)
	var user domain.User
	err = conn.QueryRow(ctx, `
		SELECT subject_id, username, password_salt, password_hash, active
		FROM users WHERE username = $1`, username).Scan(
		&user.SubjectID, &user.Username, &user.PasswordSalt, &user.PasswordHash, &user.Active,
	)
	queryTiming.End()
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.User{}, ErrNotFound
		}
		return domain.User{}, fmt.Errorf("find user: %w", err)
	}
	return user, nil
}

func (s *Store) SeedUser(ctx context.Context, user domain.User) error {
	conn, err := s.acquire(ctx)
	if err != nil {
		return fmt.Errorf("acquire connection to seed demo user: %w", err)
	}
	defer conn.Release()
	queryTiming := timing.Default.Start(timing.PGSessionMutation)
	_, err = conn.Exec(ctx, `
		INSERT INTO users(subject_id, username, password_salt, password_hash, active)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (subject_id) DO NOTHING`,
		user.SubjectID, user.Username, user.PasswordSalt, user.PasswordHash, user.Active,
	)
	queryTiming.End()
	if err != nil {
		return fmt.Errorf("seed demo user: %w", err)
	}
	return nil
}

func (s *Store) CreateSession(ctx context.Context, subjectID string, digest []byte, ttl time.Duration, requestID, sourceIP string) (time.Time, error) {
	conn, err := s.acquire(ctx)
	if err != nil {
		return time.Time{}, fmt.Errorf("acquire connection to create session: %w", err)
	}
	defer conn.Release()
	beginTiming := timing.Default.Start(timing.PGBegin)
	tx, err := conn.Begin(ctx)
	beginTiming.End()
	if err != nil {
		return time.Time{}, fmt.Errorf("begin create session: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	// Serialize concurrent logins for the same subject without UPDATE rights on users.
	mutationTiming := timing.Default.Start(timing.PGSessionMutation)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 7319042027))`, subjectID); err != nil {
		mutationTiming.End()
		return time.Time{}, fmt.Errorf("lock subject session rotation: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at = clock_timestamp() WHERE subject_id = $1 AND revoked_at IS NULL`, subjectID); err != nil {
		mutationTiming.End()
		return time.Time{}, fmt.Errorf("rotate previous sessions: %w", err)
	}
	mutationTiming.End()
	var expiresAt time.Time
	mutationTiming = timing.Default.Start(timing.PGSessionMutation)
	err = tx.QueryRow(ctx, `
		INSERT INTO sessions(token_digest, subject_id, expires_at, request_id)
		VALUES ($1, $2, clock_timestamp() + ($3 * interval '1 second'), $4)
		RETURNING expires_at`, digest, subjectID, ttl.Seconds(), requestID).Scan(&expiresAt)
	mutationTiming.End()
	if err != nil {
		return time.Time{}, fmt.Errorf("insert session: %w", err)
	}
	auditTiming := timing.Default.Start(timing.PGAuthAudit)
	if _, err := tx.Exec(ctx, `
		INSERT INTO auth_audit(request_id, subject_id, event_type, outcome, source_ip)
		VALUES ($1, $2, 'login', 'success', NULLIF($3, ''))`, requestID, subjectID, sourceIP); err != nil {
		auditTiming.End()
		return time.Time{}, fmt.Errorf("audit login: %w", err)
	}
	auditTiming.End()
	commitTiming := timing.Default.Start(timing.PGCommit)
	if err := tx.Commit(ctx); err != nil {
		commitTiming.End()
		return time.Time{}, fmt.Errorf("commit create session: %w", err)
	}
	commitTiming.End()
	return expiresAt, nil
}

func (s *Store) RecordLoginFailure(ctx context.Context, requestID, sourceIP string) error {
	conn, err := s.acquire(ctx)
	if err != nil {
		return fmt.Errorf("acquire connection to audit failed login: %w", err)
	}
	defer conn.Release()
	auditTiming := timing.Default.Start(timing.PGAuthAudit)
	_, err = conn.Exec(ctx, `
		INSERT INTO auth_audit(request_id, event_type, outcome, source_ip)
		VALUES ($1, 'login', 'denied', NULLIF($2, ''))`, requestID, sourceIP)
	auditTiming.End()
	if err != nil {
		return fmt.Errorf("audit failed login: %w", err)
	}
	return nil
}

func (s *Store) RevokeSession(ctx context.Context, digest []byte, requestID, sourceIP string) error {
	conn, err := s.acquire(ctx)
	if err != nil {
		return fmt.Errorf("acquire connection to revoke session: %w", err)
	}
	defer conn.Release()
	beginTiming := timing.Default.Start(timing.PGBegin)
	tx, err := conn.Begin(ctx)
	beginTiming.End()
	if err != nil {
		return fmt.Errorf("begin revoke session: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	outcome := "no_op"
	var subjectID *string
	if len(digest) == 32 {
		var revokedSubject string
		mutationTiming := timing.Default.Start(timing.PGSessionMutation)
		err := tx.QueryRow(ctx, `
			UPDATE sessions SET revoked_at = clock_timestamp()
			WHERE token_digest = $1 AND revoked_at IS NULL
			RETURNING subject_id`, digest).Scan(&revokedSubject)
		mutationTiming.End()
		if err == nil {
			outcome = "revoked"
			subjectID = &revokedSubject
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("revoke session: %w", err)
		}
	}
	auditTiming := timing.Default.Start(timing.PGAuthAudit)
	if _, err := tx.Exec(ctx, `
		INSERT INTO auth_audit(request_id, subject_id, event_type, outcome, source_ip)
		VALUES ($1, $2, 'logout', $3, NULLIF($4, ''))`, requestID, subjectID, outcome, sourceIP); err != nil {
		auditTiming.End()
		return fmt.Errorf("audit logout: %w", err)
	}
	auditTiming.End()
	commitTiming := timing.Default.Start(timing.PGCommit)
	if err := tx.Commit(ctx); err != nil {
		commitTiming.End()
		return fmt.Errorf("commit revoke session: %w", err)
	}
	commitTiming.End()
	return nil
}

func (s *Store) CheckAndAudit(ctx context.Context, input domain.CheckInput) (domain.Decision, error) {
	conn, err := s.acquire(ctx)
	if err != nil {
		return domain.Decision{}, fmt.Errorf("acquire connection for authorization check: %w", err)
	}
	defer conn.Release()
	beginTiming := timing.Default.Start(timing.PGBegin)
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	beginTiming.End()
	if err != nil {
		return domain.Decision{}, fmt.Errorf("begin authorization check: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	// Read the policy version, workload status and permission scope in one
	// statement so READ COMMITTED cannot combine a version from one policy
	// snapshot with permissions from a later snapshot.
	var policyVersion, callerID string
	var callerEnabled bool
	var scopeAllowed bool
	policyTiming := timing.Default.Start(timing.PGPolicyQuery)
	err = tx.QueryRow(ctx, `
		SELECT p.version,
		       COALESCE(c.caller_id, 'unregistered'),
		       COALESCE(c.enabled, false),
		       EXISTS (
		           SELECT 1 FROM workload_permissions wp
		           WHERE wp.caller_id = c.caller_id
		             AND wp.namespace = $2 AND wp.action = $3 AND wp.tenant_id = $4
		       )
		FROM policy_state p
		LEFT JOIN workload_callers c ON c.uri_san = $1
		WHERE p.singleton = true`, input.CallerURISAN, input.Resource.Namespace, input.Action, input.Resource.TenantID).
		Scan(&policyVersion, &callerID, &callerEnabled, &scopeAllowed)
	policyTiming.End()
	if err != nil {
		return domain.Decision{}, fmt.Errorf("read active policy and workload scope: %w", err)
	}

	decision := domain.Decision{
		RequestID:     input.RequestID,
		DecisionID:    input.DecisionID,
		CallerID:      callerID,
		Action:        input.Action,
		Resource:      input.Resource,
		Outcome:       "deny",
		DenyReason:    "caller_scope",
		PolicyVersion: policyVersion,
	}

	var subjectID string
	var active bool
	err = pgx.ErrNoRows
	if len(input.TokenDigest) == 32 {
		sessionTiming := timing.Default.Start(timing.PGSessionQuery)
		err = tx.QueryRow(ctx, `
			SELECT s.subject_id, u.active
			FROM sessions s JOIN users u ON u.subject_id = s.subject_id
			WHERE s.token_digest = $1 AND s.revoked_at IS NULL AND s.expires_at > clock_timestamp()
			FOR SHARE OF s`, input.TokenDigest).Scan(&subjectID, &active)
		sessionTiming.End()
	}
	if err == nil && active {
		decision.SubjectID = subjectID
		if !callerEnabled {
			decision.DenyReason = "caller_scope"
		} else if input.Resource.Namespace == "" || input.Resource.ResourceID == "" || input.Resource.OwnerSubjectID == "" || input.Resource.TenantID == "" || input.Resource.Version == 0 {
			decision.DenyReason = "resource_forbidden"
		} else if !scopeAllowed {
			decision.DenyReason = "caller_scope"
		} else if input.Resource.OwnerSubjectID != subjectID {
			decision.DenyReason = "policy_deny"
		} else {
			decision.Outcome = "allow"
			decision.DenyReason = ""
		}
	} else {
		decision.Outcome = "unauthenticated"
		decision.DenyReason = "session_invalid"
		if err == nil {
			decision.DenyReason = "user_inactive"
		}
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return domain.Decision{}, fmt.Errorf("read session state: %w", err)
		}
	}

	auditTiming := timing.Default.Start(timing.PGAuditInsert)
	err = tx.QueryRow(ctx, `
		INSERT INTO decision_audit(
			decision_id, request_id, caller_id, caller_uri_san, subject_id, action,
			resource_namespace, resource_id, owner_subject_id, tenant_id,
			resource_version, outcome, deny_reason, policy_version
		) VALUES (
			$1, $2, $3, $4, NULLIF($5, ''), $6, $7, $8, NULLIF($9, ''),
			NULLIF($10, ''), $11, $12, NULLIF($13, ''), $14
		) RETURNING evaluated_at`,
		decision.DecisionID, decision.RequestID, decision.CallerID, input.CallerURISAN, decision.SubjectID,
		decision.Action, decision.Resource.Namespace, decision.Resource.ResourceID,
		decision.Resource.OwnerSubjectID, decision.Resource.TenantID, decision.Resource.Version,
		decision.Outcome, decision.DenyReason, decision.PolicyVersion,
	).Scan(&decision.EvaluatedAt)
	auditTiming.End()
	if err != nil {
		return domain.Decision{}, fmt.Errorf("write PDP decision audit: %w", err)
	}
	commitTiming := timing.Default.Start(timing.PGCommit)
	if err := tx.Commit(ctx); err != nil {
		commitTiming.End()
		return domain.Decision{}, fmt.Errorf("commit PDP decision: %w", err)
	}
	commitTiming.End()
	return decision, nil
}
