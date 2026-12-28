package postgres

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sirdont0/order-confirmation-authorization/internal/auth/domain"
	"github.com/sirdont0/order-confirmation-authorization/internal/platform/secureid"
)

func TestPostgresSessionAndDecisionLifecycle(t *testing.T) {
	migrationURL := os.Getenv("AUTHZ_TEST_MIGRATION_DATABASE_URL")
	runtimeURL := os.Getenv("AUTHZ_TEST_DATABASE_URL")
	if migrationURL == "" || runtimeURL == "" {
		t.Skip("set AUTHZ_TEST_MIGRATION_DATABASE_URL and AUTHZ_TEST_DATABASE_URL to run PostgreSQL integration tests")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	migrationPool, err := pgxpool.New(ctx, migrationURL)
	if err != nil {
		t.Fatalf("create migration pool: %v", err)
	}
	defer migrationPool.Close()
	if err := Migrate(ctx, migrationPool); err != nil {
		t.Fatalf("first Migrate(): %v", err)
	}
	if err := Migrate(ctx, migrationPool); err != nil {
		t.Fatalf("second Migrate() should be idempotent: %v", err)
	}

	runtimePool, err := pgxpool.New(ctx, runtimeURL)
	if err != nil {
		t.Fatalf("create runtime pool: %v", err)
	}
	defer runtimePool.Close()
	otherDatabaseConfig, err := pgxpool.ParseConfig(runtimeURL)
	if err != nil {
		t.Fatal(err)
	}
	otherDatabaseConfig.ConnConfig.Database = "postgres"
	otherDatabasePool, err := pgxpool.NewWithConfig(ctx, otherDatabaseConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err := otherDatabasePool.Ping(ctx); err == nil {
		otherDatabasePool.Close()
		t.Fatal("runtime role unexpectedly connected to the administrative postgres database")
	}
	otherDatabasePool.Close()
	store := New(runtimePool)

	suffix, err := secureid.NewRequestID()
	if err != nil {
		t.Fatalf("create test suffix: %v", err)
	}
	userID := strings.ToLower(strings.ReplaceAll(suffix[:12], "_", "x"))
	// Direct store tests are not PEP enforcement events. Give them a separate
	// synthetic workload so the orders-pep audit is not polluted by fixtures.
	callerID := "store-test-" + userID
	callerURI := "spiffe://demo.local/workload/" + callerID
	if _, err := migrationPool.Exec(ctx, `INSERT INTO workload_callers(caller_id, uri_san) VALUES ($1, $2)`, callerID, callerURI); err != nil {
		t.Fatalf("register store test workload: %v", err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := migrationPool.Exec(cleanup, `UPDATE workload_callers SET enabled=false WHERE caller_id=$1`, callerID); err != nil {
			t.Errorf("disable store test workload: %v", err)
		}
	}()
	if _, err := migrationPool.Exec(ctx, `INSERT INTO workload_permissions(caller_id, namespace, action, tenant_id) VALUES ($1, 'demo.orders', 'read_confirmation', 'demo-tenant')`, callerID); err != nil {
		t.Fatalf("register store test permission: %v", err)
	}
	user := domain.User{
		SubjectID:    "test-" + userID,
		Username:     "test-" + userID,
		PasswordSalt: make([]byte, 16),
		PasswordHash: make([]byte, 32),
		Active:       true,
	}
	if _, err := rand.Read(user.PasswordSalt); err != nil {
		t.Fatalf("generate test salt: %v", err)
	}
	if _, err := rand.Read(user.PasswordHash); err != nil {
		t.Fatalf("generate test hash: %v", err)
	}
	if err := New(migrationPool).SeedUser(ctx, user); err != nil {
		t.Fatalf("SeedUser(): %v", err)
	}
	if _, err := store.FindUserByUsername(ctx, user.Username); err != nil {
		t.Fatalf("FindUserByUsername(): %v", err)
	}
	if err := runtimePool.QueryRow(ctx, `SELECT created_at FROM users WHERE subject_id = $1`, user.SubjectID).Scan(new(time.Time)); err == nil {
		t.Fatal("runtime role unexpectedly read user creation metadata")
	}
	if err := runtimePool.QueryRow(ctx, `SELECT updated_at FROM policy_state WHERE singleton = true`).Scan(new(time.Time)); err == nil {
		t.Fatal("runtime role unexpectedly read policy administration metadata")
	}
	forbiddenUser := user
	forbiddenUser.SubjectID = "forbidden-" + userID
	forbiddenUser.Username = "forbidden-" + userID
	if err := store.SeedUser(ctx, forbiddenUser); err == nil {
		t.Fatal("runtime role unexpectedly inserted a user")
	}
	if _, err := runtimePool.Exec(ctx, `CREATE TEMP TABLE runtime_temp_probe (id integer)`); err == nil {
		t.Fatal("runtime role unexpectedly created a temporary table")
	}
	tooLongDigest := make([]byte, 32)
	if _, err := rand.Read(tooLongDigest); err != nil {
		t.Fatal(err)
	}
	tooLongRequestID, err := secureid.NewRequestID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runtimePool.Exec(ctx, `
		INSERT INTO sessions(token_digest, subject_id, expires_at, request_id)
		VALUES ($1, $2, clock_timestamp() + interval '31 minutes', $3)`, tooLongDigest, user.SubjectID, tooLongRequestID); err == nil {
		t.Fatal("runtime role inserted a session with a TTL longer than 30 minutes")
	}
	futureCreatedDigest := make([]byte, 32)
	if _, err := rand.Read(futureCreatedDigest); err != nil {
		t.Fatal(err)
	}
	futureCreatedRequestID, err := secureid.NewRequestID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runtimePool.Exec(ctx, `
		INSERT INTO sessions(token_digest, subject_id, created_at, expires_at, request_id)
		VALUES ($1, $2, clock_timestamp() + interval '1 day', clock_timestamp() + interval '1 day 30 minutes', $3)`,
		futureCreatedDigest, user.SubjectID, futureCreatedRequestID); err == nil {
		t.Fatal("runtime role unexpectedly supplied a session creation timestamp")
	}
	if _, err := migrationPool.Exec(ctx, `
		INSERT INTO sessions(token_digest, subject_id, created_at, expires_at, request_id)
		VALUES ($1, $2, clock_timestamp() + interval '1 day', clock_timestamp() + interval '1 day 30 minutes', $3)`,
		futureCreatedDigest, user.SubjectID, futureCreatedRequestID); err == nil {
		t.Fatal("database allowed a future creation timestamp to bypass the session TTL cap")
	}
	if _, err := runtimePool.Exec(ctx, `UPDATE users SET active = false WHERE subject_id = $1`, user.SubjectID); err == nil {
		t.Fatal("runtime role unexpectedly updated a user credential/identity row")
	}
	if _, err := runtimePool.Exec(ctx, `UPDATE sessions SET expires_at = clock_timestamp() WHERE subject_id = $1`, user.SubjectID); err == nil {
		t.Fatal("runtime role unexpectedly updated session expiry")
	}
	if err := runtimePool.QueryRow(ctx, `SELECT count(*) FROM auth_audit`).Scan(new(int)); err == nil {
		t.Fatal("runtime role unexpectedly read the authentication audit table")
	}
	authAuditRequestID, err := secureid.NewRequestID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runtimePool.Exec(ctx, `
		INSERT INTO auth_audit(request_id, event_type, outcome, occurred_at)
		VALUES ($1, 'login', 'denied', clock_timestamp())`, authAuditRequestID); err == nil {
		t.Fatal("runtime role unexpectedly forged authentication audit time")
	}
	decisionAuditID, err := secureid.NewDecisionID()
	if err != nil {
		t.Fatal(err)
	}
	decisionAuditRequestID, err := secureid.NewRequestID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runtimePool.Exec(ctx, `
		INSERT INTO decision_audit(
			decision_id, request_id, caller_id, caller_uri_san, action,
			resource_namespace, resource_id, resource_version, outcome,
			policy_version, evaluated_at
		) VALUES ($1, $2, 'unregistered', 'spiffe://demo.local/workload/forbidden',
			'read_confirmation', 'demo.orders', 'forbidden-order', 1,
			'unauthenticated', 'demo-policy-v1', clock_timestamp())`,
		decisionAuditID, decisionAuditRequestID); err == nil {
		t.Fatal("runtime role unexpectedly forged PDP decision time")
	}

	rawToken := make([]byte, secureid.SessionTokenBytes)
	if _, err := rand.Read(rawToken); err != nil {
		t.Fatalf("generate token: %v", err)
	}
	digest := sha256.Sum256(rawToken)
	loginRequestID, _ := secureid.NewRequestID()
	if _, err := store.CreateSession(ctx, user.SubjectID, digest[:], 30*time.Minute, loginRequestID, "127.0.0.1"); err != nil {
		t.Fatalf("CreateSession(): %v", err)
	}
	if err := runtimePool.QueryRow(ctx, `SELECT request_id FROM sessions WHERE token_digest = $1`, digest[:]).Scan(new(string)); err == nil {
		t.Fatal("runtime role unexpectedly read session creation metadata")
	}

	resourceID := "order-" + userID
	check := func() domain.Decision {
		t.Helper()
		requestID, _ := secureid.NewRequestID()
		decisionID, _ := secureid.NewDecisionID()
		decision, err := store.CheckAndAudit(ctx, domain.CheckInput{
			RequestID:    requestID,
			DecisionID:   decisionID,
			CallerURISAN: callerURI,
			Action:       "read_confirmation",
			TokenDigest:  digest[:],
			Resource: domain.ResourceContext{
				Namespace:      "demo.orders",
				ResourceID:     resourceID,
				OwnerSubjectID: user.SubjectID,
				TenantID:       "demo-tenant",
				Version:        1,
			},
		})
		if err != nil {
			t.Fatalf("CheckAndAudit(): %v", err)
		}
		return decision
	}

	allowed := check()
	if got := allowed; got.Outcome != "allow" || got.SubjectID != user.SubjectID {
		t.Fatalf("decision before revoke = %+v, want allow for %s", got, user.SubjectID)
	}
	// Assert PDP policy independently of SDK/PEP, which also reject a
	// foreign owner and could otherwise mask a regression in the PDP.
	for _, tc := range []struct {
		name, reason string
		mutate       func(*domain.ResourceContext)
	}{
		{"foreign-owner", "policy_deny", func(r *domain.ResourceContext) { r.OwnerSubjectID = "other-subject" }},
		{"wrong-namespace", "caller_scope", func(r *domain.ResourceContext) { r.Namespace = "demo.other" }},
		{"wrong-tenant", "caller_scope", func(r *domain.ResourceContext) { r.TenantID = "other-tenant" }},
		{"missing-owner", "resource_forbidden", func(r *domain.ResourceContext) { r.OwnerSubjectID = "" }},
		{"zero-version", "resource_forbidden", func(r *domain.ResourceContext) { r.Version = 0 }},
	} {
		t.Run("pdp-"+tc.name, func(t *testing.T) {
			resource := allowed.Resource
			resource.ResourceID = "matrix-" + resourceID
			tc.mutate(&resource)
			rid, err := secureid.NewRequestID()
			if err != nil {
				t.Fatal(err)
			}
			did, err := secureid.NewDecisionID()
			if err != nil {
				t.Fatal(err)
			}
			got, err := store.CheckAndAudit(ctx, domain.CheckInput{RequestID: rid, DecisionID: did, CallerURISAN: callerURI, Action: "read_confirmation", TokenDigest: digest[:], Resource: resource})
			if err != nil || got.Outcome != "deny" || got.DenyReason != tc.reason {
				t.Fatalf("PDP outcome=%q reason=%q, want deny/%s, err=%v", got.Outcome, got.DenyReason, tc.reason, err)
			}
		})
	}
	// The unique decision ID deliberately makes the audit INSERT fail.
	// A computed ALLOW must not escape a failed audit transaction.
	decision, err := store.CheckAndAudit(ctx, domain.CheckInput{
		RequestID: allowed.RequestID, DecisionID: allowed.DecisionID,
		CallerURISAN: callerURI, Action: "read_confirmation",
		TokenDigest: digest[:], Resource: allowed.Resource,
	})
	if err == nil || decision.Outcome != "" {
		t.Fatal("audit failure must return an error and no authorization decision")
	}

	logoutRequestID, _ := secureid.NewRequestID()
	if err := store.RevokeSession(ctx, digest[:], logoutRequestID, "127.0.0.1"); err != nil {
		t.Fatalf("RevokeSession(): %v", err)
	}
	if _, err := runtimePool.Exec(ctx, `UPDATE sessions SET revoked_at = NULL WHERE token_digest = $1`, digest[:]); err == nil {
		t.Fatal("runtime role resurrected a revoked session")
	}
	if _, err := runtimePool.Exec(ctx, `UPDATE sessions SET revoked_at = clock_timestamp() + interval '1 day' WHERE token_digest = $1`, digest[:]); err == nil {
		t.Fatal("runtime role changed an immutable revocation timestamp")
	}
	// Independently pooled replica must see the committed revocation.
	replicaPool, err := pgxpool.New(ctx, runtimeURL)
	if err != nil {
		t.Fatal("create replica pool failed")
	}
	defer replicaPool.Close()
	store = New(replicaPool)
	if got := check(); got.Outcome != "unauthenticated" || got.SubjectID != "" {
		t.Fatalf("decision after revoke = %+v, want unauthenticated without subject", got)
	}

	var decisions, authEvents int
	if err := migrationPool.QueryRow(ctx, `SELECT count(*) FROM decision_audit WHERE caller_id = $1 AND resource_id = $2`, callerID, resourceID).Scan(&decisions); err != nil {
		t.Fatalf("count decision audit: %v", err)
	}
	if err := migrationPool.QueryRow(ctx, `SELECT count(*) FROM auth_audit WHERE request_id IN ($1, $2)`, loginRequestID, logoutRequestID).Scan(&authEvents); err != nil {
		t.Fatalf("count auth audit: %v", err)
	}
	if decisions != 2 || authEvents != 2 {
		t.Fatalf("audit counts decisions=%d auth=%d, want 2 and 2 (%s)", decisions, authEvents, fmt.Sprintf("%s/%s", loginRequestID, logoutRequestID))
	}

	t.Run("absolute session expiry", func(t *testing.T) {
		token, err := secureid.NewOpaqueToken()
		if err != nil {
			t.Fatal(err)
		}
		hash, err := secureid.DigestOpaqueToken(token)
		if err != nil {
			t.Fatal(err)
		}
		requestID, err := secureid.NewRequestID()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.CreateSession(ctx, user.SubjectID, hash, time.Second, requestID, "127.0.0.1"); err != nil {
			t.Fatal(err)
		}
		// Wait on the same database clock as the authorization predicate.
		deadline := time.Now().Add(3 * time.Second)
		for {
			var expired bool
			if err := migrationPool.QueryRow(ctx, "SELECT expires_at <= clock_timestamp() FROM sessions WHERE token_digest=$1", hash).Scan(&expired); err != nil {
				t.Fatal(err)
			}
			if expired {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("session did not expire")
			}
			time.Sleep(10 * time.Millisecond)
		}
		rid, err := secureid.NewRequestID()
		if err != nil {
			t.Fatal(err)
		}
		did, err := secureid.NewDecisionID()
		if err != nil {
			t.Fatal(err)
		}
		d, err := store.CheckAndAudit(ctx, domain.CheckInput{RequestID: rid, DecisionID: did, CallerURISAN: callerURI, Action: "read_confirmation", TokenDigest: hash, Resource: allowed.Resource})
		if err != nil || d.Outcome != "unauthenticated" || d.SubjectID != "" {
			t.Fatalf("expired session not rejected: outcome=%q error=%v", d.Outcome, err)
		}
	})

	t.Run("concurrent session rotation across pools", func(t *testing.T) {
		const count = 8
		start := make(chan struct{})
		results := make(chan error, count)
		var wg sync.WaitGroup
		for i := 0; i < count; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				token, err := secureid.NewOpaqueToken()
				if err != nil {
					results <- err
					return
				}
				hash, err := secureid.DigestOpaqueToken(token)
				if err != nil {
					results <- err
					return
				}
				requestID, err := secureid.NewRequestID()
				if err != nil {
					results <- err
					return
				}
				pool := runtimePool
				if i%2 == 0 {
					pool = replicaPool
				}
				_, err = New(pool).CreateSession(ctx, user.SubjectID, hash, time.Minute, requestID, "127.0.0.1")
				results <- err
			}(i)
		}
		close(start)
		wg.Wait()
		close(results)
		for err := range results {
			if err != nil {
				t.Fatal(err)
			}
		}
		var active int
		if err := migrationPool.QueryRow(ctx, "SELECT count(*) FROM sessions WHERE subject_id=$1 AND revoked_at IS NULL", user.SubjectID).Scan(&active); err != nil || active != 1 {
			t.Fatalf("active sessions after simultaneous rotation = %d, error %v; want 1", active, err)
		}
	})
}
