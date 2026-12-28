package postgres

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sirdont0/order-confirmation-authorization/internal/auth/domain"
	"github.com/sirdont0/order-confirmation-authorization/internal/platform/secureid"
)

// TestBackupRestoreLifecycle is driven by scripts/test-backup-restore.sh.
// No restored database is ever connected to a running service or exposed to ingress.
func TestBackupRestoreLifecycle(t *testing.T) {
	phase := os.Getenv("AUTHZ_TEST_BACKUP_PHASE")
	if phase == "" {
		t.Skip("run make test-backup-restore on the local synthetic database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	migrator, err := pgxpool.New(ctx, os.Getenv("AUTHZ_TEST_MIGRATION_DATABASE_URL"))
	if err != nil {
		t.Fatal("create backup test migration pool")
	}
	defer migrator.Close()
	runtime, err := pgxpool.New(ctx, os.Getenv("AUTHZ_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal("create backup test runtime pool")
	}
	defer runtime.Close()
	prefix := "authz_backup_restore_"
	if phase == "seed" || phase == "revoke-source" {
		prefix = "authz_backup_src_"
	}
	for _, pool := range []*pgxpool.Pool{migrator, runtime} {
		var db string
		if err := pool.QueryRow(ctx, "SELECT current_database()").Scan(&db); err != nil || !strings.HasPrefix(db, prefix) {
			t.Fatal("backup test refuses a non-disposable database")
		}
	}
	if err := Migrate(ctx, migrator); err != nil {
		t.Fatalf("verify migration ledger: %v", err)
	}
	raw, err := hex.DecodeString(os.Getenv("AUTHZ_TEST_BACKUP_TOKEN"))
	if err != nil || len(raw) != 32 {
		t.Fatal("missing synthetic backup token")
	}
	digest := sha256.Sum256(raw)
	store := New(runtime)
	const subject = "backup-test-subject"
	requestID := func() string {
		t.Helper()
		id, err := secureid.NewRequestID()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	check := func(hash []byte, want string) {
		t.Helper()
		did, err := secureid.NewDecisionID()
		if err != nil {
			t.Fatal(err)
		}
		got, err := store.CheckAndAudit(ctx, domain.CheckInput{
			RequestID: requestID(), DecisionID: did, CallerURISAN: "spiffe://demo.local/workload/orders-pep",
			Action: "read_confirmation", TokenDigest: hash,
			Resource: domain.ResourceContext{Namespace: "demo.orders", ResourceID: "backup-fixture", OwnerSubjectID: subject, TenantID: "demo-tenant", Version: 1},
		})
		if err != nil || got.Outcome != want || (want == "allow" && got.SubjectID != subject) || (want == "unauthenticated" && got.SubjectID != "") {
			t.Fatalf("backup phase %s: outcome=%q want=%q err=%v", phase, got.Outcome, want, err)
		}
	}
	create := func(hash []byte) {
		t.Helper()
		if _, err := store.CreateSession(ctx, subject, hash, 30*time.Minute, requestID(), "127.0.0.1"); err != nil {
			t.Fatal(err)
		}
	}
	switch phase {
	case "seed":
		user := domain.User{SubjectID: subject, Username: subject, PasswordSalt: make([]byte, 16), PasswordHash: make([]byte, 32), Active: true}
		if _, err := rand.Read(user.PasswordSalt); err != nil {
			t.Fatal(err)
		}
		if _, err := rand.Read(user.PasswordHash); err != nil {
			t.Fatal(err)
		}
		if err := New(migrator).SeedUser(ctx, user); err != nil {
			t.Fatal(err)
		}
		create(digest[:])
		check(digest[:], "allow")
	case "revoke-source":
		if err := store.RevokeSession(ctx, digest[:], requestID(), "127.0.0.1"); err != nil {
			t.Fatal(err)
		}
		check(digest[:], "unauthenticated")
	case "restored-before-invalidation":
		// Reproduce the rollback hazard inside the isolated restored database.
		check(digest[:], "allow")
	case "restored-after-invalidation":
		check(digest[:], "unauthenticated")
		var active int
		if err := migrator.QueryRow(ctx, "SELECT count(*) FROM sessions WHERE revoked_at IS NULL").Scan(&active); err != nil || active != 0 {
			t.Fatal("restored database still has non-revoked sessions")
		}
		fresh, err := secureid.NewOpaqueToken()
		if err != nil {
			t.Fatal(err)
		}
		freshDigest, err := secureid.DigestOpaqueToken(fresh)
		if err != nil {
			t.Fatal(err)
		}
		create(freshDigest[:])
		check(freshDigest[:], "allow")
		check(digest[:], "unauthenticated")
	default:
		t.Fatal("unknown backup test phase")
	}
	t.Logf("PASS: %s", phase)
}
