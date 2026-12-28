package service

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sirdont0/order-confirmation-authorization/internal/auth/domain"
	"github.com/sirdont0/order-confirmation-authorization/internal/auth/password"
	authpostgres "github.com/sirdont0/order-confirmation-authorization/internal/auth/store/postgres"
	"github.com/sirdont0/order-confirmation-authorization/internal/platform/secureid"
)

type testRepository struct {
	domain.Repository
	user                                                domain.User
	findErr, createErr, failureErr, revokeErr, checkErr error
	digest, revoked                                     []byte
	created, failed                                     int
	checked                                             domain.CheckInput
}

func (r *testRepository) FindUserByUsername(_ context.Context, username string) (domain.User, error) {
	if r.findErr != nil {
		return domain.User{}, r.findErr
	}
	if username != r.user.Username {
		return domain.User{}, authpostgres.ErrNotFound
	}
	return r.user, nil
}
func (r *testRepository) CreateSession(_ context.Context, _ string, digest []byte, ttl time.Duration, _, _ string) (time.Time, error) {
	r.created++
	r.digest = bytes.Clone(digest)
	return time.Now().Add(ttl), r.createErr
}
func (r *testRepository) RecordLoginFailure(_ context.Context, _, _ string) error {
	r.failed++
	return r.failureErr
}
func (r *testRepository) RevokeSession(_ context.Context, digest []byte, _, _ string) error {
	r.revoked = bytes.Clone(digest)
	return r.revokeErr
}
func (r *testRepository) CheckAndAudit(_ context.Context, input domain.CheckInput) (domain.Decision, error) {
	r.checked = input
	return domain.Decision{}, r.checkErr
}

func TestLoginFailureBoundaries(t *testing.T) {
	ctx := context.Background()
	value := []byte("synthetic-login-value")
	salt, hash, err := password.Hash(value, password.DefaultParameters())
	if err != nil {
		t.Fatal(err)
	}
	r := &testRepository{user: domain.User{SubjectID: "subject-a", Username: "client-a", PasswordSalt: salt, PasswordHash: hash, Active: true}}
	s, err := New(r, Options{SessionTTL: time.Minute, HashConcurrency: 1, LoginLimit: 20, LoginWindow: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	login := func(ctx context.Context, user string, secret []byte, want error) {
		t.Helper()
		token, expiry, err := s.Login(ctx, user, secret, "request-fixture", "127.0.0.1")
		if !errors.Is(err, want) || (want != nil && (token != "" || !expiry.IsZero())) {
			t.Fatalf("login error=%v want=%v; failed login must not return a session", err, want)
		}
	}
	login(ctx, "", value, ErrInvalidCredentials)
	login(ctx, "client-a", []byte("wrong-value"), ErrInvalidCredentials)
	login(ctx, "unknown", value, ErrInvalidCredentials)
	r.user.Active = false
	login(ctx, "client-a", value, ErrInvalidCredentials)
	r.user.Active = true
	if r.created != 0 || r.failed != 3 {
		t.Fatal("invalid login side effects")
	}
	fault := errors.New("synthetic repository failure")
	r.findErr = fault
	login(ctx, "client-a", value, fault)
	r.findErr = nil
	r.failureErr = fault
	login(ctx, "unknown", value, fault)
	r.failureErr = nil
	s.hashSlots <- struct{}{}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	login(canceled, "client-a", value, ErrOverloaded)
	<-s.hashSlots
	r.createErr = fault
	login(ctx, "client-a", value, fault)
	r.createErr = nil
	token, expiry, err := s.Login(ctx, " CLIENT-A ", value, "request-fixture", "127.0.0.0")
	if err != nil || expiry.Before(time.Now()) {
		t.Fatalf("valid login failed: %v", err)
	}
	digest, err := secureid.DigestOpaqueToken(token)
	if err != nil || !bytes.Equal(digest, r.digest) || bytes.Equal([]byte(token), r.digest) {
		t.Fatal("session persistence must use the token digest")
	}
	if err := s.Logout(ctx, token, "request-fixture", "127.0.0.1"); err != nil || !bytes.Equal(r.revoked, digest) {
		t.Fatal("logout did not revoke the exact session digest")
	}
	if err := s.Logout(ctx, "invalid", "request-fixture", "127.0.0.1"); err != nil || len(r.revoked) != 0 {
		t.Fatal("invalid logout must be idempotent and not revoke another token")
	}
	r.revokeErr = fault
	if !errors.Is(s.Logout(ctx, token, "request-fixture", "127.0.0.1"), fault) {
		t.Fatal("logout must not conceal repository failure")
	}
	r.checkErr = fault
	if _, err := s.Check(ctx, domain.CheckInput{RequestID: "test-check"}); !errors.Is(err, fault) || r.checked.RequestID != "test-check" {
		t.Fatal("check must propagate authoritative repository failure")
	}
}

func TestLoginRateLimit(t *testing.T) {
	r := &testRepository{}
	s, err := New(r, Options{HashConcurrency: 1, LoginLimit: 1, LoginWindow: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []error{ErrInvalidCredentials, ErrRateLimited} {
		token, _, err := s.Login(context.Background(), "unknown", []byte("fixture"), "request-fixture", "127.0.0.1")
		if !errors.Is(err, want) || token != "" {
			t.Fatalf("attempt %d: error=%v want=%v", i, err, want)
		}
	}
	if r.created != 0 || r.failed != 2 {
		t.Fatal("rate-limited attempts must not create sessions")
	}
}

func TestCanceledLoginDoesNotConsumeHashSlot(t *testing.T) {
	secret := []byte("synthetic-login-value")
	salt, hash, err := password.Hash(secret, password.DefaultParameters())
	if err != nil {
		t.Fatal(err)
	}
	repo := &testRepository{user: domain.User{
		SubjectID: "subject-a", Username: "client-a", PasswordSalt: salt, PasswordHash: hash, Active: true,
	}}
	s, err := New(repo, Options{HashConcurrency: 1, LoginLimit: 20, LoginWindow: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	token, expiry, err := s.Login(ctx, "client-a", secret, "request-fixture", "127.0.0.1")
	if !errors.Is(err, ErrOverloaded) || token != "" || !expiry.IsZero() {
		t.Fatalf("canceled login must stop before password verification: token=%q expiry=%v err=%v", token, expiry, err)
	}
	if repo.created != 0 || len(s.hashSlots) != 0 {
		t.Fatalf("canceled login consumed resources or created a session: sessions=%d hash_slots=%d", repo.created, len(s.hashSlots))
	}
}
