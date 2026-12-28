package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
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

type seedRepository struct {
	domain.Repository
	users   map[string]domain.User
	findErr error
	seedErr error
	seeded  []domain.User
}

func (r *seedRepository) FindUserByUsername(_ context.Context, username string) (domain.User, error) {
	if r.findErr != nil {
		return domain.User{}, r.findErr
	}
	user, ok := r.users[username]
	if !ok {
		return domain.User{}, authpostgres.ErrNotFound
	}
	return user, nil
}

func (r *seedRepository) SeedUser(_ context.Context, user domain.User) error {
	if r.seedErr != nil {
		return r.seedErr
	}
	r.seeded = append(r.seeded, user)
	r.users[user.Username] = user
	return nil
}

type cancelOnSecondErrContext struct {
	context.Context
	calls int
}

func (c *cancelOnSecondErrContext) Err() error {
	c.calls++
	if c.calls == 2 {
		return context.Canceled
	}
	return nil
}

type cancelOnThirdErrContext struct {
	context.Context
	calls int
}

func (c *cancelOnThirdErrContext) Err() error {
	c.calls++
	if c.calls == 3 {
		return context.Canceled
	}
	return nil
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
	createdBeforeCanceledVerification := r.created
	if token, expiry, err := s.Login(&cancelOnThirdErrContext{Context: ctx}, "client-a", value, "request-fixture", "127.0.0.1"); !errors.Is(err, ErrOverloaded) || token != "" || !expiry.IsZero() {
		t.Fatalf("canceled post-verification login must not create a session: token=%q expiry=%v err=%v", token, expiry, err)
	}
	if r.created != createdBeforeCanceledVerification {
		t.Fatal("canceled post-verification login created a session")
	}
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

func TestLoginRejectsOversizedCredentialsBeforeRepositoryAccess(t *testing.T) {
	s := &Service{}
	for _, tc := range []struct {
		name     string
		username string
		secret   []byte
	}{
		{name: "username too long", username: strings.Repeat("a", 65), secret: []byte("password")},
		{name: "password too long", username: "client-a", secret: bytes.Repeat([]byte("x"), 1025)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := s.Login(context.Background(), tc.username, tc.secret, "request-fixture", "127.0.0.1"); !errors.Is(err, ErrInvalidCredentials) {
				t.Fatalf("Login() error=%v, want ErrInvalidCredentials", err)
			}
		})
	}
}

func TestAcquireHashSlotHonorsCancellationWhileWaiting(t *testing.T) {
	s := &Service{hashSlots: make(chan struct{}, 1)}
	s.hashSlots <- struct{}{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.acquireHashSlot(ctx) }()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, ErrOverloaded) {
			t.Fatalf("acquireHashSlot() error=%v, want ErrOverloaded", err)
		}
	case <-time.After(time.Second):
		t.Fatal("acquireHashSlot() did not observe cancellation")
	}
	if len(s.hashSlots) != 1 {
		t.Fatal("canceled waiter changed the occupied hash slot")
	}
}

func TestAcquireHashSlotReleasesAdmissionWhenContextCancels(t *testing.T) {
	s := &Service{hashSlots: make(chan struct{}, 1)}
	ctx := &cancelOnSecondErrContext{Context: context.Background()}
	if err := s.acquireHashSlot(ctx); !errors.Is(err, ErrOverloaded) {
		t.Fatalf("acquireHashSlot() error=%v, want ErrOverloaded", err)
	}
	if len(s.hashSlots) != 0 {
		t.Fatal("hash slot leaked after cancellation immediately following admission")
	}
}

func TestNewAppliesSafeDefaults(t *testing.T) {
	s, err := New(&testRepository{}, Options{})
	if err != nil {
		t.Fatalf("New() error=%v", err)
	}
	if s.sessionTTL != 30*time.Minute || cap(s.hashSlots) != 2 {
		t.Fatalf("unexpected safe defaults: ttl=%s hash_concurrency=%d", s.sessionTTL, cap(s.hashSlots))
	}
	start := time.Unix(1_000, 0)
	for i := 0; i < 10; i++ {
		if !s.limiter.Allow("source", start) {
			t.Fatalf("default login limiter rejected request %d before its 10-request limit", i+1)
		}
	}
	if s.limiter.Allow("source", start) {
		t.Fatal("default login limiter allowed an 11th request in one minute")
	}
	if !s.limiter.Allow("source", start.Add(time.Minute)) {
		t.Fatal("default login limiter did not reset after its one-minute window")
	}
	for i := 0; i < 4095; i++ {
		if !s.limiter.Allow(fmt.Sprintf("source-%d", i), start.Add(time.Minute)) {
			t.Fatalf("default login limiter rejected key %d before its 4096-key bound", i)
		}
	}
	if s.limiter.Allow("overflow", start.Add(time.Minute)) {
		t.Fatal("default login limiter exceeded its 4096-key bound")
	}
}

func TestSeedDemoUsersIsIdempotentAndValidatesExistingIdentity(t *testing.T) {
	ctx := context.Background()
	repo := &seedRepository{users: map[string]domain.User{
		"client-a": {SubjectID: "subject-a", Username: "client-a", Active: true},
		"client-b": {SubjectID: "subject-b", Username: "client-b", Active: true},
	}}
	s := &Service{repository: repo}
	if err := s.SeedDemoUsers(ctx, "synthetic-a", "synthetic-b"); err != nil {
		t.Fatalf("SeedDemoUsers() rejected matching fixtures: %v", err)
	}
	if len(repo.seeded) != 0 {
		t.Fatalf("matching existing fixtures were reseeded: %d", len(repo.seeded))
	}
	if err := s.SeedDemoUsers(ctx, "", "synthetic-b"); err == nil {
		t.Fatal("SeedDemoUsers() accepted an empty synthetic password")
	}

	for _, tc := range []struct {
		name string
		user domain.User
	}{
		{name: "wrong subject", user: domain.User{SubjectID: "subject-other", Username: "client-a", Active: true}},
		{name: "inactive fixture", user: domain.User{SubjectID: "subject-a", Username: "client-a", Active: false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conflict := &seedRepository{users: map[string]domain.User{"client-a": tc.user}}
			if err := (&Service{repository: conflict}).SeedDemoUsers(ctx, "synthetic-a", "synthetic-b"); err == nil {
				t.Fatal("SeedDemoUsers() accepted a conflicting or inactive fixture")
			}
		})
	}
}

func TestSeedDemoUsersPropagatesRepositoryFailures(t *testing.T) {
	want := errors.New("synthetic seed lookup failure")
	repo := &seedRepository{users: make(map[string]domain.User), findErr: want}
	if err := (&Service{repository: repo}).SeedDemoUsers(context.Background(), "synthetic-a", "synthetic-b"); !errors.Is(err, want) {
		t.Fatalf("lookup error=%v, want %v", err, want)
	}

	want = errors.New("synthetic seed write failure")
	repo = &seedRepository{users: make(map[string]domain.User), seedErr: want}
	if err := (&Service{repository: repo}).SeedDemoUsers(context.Background(), "synthetic-a", "synthetic-b"); !errors.Is(err, want) {
		t.Fatalf("seed error=%v, want %v", err, want)
	}
}

func TestSeedDemoUsersCreatesOnlySyntheticFixtures(t *testing.T) {
	repo := &seedRepository{users: make(map[string]domain.User)}
	s := &Service{repository: repo}
	if err := s.SeedDemoUsers(context.Background(), "synthetic-a", "synthetic-b"); err != nil {
		t.Fatalf("SeedDemoUsers() error=%v", err)
	}
	if len(repo.seeded) != 2 {
		t.Fatalf("seeded users=%d, want 2", len(repo.seeded))
	}
	for _, want := range []struct{ username, subject string }{{"client-a", "subject-a"}, {"client-b", "subject-b"}} {
		got, ok := repo.users[want.username]
		if !ok || got.SubjectID != want.subject || !got.Active || len(got.PasswordSalt) != 16 || len(got.PasswordHash) != 32 {
			t.Fatalf("invalid seeded fixture for %s: %+v", want.username, got)
		}
	}
	if err := s.SeedDemoUsers(context.Background(), "synthetic-a", "synthetic-b"); err != nil {
		t.Fatalf("idempotent second seed failed: %v", err)
	}
	if len(repo.seeded) != 2 {
		t.Fatalf("second seed wrote duplicate fixtures: %d", len(repo.seeded))
	}
}
