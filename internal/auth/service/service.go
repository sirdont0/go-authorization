package service

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/sirdont0/order-confirmation-authorization/internal/auth/domain"
	"github.com/sirdont0/order-confirmation-authorization/internal/auth/password"
	authpostgres "github.com/sirdont0/order-confirmation-authorization/internal/auth/store/postgres"
	"github.com/sirdont0/order-confirmation-authorization/internal/platform/ratelimit"
	"github.com/sirdont0/order-confirmation-authorization/internal/platform/secureid"
)

var (
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrRateLimited        = errors.New("login rate limited")
	ErrOverloaded         = errors.New("password verification capacity exhausted")
)

type Options struct {
	SessionTTL      time.Duration
	HashConcurrency int
	LoginLimit      int
	LoginWindow     time.Duration
}

type Service struct {
	repository domain.Repository
	dummySalt  []byte
	dummyHash  []byte
	hashSlots  chan struct{}
	limiter    *ratelimit.Limiter
	sessionTTL time.Duration
}

func New(repository domain.Repository, options Options) (*Service, error) {
	if options.SessionTTL <= 0 {
		options.SessionTTL = 30 * time.Minute
	}
	if options.HashConcurrency < 1 {
		options.HashConcurrency = 2
	}
	if options.LoginLimit < 1 {
		options.LoginLimit = 10
	}
	if options.LoginWindow <= 0 {
		options.LoginWindow = time.Minute
	}
	passwordParameters := password.DefaultParameters()
	dummySalt, dummyHash, err := password.NewDummy(passwordParameters)
	if err != nil {
		return nil, err
	}
	return &Service{
		repository: repository,
		dummySalt:  dummySalt,
		dummyHash:  dummyHash,
		hashSlots:  make(chan struct{}, options.HashConcurrency),
		limiter:    ratelimit.New(options.LoginLimit, options.LoginWindow, 4096),
		sessionTTL: options.SessionTTL,
	}, nil
}

func (s *Service) SeedDemoUsers(ctx context.Context, clientAPassword, clientBPassword string) error {
	fixtures := []struct {
		subjectID string
		username  string
		secret    string
	}{
		{subjectID: "subject-a", username: "client-a", secret: clientAPassword},
		{subjectID: "subject-b", username: "client-b", secret: clientBPassword},
	}
	for _, fixture := range fixtures {
		if fixture.secret == "" {
			return errors.New("both synthetic demo passwords must be configured")
		}
		if existing, err := s.repository.FindUserByUsername(ctx, fixture.username); err == nil {
			if existing.SubjectID != fixture.subjectID || !existing.Active {
				return errors.New("demo fixture identity conflicts with the existing user registry")
			}
			continue
		} else if !errors.Is(err, authpostgres.ErrNotFound) {
			return err
		}
		salt, digest, err := password.Hash([]byte(fixture.secret), password.DefaultParameters())
		if err != nil {
			return err
		}
		if err := s.repository.SeedUser(ctx, domain.User{
			SubjectID:    fixture.subjectID,
			Username:     fixture.username,
			PasswordSalt: salt,
			PasswordHash: digest,
			Active:       true,
		}); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) Login(ctx context.Context, username string, secret []byte, requestID, sourceIP string) (string, time.Time, error) {
	username = strings.ToLower(strings.TrimSpace(username))
	if len(username) == 0 || len(username) > 64 || len(secret) == 0 || len(secret) > 1024 {
		return "", time.Time{}, ErrInvalidCredentials
	}
	if !s.limiter.Allow(sourceIP, time.Now()) {
		if err := s.repository.RecordLoginFailure(ctx, requestID, sourceIP); err != nil {
			return "", time.Time{}, err
		}
		return "", time.Time{}, ErrRateLimited
	}

	user, err := s.repository.FindUserByUsername(ctx, username)
	knownUser := err == nil
	if err != nil && !errors.Is(err, authpostgres.ErrNotFound) {
		return "", time.Time{}, err
	}
	if !knownUser {
		user.PasswordSalt = s.dummySalt
		user.PasswordHash = s.dummyHash
	}
	if err := s.acquireHashSlot(ctx); err != nil {
		return "", time.Time{}, err
	}
	validPassword := password.Verify(secret, user.PasswordSalt, user.PasswordHash, password.DefaultParameters())
	s.releaseHashSlot()
	if err := ctx.Err(); err != nil {
		return "", time.Time{}, ErrOverloaded
	}
	if !knownUser || !user.Active || !validPassword {
		if err := s.repository.RecordLoginFailure(ctx, requestID, sourceIP); err != nil {
			return "", time.Time{}, err
		}
		return "", time.Time{}, ErrInvalidCredentials
	}

	token, err := secureid.NewOpaqueToken()
	if err != nil {
		return "", time.Time{}, err
	}
	digest, err := secureid.DigestOpaqueToken(token)
	if err != nil {
		return "", time.Time{}, err
	}
	expiresAt, err := s.repository.CreateSession(ctx, user.SubjectID, digest, s.sessionTTL, requestID, sourceIP)
	if err != nil {
		return "", time.Time{}, err
	}
	return token, expiresAt, nil
}

func (s *Service) Logout(ctx context.Context, token, requestID, sourceIP string) error {
	var digest []byte
	if token != "" {
		parsed, err := secureid.DigestOpaqueToken(token)
		if err == nil {
			digest = parsed
		}
	}
	return s.repository.RevokeSession(ctx, digest, requestID, sourceIP)
}

func (s *Service) Check(ctx context.Context, input domain.CheckInput) (domain.Decision, error) {
	return s.repository.CheckAndAudit(ctx, input)
}

func (s *Service) acquireHashSlot(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return ErrOverloaded
	}
	select {
	case s.hashSlots <- struct{}{}:
		if err := ctx.Err(); err != nil {
			s.releaseHashSlot()
			return ErrOverloaded
		}
		return nil
	case <-ctx.Done():
		return ErrOverloaded
	}
}

func (s *Service) releaseHashSlot() {
	<-s.hashSlots
}
