package httpapi

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sirdont0/order-confirmation-authorization/internal/auth/domain"
	"github.com/sirdont0/order-confirmation-authorization/internal/auth/password"
	"github.com/sirdont0/order-confirmation-authorization/internal/auth/service"
	authpostgres "github.com/sirdont0/order-confirmation-authorization/internal/auth/store/postgres"
	"github.com/sirdont0/order-confirmation-authorization/internal/platform/secureid"
)

const testEdgeURI = "spiffe://demo.local/workload/demo-edge"
const testRequestID = "request-id-00000001"
const testSourceIP = "203.0.113.17"

type fakeRepository struct {
	user           domain.User
	findErr        error
	recordErr      error
	createErr      error
	revokeErr      error
	lastSubjectID  string
	lastDigest     []byte
	lastTTL        time.Duration
	lastRequestID  string
	lastSourceIP   string
	recordFailureN int
}

func (r *fakeRepository) FindUserByUsername(_ context.Context, username string) (domain.User, error) {
	if r.findErr != nil {
		return domain.User{}, r.findErr
	}
	if username != r.user.Username {
		return domain.User{}, authpostgres.ErrNotFound
	}
	return r.user, nil
}

func (r *fakeRepository) SeedUser(_ context.Context, user domain.User) error {
	r.user = user
	return nil
}

func (r *fakeRepository) CreateSession(_ context.Context, subjectID string, digest []byte, ttl time.Duration, requestID, sourceIP string) (time.Time, error) {
	r.lastSubjectID = subjectID
	r.lastDigest = append([]byte(nil), digest...)
	r.lastTTL = ttl
	r.lastRequestID = requestID
	r.lastSourceIP = sourceIP
	if r.createErr != nil {
		return time.Time{}, r.createErr
	}
	return time.Now().Add(ttl), nil
}

func (r *fakeRepository) RecordLoginFailure(_ context.Context, requestID, sourceIP string) error {
	r.recordFailureN++
	r.lastRequestID = requestID
	r.lastSourceIP = sourceIP
	return r.recordErr
}

func (r *fakeRepository) RevokeSession(_ context.Context, digest []byte, requestID, sourceIP string) error {
	r.lastDigest = append([]byte(nil), digest...)
	r.lastRequestID = requestID
	r.lastSourceIP = sourceIP
	return r.revokeErr
}

func (r *fakeRepository) CheckAndAudit(_ context.Context, _ domain.CheckInput) (domain.Decision, error) {
	return domain.Decision{}, nil
}

func newTestHandler(t *testing.T, repo domain.Repository, options service.Options, ready func(context.Context) error) *Handler {
	t.Helper()
	authService, err := service.New(repo, options)
	if err != nil {
		t.Fatalf("create auth service: %v", err)
	}
	return NewHandler(authService, testEdgeURI, 4096, ready, func(tls.ConnectionState) error { return nil })
}

func trustedRequest(method, path, body string) *http.Request {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	request.TLS = trustedTLS(testEdgeURI)
	request.Header.Set("X-Request-ID", testRequestID)
	request.Header.Set("X-Trusted-Client-IP", testSourceIP)
	return request
}

func trustedTLS(uri string) *tls.ConnectionState {
	parsed, _ := url.Parse(uri)
	now := time.Now()
	leaf := &x509.Certificate{
		URIs:      []*url.URL{parsed},
		NotBefore: now.Add(-time.Minute),
		NotAfter:  now.Add(time.Minute),
	}
	return &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{leaf},
		VerifiedChains:   [][]*x509.Certificate{{leaf}},
	}
}

func serve(handler http.Handler, request *http.Request) *httptest.ResponseRecorder {
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func loginBody(username, secret string) string {
	return `{"username":"` + username + `","password":"` + secret + `"}`
}

func passwordFixture(t *testing.T) domain.User {
	t.Helper()
	salt, digest, err := password.Hash([]byte("correct horse battery"), password.DefaultParameters())
	if err != nil {
		t.Fatalf("hash fixture password: %v", err)
	}
	return domain.User{SubjectID: "subject-a", Username: "client-a", PasswordSalt: salt, PasswordHash: digest, Active: true}
}

func TestServeHTTPTrustRoutingAndReadiness(t *testing.T) {
	readyOK := func(context.Context) error { return nil }
	h := NewHandler(nil, testEdgeURI, 0, readyOK, func(tls.ConnectionState) error { return nil })
	if h.maxBodyBytes != 4096 {
		t.Fatalf("default body limit = %d, want 4096", h.maxBodyBytes)
	}

	request := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	if got := serve(h, request).Code; got != http.StatusForbidden {
		t.Fatalf("request without workload TLS identity = %d, want 403", got)
	}

	wrongURI := trustedRequest(http.MethodGet, "/healthz", "")
	wrongURI.TLS = trustedTLS("spiffe://demo.local/workload/other")
	if got := serve(h, wrongURI).Code; got != http.StatusForbidden {
		t.Fatalf("request with wrong workload URI = %d, want 403", got)
	}

	badVerifier := NewHandler(nil, testEdgeURI, 4096, readyOK, func(tls.ConnectionState) error {
		return errors.New("revoked")
	})
	if got := serve(badVerifier, trustedRequest(http.MethodGet, "/healthz", "")).Code; got != http.StatusForbidden {
		t.Fatalf("request rejected by revocation verifier = %d, want 403", got)
	}

	for _, tc := range []struct {
		name       string
		method     string
		path       string
		ready      func(context.Context) error
		wantStatus int
		wantAllow  string
	}{
		{name: "unknown route", method: http.MethodGet, path: "/unknown", ready: readyOK, wantStatus: http.StatusNotFound},
		{name: "login method", method: http.MethodGet, path: "/v1/login", ready: readyOK, wantStatus: http.StatusMethodNotAllowed, wantAllow: http.MethodPost},
		{name: "logout method", method: http.MethodGet, path: "/v1/logout", ready: readyOK, wantStatus: http.StatusMethodNotAllowed, wantAllow: http.MethodPost},
		{name: "health method", method: http.MethodPost, path: "/healthz", ready: readyOK, wantStatus: http.StatusMethodNotAllowed, wantAllow: http.MethodGet},
		{name: "nil readiness", method: http.MethodGet, path: "/healthz", ready: nil, wantStatus: http.StatusServiceUnavailable},
		{name: "failed readiness", method: http.MethodGet, path: "/healthz", ready: func(context.Context) error { return errors.New("database unavailable") }, wantStatus: http.StatusServiceUnavailable},
		{name: "ready", method: http.MethodGet, path: "/healthz", ready: func(ctx context.Context) error {
			if _, ok := ctx.Deadline(); !ok {
				return errors.New("readiness context has no deadline")
			}
			return nil
		}, wantStatus: http.StatusNoContent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler := NewHandler(nil, testEdgeURI, 4096, tc.ready, func(tls.ConnectionState) error { return nil })
			response := serve(handler, trustedRequest(tc.method, tc.path, ""))
			if response.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d: %s", response.Code, tc.wantStatus, response.Body.String())
			}
			if tc.wantAllow != "" && response.Header().Get("Allow") != tc.wantAllow {
				t.Fatalf("Allow = %q, want %q", response.Header().Get("Allow"), tc.wantAllow)
			}
			if response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Fatal("security response headers were not set")
			}
		})
	}
}

func TestLoginValidationSuccessAndFailures(t *testing.T) {
	repo := &fakeRepository{user: passwordFixture(t)}
	h := newTestHandler(t, repo, service.Options{SessionTTL: time.Minute, HashConcurrency: 1, LoginLimit: 10, LoginWindow: time.Minute}, nil)

	request := trustedRequest(http.MethodPost, "/v1/login", loginBody("CLIENT-A", "correct horse battery"))
	request.Header.Set("Content-Type", "application/json; charset=utf-8")
	response := serve(h, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("successful login status = %d, want 204: %s", response.Code, response.Body.String())
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("login cookies = %d, want 1", len(cookies))
	}
	cookie := cookies[0]
	if cookie.Name != "session" || cookie.Value == "" || cookie.Path != "/" || !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || cookie.MaxAge < 1 {
		t.Fatalf("session cookie has unsafe attributes: %+v", cookie)
	}
	if repo.lastSubjectID != "subject-a" || len(repo.lastDigest) != 32 || repo.lastTTL != time.Minute || repo.lastRequestID != testRequestID || repo.lastSourceIP != testSourceIP {
		t.Fatalf("unexpected session creation input: subject=%q digest=%d ttl=%s request=%q source=%q", repo.lastSubjectID, len(repo.lastDigest), repo.lastTTL, repo.lastRequestID, repo.lastSourceIP)
	}
	invalidSourceIP := trustedRequest(http.MethodPost, "/v1/login", loginBody("client-a", "correct horse battery"))
	invalidSourceIP.Header.Set("Content-Type", "application/json")
	invalidSourceIP.Header.Set("X-Trusted-Client-IP", "not-an-ip")
	if got := serve(h, invalidSourceIP).Code; got != http.StatusNoContent {
		t.Fatalf("login with invalid trusted source IP status = %d, want 204", got)
	}
	if repo.lastSourceIP != "" {
		t.Fatalf("invalid trusted source IP was not discarded: %q", repo.lastSourceIP)
	}

	for _, tc := range []struct {
		name        string
		contentType string
		body        string
		wantStatus  int
	}{
		{name: "missing content type", body: loginBody("client-a", "correct horse battery"), wantStatus: http.StatusUnsupportedMediaType},
		{name: "wrong content type", contentType: "text/plain", body: loginBody("client-a", "correct horse battery"), wantStatus: http.StatusUnsupportedMediaType},
		{name: "malformed JSON", contentType: "application/json", body: `{"username":`, wantStatus: http.StatusBadRequest},
		{name: "duplicate JSON key", contentType: "application/json", body: `{"username":"client-a","username":"client-b","password":"x"}`, wantStatus: http.StatusBadRequest},
		{name: "empty credentials", contentType: "application/json", body: loginBody("", ""), wantStatus: http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := trustedRequest(http.MethodPost, "/v1/login", tc.body)
			req.Header.Set("Content-Type", tc.contentType)
			if got := serve(h, req).Code; got != tc.wantStatus {
				t.Fatalf("status = %d, want %d", got, tc.wantStatus)
			}
		})
	}

	limitedBody := loginBody("client-a", "correct horse battery")
	limitedHandler := NewHandler(h.service, testEdgeURI, 8, nil, func(tls.ConnectionState) error { return nil })
	limitedRequest := trustedRequest(http.MethodPost, "/v1/login", limitedBody)
	limitedRequest.Header.Set("Content-Type", "application/json")
	if got := serve(limitedHandler, limitedRequest).Code; got != http.StatusBadRequest {
		t.Fatalf("oversized body status = %d, want 400", got)
	}

	wrongPassword := trustedRequest(http.MethodPost, "/v1/login", loginBody("client-a", "wrong password"))
	wrongPassword.Header.Set("Content-Type", "application/json")
	if got := serve(h, wrongPassword).Code; got != http.StatusUnauthorized {
		t.Fatalf("invalid credentials status = %d, want 401", got)
	}

	repo.findErr = errors.New("database unavailable")
	databaseFailure := trustedRequest(http.MethodPost, "/v1/login", loginBody("client-a", "correct horse battery"))
	databaseFailure.Header.Set("Content-Type", "application/json")
	if got := serve(h, databaseFailure).Code; got != http.StatusServiceUnavailable {
		t.Fatalf("repository failure status = %d, want 503", got)
	}
	repo.findErr = nil
	repo.createErr = errors.New("database unavailable")
	createFailure := trustedRequest(http.MethodPost, "/v1/login", loginBody("client-a", "correct horse battery"))
	createFailure.Header.Set("Content-Type", "application/json")
	if got := serve(h, createFailure).Code; got != http.StatusServiceUnavailable {
		t.Fatalf("session creation failure status = %d, want 503", got)
	}
	repo.createErr = nil
	repo.recordErr = errors.New("audit unavailable")
	unknownUser := trustedRequest(http.MethodPost, "/v1/login", loginBody("missing-user", "wrong password"))
	unknownUser.Header.Set("Content-Type", "application/json")
	if got := serve(h, unknownUser).Code; got != http.StatusServiceUnavailable {
		t.Fatalf("login failure audit error status = %d, want 503", got)
	}
	if repo.recordFailureN == 0 {
		t.Fatal("failed login was not recorded")
	}

	limitedRepo := &fakeRepository{user: repo.user}
	limitedHandler = newTestHandler(t, limitedRepo, service.Options{LoginLimit: 1, LoginWindow: time.Hour}, nil)
	for i, want := range []int{http.StatusUnauthorized, http.StatusTooManyRequests} {
		req := trustedRequest(http.MethodPost, "/v1/login", loginBody("client-a", "wrong password"))
		req.Header.Set("Content-Type", "application/json")
		got := serve(limitedHandler, req)
		if got.Code != want {
			t.Fatalf("rate-limit request %d status = %d, want %d", i+1, got.Code, want)
		}
		if i == 1 && got.Header().Get("Retry-After") != "60" {
			t.Fatalf("Retry-After = %q, want 60", got.Header().Get("Retry-After"))
		}
	}
}

func TestLoginRotatesPreexistingSessionCookie(t *testing.T) {
	repo := &fakeRepository{user: passwordFixture(t)}
	h := newTestHandler(t, repo, service.Options{SessionTTL: time.Minute, HashConcurrency: 1, LoginLimit: 10, LoginWindow: time.Minute}, nil)
	oldToken, err := secureid.NewOpaqueToken()
	if err != nil {
		t.Fatal(err)
	}
	request := trustedRequest(http.MethodPost, "/v1/login", loginBody("client-a", "correct horse battery"))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(&http.Cookie{Name: "session", Value: oldToken, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	response := serve(h, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("login with a preexisting cookie status=%d, want 204", response.Code)
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "session" || cookies[0].Value == "" || cookies[0].Value == oldToken {
		t.Fatalf("login did not replace the preexisting session token: %+v", cookies)
	}
	newDigest, err := secureid.DigestOpaqueToken(cookies[0].Value)
	if err != nil {
		t.Fatalf("new session cookie is not a valid opaque token: %v", err)
	}
	oldDigest, err := secureid.DigestOpaqueToken(oldToken)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(newDigest, repo.lastDigest) || bytes.Equal(oldDigest, repo.lastDigest) || repo.lastSubjectID != "subject-a" {
		t.Fatal("login must persist the digest of a fresh token bound to the authenticated subject")
	}
}

func TestLogoutRevocationAndCookieClearing(t *testing.T) {
	repo := &fakeRepository{}
	h := newTestHandler(t, repo, service.Options{}, nil)

	noCookie := serve(h, trustedRequest(http.MethodPost, "/v1/logout", ""))
	if noCookie.Code != http.StatusNoContent {
		t.Fatalf("logout without cookie status = %d, want 204", noCookie.Code)
	}
	if len(repo.lastDigest) != 0 {
		t.Fatalf("logout without cookie passed digest length %d, want 0", len(repo.lastDigest))
	}
	cleared := noCookie.Result().Cookies()
	if len(cleared) != 1 || cleared[0].Name != "session" || cleared[0].Value != "" || cleared[0].MaxAge != -1 || !cleared[0].Secure || !cleared[0].HttpOnly || cleared[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("logout did not clear cookie safely: %+v", cleared)
	}

	token, err := secureid.NewOpaqueToken()
	if err != nil {
		t.Fatal(err)
	}
	withCookieRequest := trustedRequest(http.MethodPost, "/v1/logout", "")
	withCookieRequest.AddCookie(&http.Cookie{Name: "session", Value: token, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	if got := serve(h, withCookieRequest).Code; got != http.StatusNoContent {
		t.Fatalf("logout with cookie status = %d, want 204", got)
	}
	if len(repo.lastDigest) != 32 {
		t.Fatalf("valid logout token digest length = %d, want 32", len(repo.lastDigest))
	}

	duplicateCookies := trustedRequest(http.MethodPost, "/v1/logout", "")
	duplicateCookies.AddCookie(&http.Cookie{Name: "session", Value: token, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	duplicateCookies.AddCookie(&http.Cookie{Name: "session", Value: token, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	if got := serve(h, duplicateCookies).Code; got != http.StatusNoContent {
		t.Fatalf("logout with duplicate cookies status = %d, want 204", got)
	}
	if len(repo.lastDigest) != 0 {
		t.Fatalf("duplicate session cookies were accepted, digest length %d", len(repo.lastDigest))
	}

	invalidToken := trustedRequest(http.MethodPost, "/v1/logout", "")
	invalidToken.AddCookie(&http.Cookie{Name: "session", Value: "not-a-valid-token", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	if got := serve(h, invalidToken).Code; got != http.StatusNoContent {
		t.Fatalf("logout with malformed token status = %d, want 204", got)
	}
	if len(repo.lastDigest) != 0 {
		t.Fatalf("malformed session token produced digest length %d", len(repo.lastDigest))
	}

	repo.revokeErr = errors.New("database unavailable")
	revokeFailure := serve(h, trustedRequest(http.MethodPost, "/v1/logout", ""))
	if revokeFailure.Code != http.StatusServiceUnavailable || len(revokeFailure.Result().Cookies()) != 0 {
		t.Fatalf("revocation failure must fail closed without clearing evidence: status=%d cookies=%v", revokeFailure.Code, revokeFailure.Result().Cookies())
	}
}
