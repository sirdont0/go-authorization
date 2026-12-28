package pep

import (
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

	authzv1 "github.com/sirdont0/order-confirmation-authorization/gen/authz/v1"
	"github.com/sirdont0/order-confirmation-authorization/internal/orders/audit"
	"github.com/sirdont0/order-confirmation-authorization/internal/orders/repository"
	"github.com/sirdont0/order-confirmation-authorization/internal/platform/secureid"
	pepsdk "github.com/sirdont0/order-confirmation-authorization/sdk/pep"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type mockClient func(context.Context, *authzv1.CheckRequest, string) (*authzv1.CheckResponse, error)

func (m mockClient) Check(ctx context.Context, r *authzv1.CheckRequest, token string) (*authzv1.CheckResponse, error) {
	return m(ctx, r, token)
}

type mockSink func(context.Context, audit.Event) error

func (m mockSink) Write(ctx context.Context, e audit.Event) error { return m(ctx, e) }

type unhealthyMockSink struct{}

func (unhealthyMockSink) Write(context.Context, audit.Event) error { return nil }
func (unhealthyMockSink) Health() error                            { return errors.New("audit unavailable") }

func TestHealthFailsWhenAuditSinkIsUnhealthy(t *testing.T) {
	uri, _ := url.Parse("spiffe://demo.local/workload/demo-edge")
	cert := &x509.Certificate{URIs: []*url.URL{uri}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	h := NewHandler(nil, nil, unhealthyMockSink{}, uri.String(), func(tls.ConnectionState) error { return nil })
	r := httptest.NewRequest(http.MethodGet, "https://orders-service/healthz", nil)
	r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("unhealthy audit sink health status=%d, want 503", w.Code)
	}
}

func TestPEPRoutingAndRequestID(t *testing.T) {
	uri, _ := url.Parse("spiffe://demo.local/workload/demo-edge")
	cert := &x509.Certificate{URIs: []*url.URL{uri}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	h := NewHandler(nil, repository.NewMemory(), mockSink(func(context.Context, audit.Event) error { return nil }), uri.String(), func(tls.ConnectionState) error { return nil })
	newRequest := func(method, path string, trusted bool) *http.Request {
		r := httptest.NewRequest(method, "https://orders-service"+path, nil)
		if trusted {
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
		}
		return r
	}

	for _, tc := range []struct {
		name    string
		request *http.Request
		status  int
	}{
		{"untrusted peer", newRequest(http.MethodGet, "/healthz", false), http.StatusForbidden},
		{"unknown route", newRequest(http.MethodGet, "/missing", true), http.StatusNotFound},
		{"order method rejected", newRequest(http.MethodPost, "/v1/orders/order-a/confirmation", true), http.StatusMethodNotAllowed},
		{"health method rejected", newRequest(http.MethodPost, "/healthz", true), http.StatusMethodNotAllowed},
		{"health ready", newRequest(http.MethodGet, "/healthz", true), http.StatusNoContent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, tc.request)
			if w.Code != tc.status {
				t.Fatalf("status=%d want=%d body=%s", w.Code, tc.status, w.Body.String())
			}
			if w.Header().Get("X-Request-ID") == "" {
				t.Fatal("request ID was not returned")
			}
		})
	}

	validID := "request-id-00000001"
	for _, tc := range []struct {
		name, supplied string
		wantPreserved  bool
	}{
		{"valid ID preserved", validID, true},
		{"invalid ID replaced", "bad\r\nvalue", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRequest(http.MethodGet, "/healthz", true)
			r.Header.Set("X-Request-ID", tc.supplied)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			got := w.Header().Get("X-Request-ID")
			if tc.wantPreserved && got != tc.supplied {
				t.Fatalf("request ID=%q want preserved %q", got, tc.supplied)
			}
			if !tc.wantPreserved && (got == tc.supplied || !requestIDPattern.MatchString(got)) {
				t.Fatalf("invalid request ID was not replaced safely: %q", got)
			}
		})
	}
}

func TestPEPDecisionOutcomesAndAuditFailures(t *testing.T) {
	uri, _ := url.Parse("spiffe://demo.local/workload/demo-edge")
	cert := &x509.Certificate{URIs: []*url.URL{uri}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	token, err := secureid.NewOpaqueToken()
	if err != nil {
		t.Fatal(err)
	}
	unauthenticated := &authzv1.CheckResponse{Decision: authzv1.Decision_DECISION_UNAUTHENTICATED, DenyReason: authzv1.DenyReason_DENY_REASON_SESSION_INVALID}
	resourceDenied := &authzv1.CheckResponse{Decision: authzv1.Decision_DECISION_DENY, SubjectId: "subject-b", DenyReason: authzv1.DenyReason_DENY_REASON_RESOURCE_FORBIDDEN}
	policyDenied := &authzv1.CheckResponse{Decision: authzv1.Decision_DECISION_DENY, SubjectId: "subject-b", DenyReason: authzv1.DenyReason_DENY_REASON_POLICY_DENY}
	callerDenied := &authzv1.CheckResponse{Decision: authzv1.Decision_DECISION_DENY, SubjectId: "subject-a", DenyReason: authzv1.DenyReason_DENY_REASON_CALLER_SCOPE}
	invalidDeny := &authzv1.CheckResponse{Decision: authzv1.Decision_DECISION_DENY, SubjectId: "subject-a", DenyReason: authzv1.DenyReason_DENY_REASON_UNSPECIFIED}
	allowForeign := &authzv1.CheckResponse{Decision: authzv1.Decision_DECISION_ALLOW, SubjectId: "subject-b"}
	allowOwner := &authzv1.CheckResponse{Decision: authzv1.Decision_DECISION_ALLOW, SubjectId: "subject-a"}
	auditFailure := errors.New("synthetic audit failure")
	clientFailure := errors.New("synthetic PDP failure")

	for _, tc := range []struct {
		name          string
		response      *authzv1.CheckResponse
		clientErr     error
		auditErr      error
		wantStatus    int
		wantOutcome   string
		wantTechnical string
		wantSourceIP  string
	}{
		{"unauthenticated", unauthenticated, nil, nil, http.StatusUnauthorized, "unauthenticated", "session_invalid", "192.0.2.1"},
		{"unauthenticated audit failure", unauthenticated, nil, auditFailure, http.StatusServiceUnavailable, "unauthenticated", "session_invalid", ""},
		{"resource denied", resourceDenied, nil, nil, http.StatusNotFound, "denied", "resource_forbidden", ""},
		{"policy denied", policyDenied, nil, nil, http.StatusNotFound, "denied", "resource_forbidden", ""},
		{"caller scope denied", callerDenied, nil, nil, http.StatusServiceUnavailable, "unavailable", "caller_scope_rejected", ""},
		{"invalid deny reason", invalidDeny, nil, nil, http.StatusServiceUnavailable, "unavailable", "invalid_deny_reason", ""},
		{"deny audit failure", resourceDenied, nil, auditFailure, http.StatusServiceUnavailable, "denied", "resource_forbidden", ""},
		{"PDP unavailable", nil, clientFailure, nil, http.StatusServiceUnavailable, "unavailable", "pdp_unavailable", ""},
		{"PDP workload rejected", nil, status.Error(codes.Unauthenticated, "rejected"), nil, http.StatusServiceUnavailable, "unavailable", "pdp_workload_rejected", ""},
		{"invalid PDP response", nil, pepsdk.ErrInvalidResponse, nil, http.StatusServiceUnavailable, "unavailable", "invalid_pdp_response", ""},
		{"nil PDP response", nil, nil, nil, http.StatusServiceUnavailable, "unavailable", "invalid_pdp_response", ""},
		{"foreign subject final read", allowForeign, nil, nil, http.StatusNotFound, "denied", "resource_version_changed", ""},
		{"allow audit failure", allowOwner, nil, auditFailure, http.StatusServiceUnavailable, "allow", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var event audit.Event
			writes := 0
			client := mockClient(func(context.Context, *authzv1.CheckRequest, string) (*authzv1.CheckResponse, error) {
				return tc.response, tc.clientErr
			})
			sink := mockSink(func(_ context.Context, got audit.Event) error {
				event = got
				writes++
				return tc.auditErr
			})
			h := NewHandler(client, repository.NewMemory(), sink, uri.String(), func(tls.ConnectionState) error { return nil })
			r := httptest.NewRequest(http.MethodGet, "https://orders-service/v1/orders/order-a/confirmation", nil)
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
			r.Header.Set("X-Trusted-Client-IP", tc.wantSourceIP)
			r.AddCookie(&http.Cookie{Name: "session", Value: token, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.wantStatus {
				t.Fatalf("status=%d want=%d body=%s", w.Code, tc.wantStatus, w.Body.String())
			}
			if writes != 1 || event.Outcome != tc.wantOutcome || event.TechnicalCode != tc.wantTechnical {
				t.Fatalf("audit writes=%d event=%+v", writes, event)
			}
			if event.SourceIP != tc.wantSourceIP {
				t.Fatalf("source IP=%q want=%q", event.SourceIP, tc.wantSourceIP)
			}
			if tc.wantStatus != http.StatusOK && strings.Contains(w.Body.String(), "view_mode") {
				t.Fatal("protected DTO on failure")
			}
		})
	}
}

func TestTrustedSourceIPParsing(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"192.0.2.1", "192.0.2.1"},
		{"2001:db8::1", "2001:db8::1"},
		{"not-an-ip", ""},
		{"", ""},
	} {
		r := httptest.NewRequest(http.MethodGet, "https://orders-service/healthz", nil)
		r.Header.Set("X-Trusted-Client-IP", tc.input)
		if got := trustedSourceIP(r); got != tc.want {
			t.Fatalf("trustedSourceIP(%q)=%q want=%q", tc.input, got, tc.want)
		}
	}
}

func TestPEPEnforcement(t *testing.T) {
	uri, _ := url.Parse("spiffe://demo.local/workload/demo-edge")
	cert := &x509.Certificate{URIs: []*url.URL{uri}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	token, err := secureid.NewOpaqueToken()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, subject       string
		clientErr, auditErr error
		want                int
	}{
		{"owner", "subject-a", nil, nil, 200},
		{"final owner scoped read rejects foreign subject", "subject-b", nil, nil, 404},
		{"PDP unavailable", "", errors.New("unavailable"), nil, 503},
		{"invalid decision", "", pepsdk.ErrInvalidResponse, nil, 503},
		{"audit fails after allow", "subject-a", nil, errors.New("audit unavailable"), 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := mockClient(func(_ context.Context, _ *authzv1.CheckRequest, received string) (*authzv1.CheckResponse, error) {
				if received != token {
					t.Fatal("incorrect token forwarding")
				}
				if tc.clientErr != nil {
					return nil, tc.clientErr
				}
				return &authzv1.CheckResponse{Decision: authzv1.Decision_DECISION_ALLOW, SubjectId: tc.subject}, nil
			})
			sink := mockSink(func(_ context.Context, e audit.Event) error {
				if e.RequestID == "" || e.Stage != "pep_enforcement" {
					t.Fatal("missing audit correlation")
				}
				return tc.auditErr
			})
			h := NewHandler(client, repository.NewMemory(), sink, uri.String(), func(tls.ConnectionState) error { return nil })
			r := httptest.NewRequest(http.MethodGet, "https://orders-service/v1/orders/order-a/confirmation", nil)
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
			r.AddCookie(&http.Cookie{Name: "session", Value: token, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("status=%d want %d", w.Code, tc.want)
			}
			if tc.want != 200 && strings.Contains(w.Body.String(), "view_mode") {
				t.Fatal("protected DTO on failure")
			}
		})
	}
}

func TestInvalidPDPDecisionIsAuditedFailClosed(t *testing.T) {
	uri, _ := url.Parse("spiffe://demo.local/workload/demo-edge")
	cert := &x509.Certificate{URIs: []*url.URL{uri}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	token, err := secureid.NewOpaqueToken()
	if err != nil {
		t.Fatal(err)
	}
	var events []audit.Event
	client := mockClient(func(context.Context, *authzv1.CheckRequest, string) (*authzv1.CheckResponse, error) {
		return &authzv1.CheckResponse{Decision: authzv1.Decision(99), SubjectId: "untrusted-subject", DecisionId: "untrusted-decision"}, nil
	})
	sink := mockSink(func(_ context.Context, event audit.Event) error {
		events = append(events, event)
		return nil
	})
	h := NewHandler(client, repository.NewMemory(), sink, uri.String(), func(tls.ConnectionState) error { return nil })
	r := httptest.NewRequest(http.MethodGet, "https://orders-service/v1/orders/order-a/confirmation", nil)
	r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
	r.AddCookie(&http.Cookie{Name: "session", Value: token, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "view_mode") {
		t.Fatalf("invalid decision must fail closed: status=%d body=%s", w.Code, w.Body.String())
	}
	if len(events) != 1 {
		t.Fatalf("invalid decision must produce exactly one audit event, got %d", len(events))
	}
	event := events[0]
	if event.Outcome != "unavailable" || event.TechnicalCode != "invalid_pdp_decision" || event.RequestID == "" {
		t.Fatalf("unexpected invalid-decision audit event: %+v", event)
	}
	if event.DecisionID != "" || event.ActorSubjectID != "" {
		t.Fatalf("untrusted invalid response must not be used for attribution: %+v", event)
	}
}

func FuzzSessionCookie(f *testing.F) {
	token, err := secureid.NewOpaqueToken()
	if err != nil {
		f.Fatal(err)
	}
	f.Add("session=" + token)
	f.Add("session=" + token + "; session=" + token)
	f.Add("session=invalid")
	f.Add("")
	f.Fuzz(func(t *testing.T, header string) {
		if len(header) > 16384 {
			return
		}
		r := &http.Request{Header: http.Header{"Cookie": []string{header}}}
		got, ok := (&Handler{}).sessionCookie(r)
		if ok {
			count := 0
			for _, c := range r.Cookies() {
				if c.Name == "session" {
					count++
					if c.Value != got {
						t.Fatal("cookie binding mismatch")
					}
				}
			}
			if count != 1 {
				t.Fatal("ambiguous session accepted")
			}
			if _, err := secureid.DigestOpaqueToken(got); err != nil {
				t.Fatal("malformed session accepted")
			}
		} else if got != "" {
			t.Fatal("rejected cookie returned token")
		}
	})
}
