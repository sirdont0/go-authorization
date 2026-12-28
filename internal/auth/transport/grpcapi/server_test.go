package grpcapi

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math"
	"net/url"
	"testing"
	"time"

	authzv1 "github.com/sirdont0/order-confirmation-authorization/gen/authz/v1"
	"github.com/sirdont0/order-confirmation-authorization/internal/auth/domain"
	"github.com/sirdont0/order-confirmation-authorization/internal/auth/service"
	"github.com/sirdont0/order-confirmation-authorization/internal/platform/secureid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type checkRepository struct {
	domain.Repository
	input           domain.CheckInput
	calls           int
	outcome, reason string
	err             error
}

func (r *checkRepository) CheckAndAudit(_ context.Context, in domain.CheckInput) (domain.Decision, error) {
	r.input = in
	r.calls++
	return domain.Decision{
		RequestID: in.RequestID, DecisionID: in.DecisionID,
		CallerID: "orders-pep", SubjectID: "subject-a", Action: in.Action,
		Resource: in.Resource, Outcome: r.outcome, DenyReason: r.reason,
		PolicyVersion: "fixture-v1", EvaluatedAt: time.Now(),
	}, r.err
}

func requestFixture() *authzv1.CheckRequest {
	return &authzv1.CheckRequest{
		RequestId: "request-fixture-0001", Action: authzv1.Action_ACTION_READ_CONFIRMATION,
		Resource: &authzv1.ResourceContext{Namespace: "demo.orders", ResourceId: "order-a",
			OwnerSubjectId: "subject-a", TenantId: "tenant-a", ResourceVersion: 1},
	}
}

func verifiedContext() context.Context {
	now := time.Now()
	leaf := &x509.Certificate{Raw: []byte("test-peer"), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		URIs: []*url.URL{{Scheme: "spiffe", Host: "demo.local", Path: "/workload/orders-pep"}}}
	return peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}},
	}}})
}

func TestCheckValidationAndBinding(t *testing.T) {
	r := &checkRepository{outcome: "allow"}
	svc, err := service.New(r, service.Options{})
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(svc, func(tls.ConnectionState) error { return nil })
	ctx, cancel := context.WithTimeout(verifiedContext(), time.Minute)
	defer cancel()
	assertRejected := func(ctx context.Context, req *authzv1.CheckRequest, code codes.Code) {
		t.Helper()
		before := r.calls
		res, err := s.Check(ctx, req)
		if status.Code(err) != code || res != nil || before != r.calls {
			t.Fatalf("expected rejection before repository: code=%v calls=%d", status.Code(err), r.calls-before)
		}
	}
	assertRejected(verifiedContext(), requestFixture(), codes.InvalidArgument)
	anonymous, stop := context.WithTimeout(context.Background(), time.Minute)
	defer stop()
	assertRejected(anonymous, requestFixture(), codes.Unauthenticated)
	s.verifyPeer = func(tls.ConnectionState) error { return errors.New("revoked") }
	assertRejected(ctx, requestFixture(), codes.Unauthenticated)
	s.verifyPeer = nil
	assertRejected(ctx, requestFixture(), codes.Unauthenticated)
	s.verifyPeer = func(tls.ConnectionState) error { return nil }
	assertRejected(ctx, nil, codes.InvalidArgument)
	for _, change := range []func(*authzv1.CheckRequest){
		func(q *authzv1.CheckRequest) { q.Resource = nil },
		func(q *authzv1.CheckRequest) { q.RequestId = "short" },
		func(q *authzv1.CheckRequest) { q.Action = authzv1.Action(100) },
		func(q *authzv1.CheckRequest) { q.Resource.Namespace = "" },
		func(q *authzv1.CheckRequest) { q.Resource.ResourceId = "" },
		func(q *authzv1.CheckRequest) { q.Resource.OwnerSubjectId = "INVALID" },
		func(q *authzv1.CheckRequest) { q.Resource.TenantId = "INVALID" },
		func(q *authzv1.CheckRequest) { q.Resource.ResourceVersion = math.MaxUint64 },
	} {
		q := requestFixture()
		change(q)
		assertRejected(ctx, q, codes.InvalidArgument)
	}
	token, err := secureid.NewOpaqueToken()
	if err != nil {
		t.Fatal(err)
	}
	digest, err := secureid.DigestOpaqueToken(token)
	if err != nil {
		t.Fatal(err)
	}
	q := requestFixture()
	res, err := s.Check(metadata.NewIncomingContext(ctx, metadata.Pairs("x-session-token", token)), q)
	if err != nil || res.GetDecision() != authzv1.Decision_DECISION_ALLOW ||
		!bytes.Equal(r.input.TokenDigest, digest) || r.input.CallerURISAN != "spiffe://demo.local/workload/orders-pep" {
		t.Fatalf("valid check did not reach repository correctly: %v", err)
	}
	b := res.GetBinding()
	if b.GetRequestId() != q.RequestId || b.GetAction() != q.Action || b.GetNamespace() != q.Resource.Namespace ||
		b.GetResourceId() != q.Resource.ResourceId || b.GetOwnerSubjectId() != q.Resource.OwnerSubjectId ||
		b.GetTenantId() != q.Resource.TenantId || b.GetResourceVersion() != q.Resource.ResourceVersion ||
		b.GetCallerId() != "orders-pep" || res.GetDecisionId() != r.input.DecisionID || res.GetEvaluatedAt().CheckValid() != nil {
		t.Fatal("incomplete decision binding")
	}
	r.outcome, r.reason = "unauthenticated", "session_invalid"
	for _, values := range [][]string{nil, {"invalid"}, {token, token}} {
		res, err = s.Check(metadata.NewIncomingContext(ctx, metadata.MD{"x-session-token": values}), q)
		if err != nil || len(r.input.TokenDigest) != 0 || res.GetSubjectId() != "" ||
			res.GetDecision() != authzv1.Decision_DECISION_UNAUTHENTICATED {
			t.Fatal("ambiguous or invalid credentials did not become unauthenticated")
		}
	}
	for _, tc := range []struct {
		reason string
		want   authzv1.DenyReason
	}{
		{"caller_scope", authzv1.DenyReason_DENY_REASON_CALLER_SCOPE},
		{"resource_forbidden", authzv1.DenyReason_DENY_REASON_RESOURCE_FORBIDDEN},
		{"policy_deny", authzv1.DenyReason_DENY_REASON_POLICY_DENY},
	} {
		r.outcome, r.reason = "deny", tc.reason
		res, err = s.Check(ctx, q)
		if err != nil || res.GetDecision() != authzv1.Decision_DECISION_DENY || res.GetDenyReason() != tc.want {
			t.Fatal("denial mapping failed")
		}
	}
	r.err = errors.New("synthetic storage failure")
	if res, err = s.Check(ctx, q); res != nil || status.Code(err) != codes.Unavailable {
		t.Fatal("storage failure returned a decision")
	}
	r.err, r.outcome = nil, "invalid-internal-outcome"
	if res, err = s.Check(ctx, q); res != nil || status.Code(err) != codes.Internal {
		t.Fatal("invalid internal outcome returned a decision")
	}
}

func FuzzCheckRequest(f *testing.F) {
	seed, err := proto.Marshal(requestFixture())
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add([]byte{})
	r := &checkRepository{outcome: "unauthenticated", reason: "session_invalid"}
	svc, err := service.New(r, service.Options{})
	if err != nil {
		f.Fatal(err)
	}
	s := NewServer(svc, func(tls.ConnectionState) error { return nil })
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		q := new(authzv1.CheckRequest)
		if proto.Unmarshal(data, q) != nil {
			return
		}
		ctx, cancel := context.WithTimeout(verifiedContext(), time.Second)
		defer cancel()
		before := r.calls
		res, err := s.Check(ctx, q)
		if err != nil {
			if res != nil || r.calls != before || status.Code(err) != codes.InvalidArgument {
				t.Fatal("invalid request crossed validation boundary")
			}
			return
		}
		if r.calls != before+1 || len(r.input.TokenDigest) != 0 || res.GetDecision() != authzv1.Decision_DECISION_UNAUTHENTICATED ||
			res.GetSubjectId() != "" || res.GetBinding().GetRequestId() != q.GetRequestId() {
			t.Fatal("anonymous request produced an invalid or unbound decision")
		}
	})
}
