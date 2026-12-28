package pep

import (
	"context"
	"errors"
	"testing"
	"time"

	authzv1 "github.com/sirdont0/order-confirmation-authorization/gen/authz/v1"
	"github.com/sirdont0/order-confirmation-authorization/internal/platform/secureid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func sample(now time.Time) (*authzv1.CheckRequest, *authzv1.CheckResponse) {
	r := &authzv1.CheckRequest{
		RequestId: "request-id-00000001",
		Action:    authzv1.Action_ACTION_READ_CONFIRMATION,
		Resource:  &authzv1.ResourceContext{Namespace: "other.service", ResourceId: "resource-a", OwnerSubjectId: "subject-a", TenantId: "tenant-a", ResourceVersion: 2},
	}
	s := &authzv1.CheckResponse{
		Decision: authzv1.Decision_DECISION_ALLOW, DecisionId: "decision-id-00000001",
		SubjectId: "subject-a", PolicyVersion: "policy-v1", EvaluatedAt: timestamppb.New(now),
		Binding: &authzv1.DecisionBinding{RequestId: r.RequestId, Action: r.Action, Namespace: r.Resource.Namespace, ResourceId: r.Resource.ResourceId, OwnerSubjectId: r.Resource.OwnerSubjectId, TenantId: r.Resource.TenantId, ResourceVersion: r.Resource.ResourceVersion, CallerId: "other-pep"},
	}
	return r, s
}

func TestDecisionBinding(t *testing.T) {
	now := time.Now()
	req, good := sample(now)
	if !validResponse(req, good, "other-pep", "policy-v1", now) {
		t.Fatal("valid decision for an independent PEP rejected")
	}
	for _, tc := range []struct {
		name   string
		change func(*authzv1.CheckResponse)
	}{
		{"request replay", func(s *authzv1.CheckResponse) { s.Binding.RequestId = "request-id-00000002" }},
		{"action", func(s *authzv1.CheckResponse) { s.Binding.Action = 0 }},
		{"resource", func(s *authzv1.CheckResponse) { s.Binding.ResourceId = "resource-b" }},
		{"namespace", func(s *authzv1.CheckResponse) { s.Binding.Namespace = "demo.orders" }},
		{"owner", func(s *authzv1.CheckResponse) { s.Binding.OwnerSubjectId = "subject-b" }},
		{"tenant", func(s *authzv1.CheckResponse) { s.Binding.TenantId = "tenant-b" }},
		{"version", func(s *authzv1.CheckResponse) { s.Binding.ResourceVersion++ }},
		{"caller", func(s *authzv1.CheckResponse) { s.Binding.CallerId = "orders-pep" }},
		{"subject", func(s *authzv1.CheckResponse) { s.SubjectId = "subject-b" }},
		{"policy", func(s *authzv1.CheckResponse) { s.PolicyVersion = "old" }},
		{"missing binding", func(s *authzv1.CheckResponse) { s.Binding = nil }},
		{"missing timestamp", func(s *authzv1.CheckResponse) { s.EvaluatedAt = nil }},
		{"stale", func(s *authzv1.CheckResponse) { s.EvaluatedAt = timestamppb.New(now.Add(-6 * time.Second)) }},
		{"future", func(s *authzv1.CheckResponse) { s.EvaluatedAt = timestamppb.New(now.Add(6 * time.Second)) }},
		{"unknown decision", func(s *authzv1.CheckResponse) { s.Decision = 99 }},
		{"unknown deny reason", func(s *authzv1.CheckResponse) { s.Decision = authzv1.Decision_DECISION_DENY; s.DenyReason = 99 }},
		{"missing decision id", func(s *authzv1.CheckResponse) { s.DecisionId = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := proto.CloneOf(good)
			tc.change(bad)
			if validResponse(req, bad, "other-pep", "policy-v1", now) {
				t.Fatal("accepted invalid decision")
			}
		})
	}
}

func TestValidResponseAcceptsExplicitDenyAndUnauthenticatedDecisions(t *testing.T) {
	now := time.Now()
	req, allow := sample(now)
	deny := proto.CloneOf(allow)
	deny.Decision = authzv1.Decision_DECISION_DENY
	deny.DenyReason = authzv1.DenyReason_DENY_REASON_RESOURCE_FORBIDDEN
	if !validResponse(req, deny, "other-pep", "policy-v1", now) {
		t.Fatal("well-bound explicit DENY response was rejected")
	}
	unauthenticated := proto.CloneOf(allow)
	unauthenticated.Decision = authzv1.Decision_DECISION_UNAUTHENTICATED
	unauthenticated.SubjectId = ""
	unauthenticated.DenyReason = authzv1.DenyReason_DENY_REASON_SESSION_INVALID
	if !validResponse(req, unauthenticated, "other-pep", "policy-v1", now) {
		t.Fatal("well-bound unauthenticated response was rejected")
	}
	for name, invalid := range map[string]*authzv1.CheckResponse{
		"deny without subject": func() *authzv1.CheckResponse {
			v := proto.CloneOf(deny)
			v.SubjectId = ""
			return v
		}(),
		"unauthenticated with subject": func() *authzv1.CheckResponse {
			v := proto.CloneOf(unauthenticated)
			v.SubjectId = "subject-a"
			return v
		}(),
		"unauthenticated with policy deny reason": func() *authzv1.CheckResponse {
			v := proto.CloneOf(unauthenticated)
			v.DenyReason = authzv1.DenyReason_DENY_REASON_POLICY_DENY
			return v
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			if validResponse(req, invalid, "other-pep", "policy-v1", now) {
				t.Fatal("accepted invalid non-ALLOW decision")
			}
		})
	}
}

func TestNewRejectsInvalidConfigurationAndTLSInputs(t *testing.T) {
	valid := Config{
		Target: "127.0.0.1:1", ServerName: "localhost", CertFile: "missing-client.crt",
		KeyFile: "missing-client.key", CAFile: "missing-ca.crt", CallerID: "orders-pep",
		PolicyVersion: "policy-v1", Timeout: time.Second,
	}
	cases := []struct {
		name   string
		change func(*Config)
	}{
		{name: "missing target", change: func(c *Config) { c.Target = "" }},
		{name: "missing caller", change: func(c *Config) { c.CallerID = "" }},
		{name: "missing policy", change: func(c *Config) { c.PolicyVersion = "" }},
		{name: "zero timeout", change: func(c *Config) { c.Timeout = 0 }},
		{name: "timeout too long", change: func(c *Config) { c.Timeout = time.Second + time.Nanosecond }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := valid
			tc.change(&cfg)
			if client, err := New(cfg); err == nil {
				_ = client.Close()
				t.Fatal("New() accepted invalid configuration")
			}
		})
	}
	if client, err := New(valid); err == nil {
		_ = client.Close()
		t.Fatal("New() accepted missing TLS certificate material")
	}
}

func TestNewRequestIDProducesFreshCorrelationIDs(t *testing.T) {
	first, err := NewRequestID()
	if err != nil {
		t.Fatalf("NewRequestID() error=%v", err)
	}
	second, err := NewRequestID()
	if err != nil {
		t.Fatalf("NewRequestID() second error=%v", err)
	}
	if len(first) != 24 || len(second) != 24 || first == second {
		t.Fatalf("request IDs must be distinct 18-byte base64url values: %q %q", first, second)
	}
}

func TestCheckRejectsInvalidRequestsBeforeRPC(t *testing.T) {
	request, _ := sample(time.Now())
	client := &Client{callerID: "other-pep", policyVersion: "policy-v1", timeout: time.Second}
	cases := []struct {
		name string
		edit func() *authzv1.CheckRequest
	}{
		{name: "nil request", edit: func() *authzv1.CheckRequest { return nil }},
		{name: "invalid request ID", edit: func() *authzv1.CheckRequest {
			v := proto.CloneOf(request)
			v.RequestId = "bad"
			return v
		}},
		{name: "missing resource", edit: func() *authzv1.CheckRequest {
			v := proto.CloneOf(request)
			v.Resource = nil
			return v
		}},
		{name: "unsupported action", edit: func() *authzv1.CheckRequest {
			v := proto.CloneOf(request)
			v.Action = authzv1.Action_ACTION_UNSPECIFIED
			return v
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if response, err := client.Check(context.Background(), tc.edit(), ""); response != nil || !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("Check() response=%v error=%v, want ErrInvalidRequest", response, err)
			}
		})
	}
}

func FuzzDecisionBinding(f *testing.F) {
	now := time.Now()
	r, s := sample(now)
	f.Add(r.GetRequestId(), r.GetResource().GetResourceId(), s.GetSubjectId())
	f.Add("other-request", r.GetResource().GetResourceId(), s.GetSubjectId())
	f.Add(r.GetRequestId(), "foreign-resource", "foreign-owner")
	f.Fuzz(func(t *testing.T, requestID, resourceID, subjectID string) {
		r, s := sample(now)
		s.Binding.RequestId = requestID
		s.Binding.ResourceId = resourceID
		s.SubjectId = subjectID
		want := requestID == r.GetRequestId() && resourceID == r.GetResource().GetResourceId() && subjectID == r.GetResource().GetOwnerSubjectId()
		if validResponse(r, s, "other-pep", "policy-v1", now) != want {
			t.Fatal("decision binding mismatch")
		}
	})
}

type fakeRPC func(context.Context, *authzv1.CheckRequest) (*authzv1.CheckResponse, error)

func (f fakeRPC) Check(ctx context.Context, r *authzv1.CheckRequest, _ ...grpc.CallOption) (*authzv1.CheckResponse, error) {
	return f(ctx, r)
}

func TestCheckBoundsMetadataAndFailsClosed(t *testing.T) {
	req, good := sample(time.Now())
	token, err := secureid.NewOpaqueToken()
	if err != nil {
		t.Fatal(err)
	}
	c := &Client{callerID: "other-pep", policyVersion: "policy-v1", timeout: 50 * time.Millisecond}
	c.rpc = fakeRPC(func(ctx context.Context, _ *authzv1.CheckRequest) (*authzv1.CheckResponse, error) {
		md, _ := metadata.FromOutgoingContext(ctx)
		if len(md.Get("x-session-token")) != 1 || md.Get("x-session-token")[0] != token || len(md.Get("x-user-id")) != 0 {
			t.Fatal("inherited untrusted metadata")
		}
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > 50*time.Millisecond {
			t.Fatal("missing bounded deadline")
		}
		return good, nil
	})
	ctx := metadata.AppendToOutgoingContext(context.Background(), "x-session-token", "untrusted", "x-user-id", "subject-b")
	if _, err := c.Check(ctx, req, token); err != nil {
		t.Fatal(err)
	}
	c.rpc = fakeRPC(func(context.Context, *authzv1.CheckRequest) (*authzv1.CheckResponse, error) { return good, nil })
	if _, err := c.Check(ctx, req, ""); !errors.Is(err, ErrInvalidResponse) {
		t.Fatalf("anonymous ALLOW: %v", err)
	}
	unauthenticated := proto.CloneOf(good)
	unauthenticated.Decision = authzv1.Decision_DECISION_UNAUTHENTICATED
	unauthenticated.SubjectId = ""
	unauthenticated.DenyReason = authzv1.DenyReason_DENY_REASON_SESSION_INVALID
	c.rpc = fakeRPC(func(context.Context, *authzv1.CheckRequest) (*authzv1.CheckResponse, error) {
		return unauthenticated, nil
	})
	if response, err := c.Check(ctx, req, ""); err != nil || response.GetDecision() != authzv1.Decision_DECISION_UNAUTHENTICATED {
		t.Fatalf("anonymous unauthenticated decision response=%v error=%v", response, err)
	}
	if _, err := c.Check(ctx, req, "invalid"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("invalid token: %v", err)
	}
	c.rpc = fakeRPC(func(ctx context.Context, _ *authzv1.CheckRequest) (*authzv1.CheckResponse, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	if got, err := c.Check(context.Background(), req, token); got != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timeout response=%v error=%v", got, err)
	}
}
