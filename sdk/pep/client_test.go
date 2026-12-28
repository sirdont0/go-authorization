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
