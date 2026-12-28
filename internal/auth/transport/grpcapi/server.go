package grpcapi

import (
	"context"
	"math"
	"regexp"
	"time"

	authzv1 "github.com/sirdont0/order-confirmation-authorization/gen/authz/v1"
	"github.com/sirdont0/order-confirmation-authorization/internal/auth/domain"
	"github.com/sirdont0/order-confirmation-authorization/internal/auth/service"
	"github.com/sirdont0/order-confirmation-authorization/internal/platform/identity"
	"github.com/sirdont0/order-confirmation-authorization/internal/platform/secureid"
	"github.com/sirdont0/order-confirmation-authorization/internal/platform/timing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

var (
	requestIDPattern  = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)
	resourceIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	namePattern       = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
)

type Server struct {
	authzv1.UnimplementedAuthorizationServiceServer
	service    *service.Service
	verifyPeer identity.PeerVerifier
}

func NewServer(authService *service.Service, verifyPeer identity.PeerVerifier) *Server {
	return &Server{service: authService, verifyPeer: verifyPeer}
}

func (s *Server) Check(ctx context.Context, request *authzv1.CheckRequest) (*authzv1.CheckResponse, error) {
	requestTiming := timing.Default.Start(timing.PDPGRPCHandler)
	defer requestTiming.End()

	if _, ok := ctx.Deadline(); !ok {
		return nil, status.Error(codes.InvalidArgument, "a bounded RPC deadline is required")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	callerURI, err := identity.GRPCPeerURI(ctx, s.verifyPeer)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, "workload identity rejected")
	}
	if request == nil || request.Resource == nil || !requestIDPattern.MatchString(request.GetRequestId()) {
		return nil, status.Error(codes.InvalidArgument, "invalid authorization request")
	}
	if request.GetAction() != authzv1.Action_ACTION_READ_CONFIRMATION {
		return nil, status.Error(codes.InvalidArgument, "unsupported authorization action")
	}
	resource := request.GetResource()
	if !namePattern.MatchString(resource.GetNamespace()) || !resourceIDPattern.MatchString(resource.GetResourceId()) ||
		(resource.GetOwnerSubjectId() != "" && !resourceIDPattern.MatchString(resource.GetOwnerSubjectId())) ||
		(resource.GetTenantId() != "" && !namePattern.MatchString(resource.GetTenantId())) || resource.GetResourceVersion() > uint64(math.MaxInt64) {
		return nil, status.Error(codes.InvalidArgument, "invalid resource context")
	}

	var tokenDigest []byte
	if incoming, ok := metadata.FromIncomingContext(ctx); ok {
		values := incoming.Get("x-session-token")
		if len(values) == 1 {
			parsed, parseErr := secureid.DigestOpaqueToken(values[0])
			if parseErr == nil {
				tokenDigest = parsed
			}
		}
	}

	decisionID, err := secureid.NewDecisionID()
	if err != nil {
		return nil, status.Error(codes.Unavailable, "authorization decision unavailable")
	}
	decision, err := s.service.Check(ctx, domain.CheckInput{
		RequestID:    request.GetRequestId(),
		DecisionID:   decisionID,
		CallerURISAN: callerURI,
		Action:       "read_confirmation",
		TokenDigest:  tokenDigest,
		Resource: domain.ResourceContext{
			Namespace:      resource.GetNamespace(),
			ResourceID:     resource.GetResourceId(),
			OwnerSubjectID: resource.GetOwnerSubjectId(),
			TenantID:       resource.GetTenantId(),
			Version:        resource.GetResourceVersion(),
		},
	})
	if err != nil {
		return nil, status.Error(codes.Unavailable, "authorization decision unavailable")
	}

	response := &authzv1.CheckResponse{
		DecisionId:    decision.DecisionID,
		SubjectId:     decision.SubjectID,
		PolicyVersion: decision.PolicyVersion,
		Binding: &authzv1.DecisionBinding{
			RequestId:       decision.RequestID,
			Action:          request.GetAction(),
			Namespace:       decision.Resource.Namespace,
			ResourceId:      decision.Resource.ResourceID,
			OwnerSubjectId:  decision.Resource.OwnerSubjectID,
			TenantId:        decision.Resource.TenantID,
			ResourceVersion: decision.Resource.Version,
			CallerId:        decision.CallerID,
		},
		DenyReason:  mapDenyReason(decision.DenyReason),
		EvaluatedAt: timestamppb.New(decision.EvaluatedAt),
	}
	switch decision.Outcome {
	case "allow":
		response.Decision = authzv1.Decision_DECISION_ALLOW
	case "unauthenticated":
		response.Decision = authzv1.Decision_DECISION_UNAUTHENTICATED
		response.SubjectId = ""
	case "deny":
		response.Decision = authzv1.Decision_DECISION_DENY
	default:
		return nil, status.Error(codes.Internal, "invalid internal decision")
	}
	return response, nil
}

func mapDenyReason(reason string) authzv1.DenyReason {
	switch reason {
	case "invalid_request":
		return authzv1.DenyReason_DENY_REASON_INVALID_REQUEST
	case "session_invalid":
		return authzv1.DenyReason_DENY_REASON_SESSION_INVALID
	case "user_inactive":
		return authzv1.DenyReason_DENY_REASON_USER_INACTIVE
	case "caller_scope":
		return authzv1.DenyReason_DENY_REASON_CALLER_SCOPE
	case "resource_forbidden":
		return authzv1.DenyReason_DENY_REASON_RESOURCE_FORBIDDEN
	case "policy_deny":
		return authzv1.DenyReason_DENY_REASON_POLICY_DENY
	default:
		return authzv1.DenyReason_DENY_REASON_UNSPECIFIED
	}
}
