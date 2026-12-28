// Package pep implements the transport and decision validation for trusted
// resource-service PEPs. The resource service must still perform its final
// owner/version-scoped read and durably audit enforcement before releasing data.
package pep

import (
	"context"
	"errors"
	"regexp"
	"time"

	authzv1 "github.com/sirdont0/order-confirmation-authorization/gen/authz/v1"
	"github.com/sirdont0/order-confirmation-authorization/internal/platform/secureid"
	"github.com/sirdont0/order-confirmation-authorization/internal/platform/timing"
	"github.com/sirdont0/order-confirmation-authorization/internal/platform/tlsutil"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
)

var (
	ErrInvalidResponse = errors.New("PDP returned an invalid or unbound decision")
	ErrInvalidRequest  = errors.New("invalid authorization check request")
	idPattern          = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)
)

type Config struct {
	Target, ServerName, CertFile, KeyFile, CAFile string
	CallerID, PolicyVersion                       string
	Timeout                                       time.Duration
}

type Client struct {
	conn                    *grpc.ClientConn
	rpc                     authzv1.AuthorizationServiceClient
	callerID, policyVersion string
	timeout                 time.Duration
}

// New connects exclusively over mutually authenticated, verified TLS.
func New(cfg Config) (*Client, error) {
	if cfg.Target == "" || cfg.CallerID == "" || cfg.PolicyVersion == "" || cfg.Timeout <= 0 || cfg.Timeout > time.Second {
		return nil, errors.New("invalid PEP SDK configuration")
	}
	tlsConfig, err := tlsutil.ClientConfig(cfg.CertFile, cfg.KeyFile, cfg.CAFile, cfg.ServerName)
	if err != nil {
		return nil, err
	}
	conn, err := grpc.NewClient(cfg.Target,
		grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig)),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(64*1024), grpc.MaxCallSendMsgSize(64*1024)),
		grpc.WithDisableRetry(),
	)
	if err != nil {
		return nil, err
	}
	return &Client{conn: conn, rpc: authzv1.NewAuthorizationServiceClient(conn), callerID: cfg.CallerID, policyVersion: cfg.PolicyVersion, timeout: cfg.Timeout}, nil
}

func (c *Client) Close() error { return c.conn.Close() }

// NewRequestID generates a fresh correlation ID. Never reuse it for another Check.
func NewRequestID() (string, error) { return secureid.NewRequestID() }

// Check accepts authoritative resource facts, never facts supplied by the user.
// A nil response or non-nil error must never authorize access. An ALLOW is
// valid only for this call; it is not a transferable or cacheable capability.
func (c *Client) Check(ctx context.Context, request *authzv1.CheckRequest, token string) (*authzv1.CheckResponse, error) {
	if request == nil || !idPattern.MatchString(request.GetRequestId()) || request.GetResource() == nil || request.GetAction() != authzv1.Action_ACTION_READ_CONFIRMATION {
		return nil, ErrInvalidRequest
	}
	request = proto.CloneOf(request)
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	// Do not inherit outgoing session tokens or arbitrary forwarding metadata.
	md := metadata.MD{}
	if token != "" {
		if _, err := secureid.DigestOpaqueToken(token); err != nil {
			return nil, ErrInvalidRequest
		}
		md.Set("x-session-token", token)
	}
	ctx = metadata.NewOutgoingContext(ctx, md)
	grpcTiming := timing.Default.Start(timing.PEPGRPCCheck)
	response, err := c.rpc.Check(ctx, request, grpc.WaitForReady(false))
	grpcTiming.End()
	if err != nil {
		return nil, err
	}
	if !validResponse(request, response, c.callerID, c.policyVersion, time.Now()) || (token == "" && response.GetDecision() != authzv1.Decision_DECISION_UNAUTHENTICATED) {
		return nil, ErrInvalidResponse
	}
	return response, nil
}

func validResponse(request *authzv1.CheckRequest, response *authzv1.CheckResponse, callerID, policyVersion string, now time.Time) bool {
	if request == nil || request.GetResource() == nil || response == nil || !idPattern.MatchString(response.GetDecisionId()) || response.GetPolicyVersion() != policyVersion || response.GetEvaluatedAt() == nil || response.GetEvaluatedAt().CheckValid() != nil {
		return false
	}
	evaluatedAt := response.GetEvaluatedAt().AsTime()
	if evaluatedAt.After(now.Add(5*time.Second)) || now.Sub(evaluatedAt) > 5*time.Second {
		return false
	}
	binding, resource := response.GetBinding(), request.GetResource()
	if binding == nil || binding.GetRequestId() != request.GetRequestId() || binding.GetAction() != request.GetAction() || binding.GetNamespace() != resource.GetNamespace() || binding.GetResourceId() != resource.GetResourceId() || binding.GetOwnerSubjectId() != resource.GetOwnerSubjectId() || binding.GetTenantId() != resource.GetTenantId() || binding.GetResourceVersion() != resource.GetResourceVersion() || binding.GetCallerId() != callerID {
		return false
	}
	switch response.GetDecision() {
	case authzv1.Decision_DECISION_ALLOW:
		return resource.GetNamespace() != "" && resource.GetResourceId() != "" && resource.GetTenantId() != "" && resource.GetResourceVersion() > 0 && response.GetSubjectId() != "" && response.GetSubjectId() == resource.GetOwnerSubjectId() && response.GetDenyReason() == authzv1.DenyReason_DENY_REASON_UNSPECIFIED
	case authzv1.Decision_DECISION_DENY:
		return response.GetSubjectId() != "" && (response.GetDenyReason() == authzv1.DenyReason_DENY_REASON_CALLER_SCOPE || response.GetDenyReason() == authzv1.DenyReason_DENY_REASON_RESOURCE_FORBIDDEN || response.GetDenyReason() == authzv1.DenyReason_DENY_REASON_POLICY_DENY)
	case authzv1.Decision_DECISION_UNAUTHENTICATED:
		return response.GetSubjectId() == "" && (response.GetDenyReason() == authzv1.DenyReason_DENY_REASON_SESSION_INVALID || response.GetDenyReason() == authzv1.DenyReason_DENY_REASON_USER_INACTIVE)
	default:
		return false
	}
}
