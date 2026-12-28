package pep

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"regexp"
	"time"

	authzv1 "github.com/sirdont0/order-confirmation-authorization/gen/authz/v1"
	"github.com/sirdont0/order-confirmation-authorization/internal/orders/audit"
	"github.com/sirdont0/order-confirmation-authorization/internal/orders/repository"
	"github.com/sirdont0/order-confirmation-authorization/internal/platform/identity"
	"github.com/sirdont0/order-confirmation-authorization/internal/platform/secureid"
	"github.com/sirdont0/order-confirmation-authorization/internal/platform/timing"
	pepsdk "github.com/sirdont0/order-confirmation-authorization/sdk/pep"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var (
	orderPathPattern = regexp.MustCompile(`^/v1/orders/([a-z0-9][a-z0-9-]{0,63})/confirmation$`)
	requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)
)

type DecisionClient interface {
	Check(context.Context, *authzv1.CheckRequest, string) (*authzv1.CheckResponse, error)
}

type Handler struct {
	client          DecisionClient
	repository      *repository.Memory
	audit           audit.Sink
	expectedEdgeURI string
	verifyPeer      identity.PeerVerifier
}

func NewHandler(client DecisionClient, orders *repository.Memory, sink audit.Sink, expectedEdgeURI string, verifyPeer identity.PeerVerifier) *Handler {
	return &Handler{client: client, repository: orders, audit: sink, expectedEdgeURI: expectedEdgeURI, verifyPeer: verifyPeer}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	requestTiming := timing.Default.Start(timing.PEPRequest)
	defer requestTiming.End()

	requestID, err := h.requestID(r)
	if err != nil {
		h.writeError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "Request processing is temporarily unavailable.", "request-id-unavailable")
		return
	}
	w.Header().Set("X-Request-ID", requestID)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")

	if !h.isTrustedEdge(r) {
		h.writeError(w, http.StatusForbidden, "workload_identity_rejected", "Request is not from an authorized edge.", requestID)
		return
	}
	if r.URL.Path == "/healthz" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			h.writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Only GET is supported.", requestID)
			return
		}
		if health, ok := h.audit.(interface{ Health() error }); ok && health.Health() != nil {
			h.writeError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "Access audit is temporarily unavailable.", requestID)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}

	match := orderPathPattern.FindStringSubmatch(r.URL.Path)
	if len(match) != 2 {
		h.writeError(w, http.StatusNotFound, "not_found", "The requested resource does not exist.", requestID)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		h.writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Only GET is supported.", requestID)
		return
	}
	h.getConfirmation(w, r, match[1], requestID)
}

func (h *Handler) getConfirmation(w http.ResponseWriter, r *http.Request, orderID, requestID string) {
	metadataValue, exists := h.repository.LookupMetadata(orderID)
	if !exists {
		metadataValue = repository.Metadata{Namespace: "demo.orders", ResourceID: orderID}
	}

	request := &authzv1.CheckRequest{
		RequestId: requestID,
		Action:    authzv1.Action_ACTION_READ_CONFIRMATION,
		Resource: &authzv1.ResourceContext{
			Namespace:       metadataValue.Namespace,
			ResourceId:      metadataValue.ResourceID,
			OwnerSubjectId:  metadataValue.OwnerSubjectID,
			TenantId:        metadataValue.TenantID,
			ResourceVersion: metadataValue.Version,
		},
	}
	token, _ := h.sessionCookie(r)
	response, err := h.client.Check(r.Context(), request, token)
	if err != nil {
		code := "pdp_unavailable"
		if errors.Is(err, pepsdk.ErrInvalidResponse) || errors.Is(err, pepsdk.ErrInvalidRequest) {
			code = "invalid_pdp_response"
		} else if status.Code(err) == codes.Unauthenticated || status.Code(err) == codes.PermissionDenied {
			code = "pdp_workload_rejected"
		}
		if auditErr := h.writeAudit(r, requestID, nil, metadataValue, "unavailable", code); auditErr != nil {
			h.writeError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "Authorization is temporarily unavailable.", requestID)
			return
		}
		h.writeError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "Authorization is temporarily unavailable.", requestID)
		return
	}
	if response == nil {
		if err := h.writeAudit(r, requestID, nil, metadataValue, "unavailable", "invalid_pdp_response"); err != nil {
			h.writeError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "Authorization is temporarily unavailable.", requestID)
			return
		}
		h.writeError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "Authorization is temporarily unavailable.", requestID)
		return
	}

	switch response.GetDecision() {
	case authzv1.Decision_DECISION_UNAUTHENTICATED:
		if err := h.writeAudit(r, requestID, response, metadataValue, "unauthenticated", "session_invalid"); err != nil {
			h.writeError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "Access audit is temporarily unavailable.", requestID)
			return
		}
		h.writeError(w, http.StatusUnauthorized, "unauthenticated", "A valid session is required.", requestID)
	case authzv1.Decision_DECISION_DENY:
		outcome, technicalCode, httpStatus := "denied", "resource_forbidden", http.StatusNotFound
		switch response.GetDenyReason() {
		case authzv1.DenyReason_DENY_REASON_RESOURCE_FORBIDDEN, authzv1.DenyReason_DENY_REASON_POLICY_DENY:
		case authzv1.DenyReason_DENY_REASON_CALLER_SCOPE:
			outcome, technicalCode, httpStatus = "unavailable", "caller_scope_rejected", http.StatusServiceUnavailable
		default:
			outcome, technicalCode, httpStatus = "unavailable", "invalid_deny_reason", http.StatusServiceUnavailable
		}
		if err := h.writeAudit(r, requestID, response, metadataValue, outcome, technicalCode); err != nil {
			h.writeError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "Access audit is temporarily unavailable.", requestID)
			return
		}
		if httpStatus == http.StatusNotFound {
			h.writeError(w, http.StatusNotFound, "not_found", "The requested resource does not exist.", requestID)
		} else {
			h.writeError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "Authorization is temporarily unavailable.", requestID)
		}
	case authzv1.Decision_DECISION_ALLOW:
		view, found := h.repository.ReadConfirmation(orderID, response.GetSubjectId(), metadataValue.Version)
		if !found {
			if err := h.writeAudit(r, requestID, response, metadataValue, "denied", "resource_version_changed"); err != nil {
				h.writeError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "Access audit is temporarily unavailable.", requestID)
				return
			}
			h.writeError(w, http.StatusNotFound, "not_found", "The requested resource does not exist.", requestID)
			return
		}
		if err := h.writeAudit(r, requestID, response, metadataValue, "allow", ""); err != nil {
			h.writeError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "Access audit is temporarily unavailable.", requestID)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(view)
	default:
		if err := h.writeAudit(r, requestID, nil, metadataValue, "unavailable", "invalid_pdp_decision"); err != nil {
			h.writeError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "Access audit is temporarily unavailable.", requestID)
			return
		}
		h.writeError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "Authorization returned an invalid decision.", requestID)
	}
}

func (h *Handler) writeAudit(r *http.Request, requestID string, response *authzv1.CheckResponse, resource repository.Metadata, outcome, technicalCode string) error {
	sourceIP := trustedSourceIP(r)
	sourceProvenance := "edge_mtls_x_trusted_client_ip"
	if sourceIP == "" {
		sourceProvenance = "unknown"
	}
	event := audit.Event{
		RequestID:          requestID,
		Service:            "demo-orders-service",
		Stage:              "pep_enforcement",
		Outcome:            outcome,
		TechnicalCode:      technicalCode,
		CallerID:           "orders-pep",
		Action:             "read_confirmation",
		ResourceNamespace:  resource.Namespace,
		ResourceID:         resource.ResourceID,
		ResourceVersion:    resource.Version,
		SourceIP:           sourceIP,
		SourceIPProvenance: sourceProvenance,
		OccurredAt:         time.Now().UTC(),
	}
	if response != nil {
		event.DecisionID = response.GetDecisionId()
		event.ActorSubjectID = response.GetSubjectId()
	}
	return h.audit.Write(r.Context(), event)
}

func (h *Handler) sessionCookie(r *http.Request) (string, bool) {
	var token string
	count := 0
	for _, cookie := range r.Cookies() {
		if cookie.Name == "session" {
			count++
			token = cookie.Value
		}
	}
	if count != 1 || token == "" {
		return "", false
	}
	if _, err := secureid.DigestOpaqueToken(token); err != nil {
		return "", false
	}
	return token, true
}

func (h *Handler) isTrustedEdge(r *http.Request) bool {
	uri, err := identity.HTTPPeerURI(r.TLS, h.verifyPeer)
	return err == nil && uri == h.expectedEdgeURI
}

func (h *Handler) requestID(r *http.Request) (string, error) {
	value := r.Header.Get("X-Request-ID")
	if requestIDPattern.MatchString(value) {
		return value, nil
	}
	return secureid.NewRequestID()
}

func trustedSourceIP(r *http.Request) string {
	parsed := net.ParseIP(r.Header.Get("X-Trusted-Client-IP"))
	if parsed == nil {
		return ""
	}
	return parsed.String()
}

func (h *Handler) writeError(w http.ResponseWriter, httpStatus int, code, message, requestID string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(httpStatus)
	_ = json.NewEncoder(w).Encode(struct {
		Code      string `json:"code"`
		Message   string `json:"message"`
		RequestID string `json:"request_id"`
	}{Code: code, Message: message, RequestID: requestID})
}
