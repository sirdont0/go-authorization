package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"mime"
	"net"
	"net/http"
	"regexp"
	"time"

	"github.com/sirdont0/order-confirmation-authorization/internal/auth/service"
	"github.com/sirdont0/order-confirmation-authorization/internal/platform/httpx"
	"github.com/sirdont0/order-confirmation-authorization/internal/platform/identity"
	"github.com/sirdont0/order-confirmation-authorization/internal/platform/secureid"
)

var requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)

type Handler struct {
	service         *service.Service
	expectedEdgeURI string
	maxBodyBytes    int64
	ready           func(context.Context) error
	verifyPeer      identity.PeerVerifier
}

func NewHandler(authService *service.Service, expectedEdgeURI string, maxBodyBytes int64, ready func(context.Context) error, verifyPeer identity.PeerVerifier) *Handler {
	if maxBodyBytes < 1 {
		maxBodyBytes = 4096
	}
	return &Handler{service: authService, expectedEdgeURI: expectedEdgeURI, maxBodyBytes: maxBodyBytes, ready: ready, verifyPeer: verifyPeer}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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

	switch r.URL.Path {
	case "/v1/login":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			h.writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Only POST is supported.", requestID)
			return
		}
		h.login(w, r, requestID)
	case "/v1/logout":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			h.writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Only POST is supported.", requestID)
			return
		}
		h.logout(w, r, requestID)
	case "/healthz":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			h.writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Only GET is supported.", requestID)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 500*time.Millisecond)
		defer cancel()
		if h.ready == nil || h.ready(ctx) != nil {
			h.writeError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "Authentication is temporarily unavailable.", requestID)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		h.writeError(w, http.StatusNotFound, "not_found", "The requested endpoint does not exist.", requestID)
	}
}

func (h *Handler) login(w http.ResponseWriter, r *http.Request, requestID string) {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		h.writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json.", requestID)
		return
	}
	var request struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := httpx.DecodeStrictJSON(r.Body, h.maxBodyBytes, &request); err != nil {
		h.writeError(w, http.StatusBadRequest, "invalid_request", "The request body is invalid.", requestID)
		return
	}
	if len(request.Username) == 0 || len(request.Username) > 64 || len(request.Password) == 0 || len(request.Password) > 1024 {
		h.writeError(w, http.StatusBadRequest, "invalid_request", "The request body is invalid.", requestID)
		return
	}

	token, expiresAt, err := h.service.Login(r.Context(), request.Username, []byte(request.Password), requestID, h.sourceIP(r))
	if err != nil {
		switch {
		case errors.Is(err, service.ErrInvalidCredentials):
			h.writeError(w, http.StatusUnauthorized, "invalid_credentials", "Invalid username or password.", requestID)
		case errors.Is(err, service.ErrRateLimited):
			w.Header().Set("Retry-After", "60")
			h.writeError(w, http.StatusTooManyRequests, "rate_limited", "Too many login attempts.", requestID)
		case errors.Is(err, service.ErrOverloaded):
			w.Header().Set("Retry-After", "1")
			h.writeError(w, http.StatusTooManyRequests, "temporarily_limited", "Authentication capacity is temporarily unavailable.", requestID)
		default:
			h.writeError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "Authentication is temporarily unavailable.", requestID)
		}
		return
	}

	maxAge := int(time.Until(expiresAt).Seconds())
	if maxAge < 1 {
		maxAge = 1
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "session",
		Value:    token,
		Path:     "/",
		Expires:  expiresAt,
		MaxAge:   maxAge,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) logout(w http.ResponseWriter, r *http.Request, requestID string) {
	token := ""
	var sessionCookies int
	for _, cookie := range r.Cookies() {
		if cookie.Name == "session" {
			sessionCookies++
			token = cookie.Value
		}
	}
	if sessionCookies != 1 {
		token = ""
	}
	if err := h.service.Logout(r.Context(), token, requestID, h.sourceIP(r)); err != nil {
		h.writeError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "Session revocation is temporarily unavailable.", requestID)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "session",
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(1, 0).UTC(),
		MaxAge:   -1,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	w.WriteHeader(http.StatusNoContent)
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

func (h *Handler) sourceIP(r *http.Request) string {
	value := net.ParseIP(r.Header.Get("X-Trusted-Client-IP"))
	if value == nil {
		return ""
	}
	return value.String()
}

func (h *Handler) writeError(w http.ResponseWriter, status int, code, message, requestID string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Code      string `json:"code"`
		Message   string `json:"message"`
		RequestID string `json:"request_id"`
	}{Code: code, Message: message, RequestID: requestID})
}
