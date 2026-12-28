package edge

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/sirdont0/order-confirmation-authorization/internal/platform/secureid"
	"github.com/sirdont0/order-confirmation-authorization/internal/platform/timing"
)

var orderPathPattern = regexp.MustCompile(`^/v1/orders/[a-z0-9][a-z0-9-]{0,63}/confirmation$`)

type metadataKey struct{}

type requestMetadata struct {
	requestID string
	sourceIP  string
}

type Handler struct {
	authProxy    *httputil.ReverseProxy
	ordersProxy  *httputil.ReverseProxy
	publicOrigin string
	publicHost   string
	logger       *slog.Logger
}

func NewHandler(authTarget, ordersTarget *url.URL, authTransport, ordersTransport *http.Transport, publicOrigin string, logger *slog.Logger) (*Handler, error) {
	canonicalOrigin, publicHost, ok := canonicalHTTPSOrigin(publicOrigin)
	if !ok {
		return nil, errInvalidOrigin
	}
	if authTarget == nil || ordersTarget == nil || authTarget.Scheme != "https" || ordersTarget.Scheme != "https" || authTarget.Host == "" || ordersTarget.Host == "" || authTransport == nil || ordersTransport == nil {
		return nil, errors.New("HTTPS backend targets and transports are required")
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Handler{
		authProxy:    newProxy(authTarget, authTransport, "auth", logger),
		ordersProxy:  newProxy(ordersTarget, ordersTransport, "orders", logger),
		publicOrigin: canonicalOrigin,
		publicHost:   publicHost,
		logger:       logger,
	}, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	requestTiming := timing.Default.Start(timing.EdgeRequest)
	defer requestTiming.End()

	// This handler is served exclusively over HTTPS. Browser API responses
	// must not be embedded by another origin, including error responses.
	w.Header().Set("Strict-Transport-Security", "max-age=31536000")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	requestID, err := secureid.NewRequestID()
	if err != nil {
		h.writeError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "Request processing is temporarily unavailable.", "request-id-unavailable")
		return
	}
	w.Header().Set("X-Request-ID", requestID)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	requestHost, validHost := canonicalAuthority(r.Host)
	if !validHost || requestHost != h.publicHost {
		h.writeError(w, http.StatusBadRequest, "invalid_host", "The requested host is not configured.", requestID)
		return
	}

	var proxy *httputil.ReverseProxy
	switch r.URL.Path {
	case "/v1/login", "/v1/logout":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			h.writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Only POST is supported.", requestID)
			return
		}
		origins := r.Header.Values("Origin")
		if len(origins) != 1 || !matchesHTTPSOrigin(origins[0], h.publicOrigin) {
			h.writeError(w, http.StatusForbidden, "origin_rejected", "The request origin is not allowed.", requestID)
			return
		}
		proxy = h.authProxy
	default:
		if orderPathPattern.MatchString(r.URL.Path) {
			if r.Method != http.MethodGet {
				w.Header().Set("Allow", http.MethodGet)
				h.writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Only GET is supported.", requestID)
				return
			}
			proxy = h.ordersProxy
		} else {
			h.writeError(w, http.StatusNotFound, "not_found", "The requested endpoint does not exist.", requestID)
			return
		}
	}

	sanitizeHeaders(r.Header)
	meta := requestMetadata{requestID: requestID, sourceIP: remoteIP(r.RemoteAddr)}
	proxy.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), metadataKey{}, meta)))
}

func newProxy(target *url.URL, transport *http.Transport, backend string, logger *slog.Logger) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Rewrite: func(request *httputil.ProxyRequest) {
			meta, _ := request.In.Context().Value(metadataKey{}).(requestMetadata)
			sanitizeHeaders(request.Out.Header)
			request.SetURL(target)
			request.Out.Header.Set("X-Request-ID", meta.requestID)
			if meta.sourceIP != "" {
				request.Out.Header.Set("X-Trusted-Client-IP", meta.sourceIP)
			}
		},
		Transport: timedRoundTripper{next: transport},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, _ error) {
			meta, _ := r.Context().Value(metadataKey{}).(requestMetadata)
			logger.Warn("backend request failed", "backend", backend, "request_id", meta.requestID)
			writeError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "The service is temporarily unavailable.", meta.requestID)
		},
	}
}

type timedRoundTripper struct {
	next http.RoundTripper
}

func (t timedRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	span := timing.Default.Start(timing.EdgeBackendRoundTrip)
	defer span.End()
	return t.next.RoundTrip(request)
}

func sanitizeHeaders(header http.Header) {
	for name := range header {
		lower := strings.ToLower(name)
		if lower == "forwarded" || lower == "x-request-id" || lower == "x-trusted-client-ip" || lower == "x-real-ip" || lower == "authorization" || lower == "proxy-authorization" ||
			lower == "x-http-method-override" || lower == "x-method-override" || lower == "x-rewrite-url" ||
			lower == "client-ip" || lower == "x-client-ip" || lower == "true-client-ip" || lower == "cf-connecting-ip" || lower == "fastly-client-ip" ||
			lower == "x-cluster-client-ip" || lower == "x-envoy-external-address" || lower == "x-appengine-user-ip" ||
			lower == "remote-user" || lower == "remote-name" || lower == "remote-email" || lower == "remote-groups" ||
			lower == "x-remote-user" || lower == "x-remote-name" || lower == "x-remote-email" || lower == "x-remote-groups" ||
			lower == "x-authenticated-user" || lower == "x-authenticated-email" || lower == "x-authenticated-groups" || lower == "x-authenticated-userid" ||
			lower == "x-ssl-client-dn" || lower == "x-ssl-client-verify" || lower == "ssl-client-cert" || lower == "x-client-cert" || lower == "x-client-verify" ||
			strings.HasPrefix(lower, "x-forwarded-") || strings.HasPrefix(lower, "x-user-") || strings.HasPrefix(lower, "x-actor-") ||
			strings.HasPrefix(lower, "x-caller-") || strings.HasPrefix(lower, "x-principal-") || strings.HasPrefix(lower, "x-subject-") ||
			strings.HasPrefix(lower, "x-identity-") || strings.HasPrefix(lower, "x-auth-") || strings.HasPrefix(lower, "x-original-") ||
			strings.HasPrefix(lower, "x-remote-") || strings.HasPrefix(lower, "x-authenticated-") {
			header.Del(name)
		}
	}
}

func canonicalHTTPSOrigin(raw string) (string, string, bool) {
	parsed, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(parsed.Scheme, "https") || parsed.Opaque != "" || parsed.Host == "" || parsed.User != nil ||
		parsed.Path != "" || parsed.RawPath != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || parsed.RawFragment != "" ||
		strings.ContainsAny(raw, "?#") {
		return "", "", false
	}
	authority, ok := canonicalAuthority(parsed.Host)
	if !ok {
		return "", "", false
	}
	return "https://" + authority, authority, true
}

func matchesHTTPSOrigin(raw, expected string) bool {
	canonical, _, ok := canonicalHTTPSOrigin(raw)
	return ok && canonical == expected
}

func canonicalAuthority(raw string) (string, bool) {
	parsed, err := url.Parse("//" + raw)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawPath != "" || parsed.RawQuery != "" ||
		parsed.ForceQuery || parsed.Fragment != "" || parsed.Opaque != "" || strings.ContainsAny(raw, "/?#@") || strings.HasSuffix(parsed.Host, ":") {
		return "", false
	}
	host := strings.ToLower(parsed.Hostname())
	if host == "" || strings.Contains(host, "%") {
		return "", false
	}
	if net.ParseIP(host) == nil && !validDNSHost(host) {
		return "", false
	}
	port := parsed.Port()
	if port != "" {
		portNumber, err := strconv.Atoi(port)
		if err != nil || portNumber < 1 || portNumber > 65535 {
			return "", false
		}
		if portNumber == 443 {
			port = ""
		} else {
			port = strconv.Itoa(portNumber)
		}
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		host += ":" + port
	}
	return host, true
}

func validDNSHost(host string) bool {
	if len(host) > 253 {
		return false
	}
	name := strings.TrimSuffix(host, ".")
	if name == "" {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
				return false
			}
		}
	}
	return true
}

func remoteIP(remoteAddress string) string {
	host, _, err := net.SplitHostPort(remoteAddress)
	if err != nil {
		host = remoteAddress
	}
	parsed := net.ParseIP(host)
	if parsed == nil {
		return ""
	}
	return parsed.String()
}

func (h *Handler) writeError(w http.ResponseWriter, status int, code, message, requestID string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Code      string `json:"code"`
		Message   string `json:"message"`
		RequestID string `json:"request_id"`
	}{Code: code, Message: message, RequestID: requestID})
}

func writeError(w http.ResponseWriter, status int, code, message, requestID string) {
	w.Header().Set("X-Request-ID", requestID)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Code      string `json:"code"`
		Message   string `json:"message"`
		RequestID string `json:"request_id"`
	}{Code: code, Message: message, RequestID: requestID})
}

var errInvalidOrigin = errors.New("public origin must be an HTTPS origin")
