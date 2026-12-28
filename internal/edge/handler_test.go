package edge

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestPublicBoundary(t *testing.T) {
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, name := range []string{
			"X-User-ID", "X-Actor-ID", "X-Caller-ID", "X-Principal-ID", "X-Subject-ID", "X-Identity-ID", "X-Auth-User",
			"X-Remote-User", "Remote-User", "X-Authenticated-User", "X-Authenticated-Groups", "Authorization", "Proxy-Authorization",
			"Client-IP", "X-Client-IP", "True-Client-IP", "CF-Connecting-IP", "Fastly-Client-IP", "X-Cluster-Client-IP",
			"X-Envoy-External-Address", "X-SSL-Client-DN", "X-SSL-Client-Verify", "X-Client-Cert",
		} {
			if r.Header.Get(name) != "" {
				t.Errorf("edge forwarded untrusted header %q", name)
			}
		}
		if r.Header.Get("X-Trusted-Client-IP") != "127.0.0.1" || r.Header.Get("X-Request-ID") == "untrusted" || r.Header.Get("X-Request-ID") == "" {
			t.Error("edge forwarded untrusted identity or omitted correlation")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer backend.Close()
	target, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	transport := backend.Client().Transport.(*http.Transport)
	h, err := NewHandler(target, target, transport, transport, "https://localhost:8443", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, path, host, origin string
		status                     int
	}{
		{"GET", "/v1/orders/order-a/confirmation", "localhost:8443", "", 204},
		{"POST", "/v1/logout", "localhost:8443", "https://localhost:8443", 204},
		{"POST", "/v1/login", "localhost:8443", "https://other.invalid", 403},
		{"GET", "/v1/login", "localhost:8443", "", 405},
		{"POST", "/v1/orders/order-a/confirmation", "localhost:8443", "", 405},
		{"GET", "/healthz", "localhost:8443", "", 404},
		{"GET", "/v1/orders/order-a/confirmation", "other.invalid", "", 400},
	} {
		t.Run(tc.method+tc.path+tc.host+tc.origin, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, "https://"+tc.host+tc.path, nil)
			r.RemoteAddr = "127.0.0.1:12345"
			r.Header.Set("Origin", tc.origin)
			r.Header.Set("X-User-ID", "forged")
			r.Header.Set("Authorization", "forged")
			r.Header.Set("X-Trusted-Client-IP", "203.0.113.1")
			r.Header.Set("X-Request-ID", "untrusted")
			for _, name := range []string{
				"X-Actor-ID", "X-Caller-ID", "X-Principal-ID", "X-Subject-ID", "X-Identity-ID", "X-Auth-User", "X-Remote-User", "Remote-User",
				"X-Authenticated-User", "X-Authenticated-Groups", "Proxy-Authorization", "Client-IP", "X-Client-IP", "True-Client-IP",
				"CF-Connecting-IP", "Fastly-Client-IP", "X-Cluster-Client-IP", "X-Envoy-External-Address", "X-SSL-Client-DN",
				"X-SSL-Client-Verify", "X-Client-Cert",
			} {
				r.Header.Set(name, "forged")
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Fatalf("status=%d want %d", w.Code, tc.status)
			}
			if w.Header().Get("Strict-Transport-Security") != "max-age=31536000" || w.Header().Get("Cross-Origin-Resource-Policy") != "same-origin" {
				t.Fatal("browser response protection missing")
			}
		})
	}
}

func TestNewHandlerRequiresHTTPSOriginOnly(t *testing.T) {
	backend := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer backend.Close()
	target, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	transport := backend.Client().Transport.(*http.Transport)
	for _, origin := range []string{
		"", "http://localhost:8443", "https://localhost:8443/", "https://localhost:8443/path",
		"https://user@localhost:8443", "https://localhost:8443?query=1", "https://localhost:8443#fragment",
		"https://localhost:abc", "https://localhost:0", "https://localhost:65536", "https://bad_host:8443", "https://localhost:8443,https://evil.invalid",
	} {
		t.Run(origin, func(t *testing.T) {
			if _, err := NewHandler(target, target, transport, transport, origin, nil); err == nil {
				t.Fatalf("NewHandler accepted non-origin configuration %q", origin)
			}
		})
	}
}

func TestOriginAndHostCanonicalization(t *testing.T) {
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer backend.Close()
	target, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	transport := backend.Client().Transport.(*http.Transport)
	h, err := NewHandler(target, target, transport, transport, "HTTPS://LOCALHOST:443", nil)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "https://localhost/v1/logout", nil)
	r.Host = "LOCALHOST:443"
	r.RemoteAddr = "127.0.0.1:12345"
	r.Header.Set("Origin", "https://localhost")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusNoContent {
		t.Fatalf("canonical same-origin request status=%d, want %d", w.Code, http.StatusNoContent)
	}
}

func TestLoginRejectsAmbiguousOrigin(t *testing.T) {
	backend := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("ambiguous-origin request reached backend")
	}))
	defer backend.Close()
	target, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	transport := backend.Client().Transport.(*http.Transport)
	h, err := NewHandler(target, target, transport, transport, "https://localhost:8443", nil)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "https://localhost:8443/v1/login", nil)
	r.RemoteAddr = "127.0.0.1:12345"
	r.Header.Add("Origin", "https://localhost:8443")
	r.Header.Add("Origin", "https://evil.invalid")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("ambiguous Origin status=%d, want %d", w.Code, http.StatusForbidden)
	}
}

func TestNewHandlerRejectsInvalidBackendConfiguration(t *testing.T) {
	backend := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer backend.Close()
	target, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	insecureTarget, err := url.Parse("http://localhost:8444")
	if err != nil {
		t.Fatal(err)
	}
	transport := backend.Client().Transport.(*http.Transport)
	for _, tc := range []struct {
		name            string
		authTarget      *url.URL
		ordersTarget    *url.URL
		authTransport   *http.Transport
		ordersTransport *http.Transport
	}{
		{name: "nil auth target", ordersTarget: target, authTransport: transport, ordersTransport: transport},
		{name: "nil orders target", authTarget: target, authTransport: transport, ordersTransport: transport},
		{name: "insecure auth target", authTarget: insecureTarget, ordersTarget: target, authTransport: transport, ordersTransport: transport},
		{name: "insecure orders target", authTarget: target, ordersTarget: insecureTarget, authTransport: transport, ordersTransport: transport},
		{name: "nil auth transport", authTarget: target, ordersTarget: target, ordersTransport: transport},
		{name: "nil orders transport", authTarget: target, ordersTarget: target, authTransport: transport},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewHandler(tc.authTarget, tc.ordersTarget, tc.authTransport, tc.ordersTransport, "https://localhost:8443", nil); err == nil {
				t.Fatal("NewHandler accepted invalid backend configuration")
			}
		})
	}
}

func TestBackendFailureReturnsUnavailable(t *testing.T) {
	backend := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	target, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	transport := backend.Client().Transport.(*http.Transport)
	backend.Close()
	h, err := NewHandler(target, target, transport, transport, "https://localhost:8443", nil)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "https://localhost:8443/v1/orders/order-a/confirmation", nil)
	r.RemoteAddr = "127.0.0.1:12345"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("backend failure status=%d, want %d", w.Code, http.StatusServiceUnavailable)
	}
	if w.Header().Get("X-Request-ID") == "" || !strings.Contains(w.Body.String(), "temporarily_unavailable") {
		t.Fatalf("backend failure response missing safe error or correlation: headers=%v body=%s", w.Header(), w.Body.String())
	}
}

func TestRemoteIP(t *testing.T) {
	for _, tc := range []struct {
		address string
		want    string
	}{
		{address: "127.0.0.1:8443", want: "127.0.0.1"},
		{address: "[2001:db8::1]:8443", want: "2001:db8::1"},
		{address: "2001:db8::1", want: "2001:db8::1"},
		{address: "localhost:8443", want: ""},
		{address: "not-an-address", want: ""},
	} {
		t.Run(tc.address, func(t *testing.T) {
			if got := remoteIP(tc.address); got != tc.want {
				t.Fatalf("remoteIP(%q)=%q, want %q", tc.address, got, tc.want)
			}
		})
	}
}

func TestValidDNSHost(t *testing.T) {
	for _, host := range []string{"localhost", "example.com", "a-b.example", "xn--bcher-kva.example", "example.com."} {
		if !validDNSHost(host) {
			t.Errorf("validDNSHost(%q)=false", host)
		}
	}
	for _, host := range []string{"", ".", "bad_host", "-bad.example", "bad-.example", "a..b", "example..", strings.Repeat("a", 64) + ".example"} {
		if validDNSHost(host) {
			t.Errorf("validDNSHost(%q)=true", host)
		}
	}
}

func FuzzCanonicalHTTPSOrigin(f *testing.F) {
	for _, seed := range []string{
		"https://localhost:8443", "HTTPS://LOCALHOST:443", "https://[::1]:8443", "https://example.com.",
		"http://localhost", "null", "https://user@localhost", "https://bad_host", "https://localhost/path",
		"https://localhost?query=1", "https://localhost#fragment", "https://localhost:65536", "https://localhost,https://evil.invalid",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		origin, authority, ok := canonicalHTTPSOrigin(raw)
		if !ok {
			return
		}
		if origin != "https://"+authority {
			t.Fatalf("canonical origin %q does not match authority %q", origin, authority)
		}
		again, againAuthority, ok := canonicalHTTPSOrigin(origin)
		if !ok || again != origin || againAuthority != authority {
			t.Fatalf("canonicalization is not idempotent: first=(%q,%q), second=(%q,%q,%t)", origin, authority, again, againAuthority, ok)
		}
	})
}

func FuzzOrderRoute(f *testing.F) {
	for _, seed := range []string{"/v1/orders/order-a/confirmation", "/v1/orders/../confirmation", "/v1/orders/-a/confirmation", "/v1/orders/a/confirmation/", "/v1/orders/A/confirmation"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, path string) {
		parts := strings.Split(path, "/")
		want := len(parts) == 5 && parts[0] == "" && parts[1] == "v1" && parts[2] == "orders" && parts[4] == "confirmation"
		if want {
			id := parts[3]
			want = len(id) > 0 && len(id) <= 64
			for i, c := range []byte(id) {
				valid := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || (i > 0 && c == '-')
				if !valid {
					want = false
				}
			}
		}
		if orderPathPattern.MatchString(path) != want {
			t.Fatal("route recognition differs from canonical API path")
		}
	})
}
