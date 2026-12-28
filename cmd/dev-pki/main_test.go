package main

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/sirdont0/order-confirmation-authorization/internal/platform/tlsutil"
)

func TestLocalPKITrustReplacement(t *testing.T) {
	oldDir, newDir := t.TempDir(), t.TempDir()
	for _, dir := range []string{oldDir, newDir} {
		if err := generate(dir, false); err != nil {
			t.Fatal(err)
		}
	}
	p := filepath.Join
	server := func(dir string, private bool) *httptest.Server {
		t.Helper()
		var cfg *tls.Config
		var err error
		if private {
			cfg, err = tlsutil.ServerConfig(p(dir, "auth-server.crt"), p(dir, "auth-server.key"), p(dir, "ca.crt"))
		} else {
			cfg, err = tlsutil.PublicServerConfig(p(dir, "edge-server.crt"), p(dir, "edge-server.key"))
		}
		if err != nil {
			t.Fatal(err)
		}
		if !cfg.SessionTicketsDisabled || cfg.MinVersion != tls.VersionTLS13 {
			t.Fatal("server TLS policy weakened")
		}
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || r.TLS.DidResume {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		s.TLS = cfg
		s.StartTLS()
		t.Cleanup(s.Close)
		return s
	}
	clientConfig := func(dir, trustDir, name string) *tls.Config {
		t.Helper()
		cfg, err := tlsutil.ClientConfig(p(dir, "orders-client.crt"), p(dir, "orders-client.key"), p(trustDir, "ca.crt"), name)
		if err != nil {
			t.Fatal(err)
		}
		if !cfg.SessionTicketsDisabled || cfg.InsecureSkipVerify {
			t.Fatal("client TLS policy weakened")
		}
		return cfg
	}
	request := func(s *httptest.Server, cfg *tls.Config, want bool) {
		t.Helper()
		transport := &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true}
		defer transport.CloseIdleConnections()
		c := &http.Client{Transport: transport, Timeout: 3 * time.Second}
		response, err := c.Get(s.URL)
		if err != nil {
			if want {
				t.Fatal(err)
			}
			return
		}
		defer func() { _ = response.Body.Close() }()
		if !want || response.StatusCode != http.StatusNoContent {
			t.Fatalf("unexpected HTTP status: %d (want verified request: %t)", response.StatusCode, want)
		}
	}
	oldServer := server(oldDir, true)
	newServer := server(newDir, true)
	request(oldServer, clientConfig(oldDir, oldDir, "auth-service"), true)
	request(newServer, clientConfig(newDir, newDir, "auth-service"), true)
	request(newServer, clientConfig(oldDir, oldDir, "auth-service"), false)
	request(newServer, clientConfig(oldDir, newDir, "auth-service"), false)
	request(newServer, clientConfig(newDir, newDir, "wrong.invalid"), false)
	missing := clientConfig(newDir, newDir, "auth-service")
	missing.Certificates = nil
	request(newServer, missing, false)
	legacy := clientConfig(newDir, newDir, "auth-service")
	legacy.MinVersion, legacy.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	request(newServer, legacy, false)

	public := server(newDir, false)
	resuming := clientConfig(newDir, newDir, "localhost")
	// Simulate a client that supports resumption even though the server forbids it.
	resuming.Certificates = nil
	resuming.SessionTicketsDisabled = false
	resuming.ClientSessionCache = tls.NewLRUClientSessionCache(4)
	request(public, resuming, true)
	request(public, resuming, true)
}
