package dbconfig

import (
	"context"
	"net"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestLivePostgresTLS(t *testing.T) {
	port, root, badRoot, password := os.Getenv("AUTHZ_TEST_TLS_PORT"), os.Getenv("AUTHZ_TEST_TLS_CA"), os.Getenv("AUTHZ_TEST_TLS_BAD_CA"), os.Getenv("AUTHZ_TEST_TLS_PASSWORD")
	if port == "" || root == "" || badRoot == "" || password == "" {
		t.Skip("run make test-db-tls for a disposable TLS-enabled PostgreSQL")
	}
	for _, tc := range []struct {
		name, host, ca string
		ok             bool
	}{
		{"verified TLS", "127.0.0.1", root, true},
		{"untrusted CA", "127.0.0.1", badRoot, false},
		{"wrong hostname", "localhost", root, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := url.URL{Scheme: "postgres", User: url.UserPassword("postgres", password), Host: net.JoinHostPort(tc.host, port), Path: "/postgres"}
			// PostgreSQL connection URIs use percent escapes, not HTML form "+" spaces.
			u.RawQuery = strings.ReplaceAll(url.Values{"sslmode": {"verify-full"}, "sslrootcert": {tc.ca}}.Encode(), "+", "%20")
			cfg, err := Parse(u.String(), false)
			if err != nil {
				t.Fatalf("parse verified TLS configuration failed: %v", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			pool, err := pgxpool.NewWithConfig(ctx, cfg)
			if err != nil {
				t.Fatal("create verified TLS pool failed")
			}
			defer pool.Close()
			if err := pool.Ping(ctx); !tc.ok {
				if err == nil || !strings.Contains(strings.ToLower(err.Error()), "certificate") {
					t.Fatal("expected a certificate verification error")
				}
				return
			} else if err != nil {
				t.Fatal("trusted TLS connection failed")
			}
			var encrypted bool
			var version string
			if err := pool.QueryRow(ctx, "SELECT ssl, version FROM pg_stat_ssl WHERE pid=pg_backend_pid()").Scan(&encrypted, &version); err != nil || !encrypted || (version != "TLSv1.2" && version != "TLSv1.3") {
				t.Fatalf("expected encrypted database connection, ssl=%t version=%s", encrypted, version)
			}
		})
	}
}
