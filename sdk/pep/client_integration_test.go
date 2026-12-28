package pep

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	authzv1 "github.com/sirdont0/order-confirmation-authorization/gen/authz/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
)

func TestLiveSDKWorkload(t *testing.T) {
	id, dir, pki, dsn := os.Getenv("AUTHZ_TEST_PEP_ID"), os.Getenv("AUTHZ_TEST_PEP_DIR"), os.Getenv("AUTHZ_TEST_PKI_DIR"), os.Getenv("AUTHZ_TEST_MIGRATION_DATABASE_URL")
	if id == "" || dir == "" || pki == "" || dsn == "" {
		t.Skip("run make test-sdk-live against local demo")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal("create local migration pool failed")
	}
	defer pool.Close()
	if _, err := pool.Exec(ctx, "INSERT INTO workload_callers(caller_id,uri_san,enabled) VALUES($1,$2,true)", id, "spiffe://demo.local/workload/"+id); err != nil {
		t.Fatal("register synthetic PEP failed")
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if _, err := pool.Exec(cleanup, "DELETE FROM workload_permissions WHERE caller_id=$1", id); err != nil {
			t.Error("remove test permissions failed")
		}
		if _, err := pool.Exec(cleanup, "DELETE FROM workload_callers WHERE caller_id=$1", id); err != nil {
			t.Error("remove test PEP failed")
		}
	}()
	if _, err := pool.Exec(ctx, "INSERT INTO workload_permissions(caller_id,namespace,action,tenant_id) VALUES($1,'demo.reports','read_confirmation','demo-tenant')", id); err != nil {
		t.Fatal("register synthetic namespace failed")
	}
	caPath := filepath.Join(pki, "ca.crt")
	root, err := os.OpenRoot(pki)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	caPEM, err := root.ReadFile("ca.crt")
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("invalid demo CA")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}
	defer transport.CloseIdleConnections()
	body, err := json.Marshal(map[string]string{"username": "client-a", "password": os.Getenv("DEMO_CLIENT_A_PASSWORD")})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://localhost:8443/v1/login", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://localhost:8443")
	res, err := (&http.Client{Transport: transport, Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		t.Fatal("fixture login failed")
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != 204 {
		t.Fatalf("fixture login HTTP %d", res.StatusCode)
	}
	var token string
	for _, cookie := range res.Cookies() {
		if cookie.Name == "session" {
			token = cookie.Value
		}
	}
	if token == "" {
		t.Fatal("missing fixture session")
	}
	cfg := Config{Target: "127.0.0.1:9443", ServerName: "auth-service", CertFile: filepath.Join(dir, "client.crt"), KeyFile: filepath.Join(dir, "client.key"), CAFile: caPath, CallerID: id, PolicyVersion: "demo-policy-v1", Timeout: time.Second}
	client, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	checkRequest := func(namespace string) *authzv1.CheckRequest {
		rid, err := NewRequestID()
		if err != nil {
			t.Fatal(err)
		}
		return &authzv1.CheckRequest{RequestId: rid, Action: authzv1.Action_ACTION_READ_CONFIRMATION, Resource: &authzv1.ResourceContext{Namespace: namespace, ResourceId: "report-a", OwnerSubjectId: "subject-a", TenantId: "demo-tenant", ResourceVersion: 1}}
	}
	allow, err := client.Check(ctx, checkRequest("demo.reports"), token)
	if err != nil || allow.GetDecision() != authzv1.Decision_DECISION_ALLOW {
		t.Fatalf("independent namespace ALLOW failed: %v", err)
	}
	deny, err := client.Check(ctx, checkRequest("demo.orders"), token)
	if err != nil || deny.GetDenyReason() != authzv1.DenyReason_DENY_REASON_CALLER_SCOPE {
		t.Fatalf("cross namespace did not deny: %v", err)
	}
	rawCtx, stop := context.WithTimeout(metadata.NewOutgoingContext(ctx, metadata.Pairs("x-session-token", token, "x-session-token", token)), time.Second)
	duplicate, err := client.rpc.Check(rawCtx, checkRequest("demo.reports"))
	stop()
	if err != nil || duplicate.GetDecision() != authzv1.Decision_DECISION_UNAUTHENTICATED {
		t.Fatal("duplicated token metadata did not fail closed")
	}
	if _, err := pool.Exec(ctx, "UPDATE workload_callers SET enabled=false WHERE caller_id=$1", id); err != nil {
		t.Fatal("disable synthetic workload failed")
	}
	deny, err = client.Check(ctx, checkRequest("demo.reports"), token)
	if err != nil || deny.GetDenyReason() != authzv1.DenyReason_DENY_REASON_CALLER_SCOPE {
		t.Fatal("disabled existing workload connection allowed")
	}
	for _, tc := range []struct {
		name   string
		mutate func(*Config)
	}{
		{"wrong server SAN", func(c *Config) { c.ServerName = "other-service" }},
		{"wrong server CA", func(c *Config) { c.CAFile = filepath.Join(dir, "other", "ca.crt") }},
		{"wrong client CA", func(c *Config) {
			c.CertFile = filepath.Join(dir, "other", "orders-client.crt")
			c.KeyFile = filepath.Join(dir, "other", "orders-client.key")
		}},
		{"wrong client EKU", func(c *Config) {
			c.CertFile = filepath.Join(pki, "auth-server.crt")
			c.KeyFile = filepath.Join(pki, "auth-server.key")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			badCfg := cfg
			tc.mutate(&badCfg)
			c, err := New(badCfg)
			if err != nil {
				t.Fatal("negative TLS configuration could not be constructed")
			}
			defer func() { _ = c.Close() }()
			r, err := c.Check(ctx, checkRequest("demo.reports"), token)
			if err == nil || r != nil {
				t.Fatal("untrusted TLS connection returned a decision")
			}
		})
	}
	t.Run("missing client certificate", func(t *testing.T) {
		conn, err := grpc.NewClient(cfg.Target, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: roots, ServerName: cfg.ServerName, MinVersion: tls.VersionTLS13})))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		rpcCtx, stop := context.WithTimeout(ctx, time.Second)
		defer stop()
		r, err := authzv1.NewAuthorizationServiceClient(conn).Check(rpcCtx, checkRequest("demo.reports"))
		if err == nil || r != nil {
			t.Fatal("missing certificate returned decision")
		}
	})
}
