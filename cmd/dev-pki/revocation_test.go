package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	authzv1 "github.com/sirdont0/order-confirmation-authorization/gen/authz/v1"
	"github.com/sirdont0/order-confirmation-authorization/internal/auth/transport/grpcapi"
	"github.com/sirdont0/order-confirmation-authorization/internal/auth/transport/httpapi"
	"github.com/sirdont0/order-confirmation-authorization/internal/platform/tlsutil"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/stats"
	"google.golang.org/grpc/status"
)

type connectionCounter struct{ count atomic.Int32 }

func (*connectionCounter) TagRPC(ctx context.Context, _ *stats.RPCTagInfo) context.Context {
	return ctx
}
func (*connectionCounter) HandleRPC(context.Context, stats.RPCStats) {}
func (*connectionCounter) TagConn(ctx context.Context, _ *stats.ConnTagInfo) context.Context {
	return ctx
}
func (c *connectionCounter) HandleConn(_ context.Context, event stats.ConnStats) {
	if _, ok := event.(*stats.ConnBegin); ok {
		c.count.Add(1)
	}
}

func TestLocalCRLRevokesEstablishedHTTPAndGRPCConnections(t *testing.T) {
	dir := t.TempDir()
	if err := generate(dir, false); err != nil {
		t.Fatal(err)
	}
	p := func(name string) string { return filepath.Join(dir, name) }
	v, err := tlsutil.NewClientRevocation(p("ca.crt"), p("ca.crl"))
	if err != nil {
		t.Fatal(err)
	}
	serverTLS, err := tlsutil.ServerConfig(p("auth-server.crt"), p("auth-server.key"), p("ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	serverTLS.VerifyConnection = v.Check
	clientTLS, err := tlsutil.ClientConfig(p("orders-client.crt"), p("orders-client.key"), p("ca.crt"), "auth-service")
	if err != nil {
		t.Fatal(err)
	}

	// Exercise the real auth HTTP handler, without login or a database.
	h := httpapi.NewHandler(nil, "spiffe://demo.local/workload/orders-pep", 4096,
		func(context.Context) error { return nil }, v.Check)
	hs := httptest.NewUnstartedServer(h)
	hs.TLS = serverTLS.Clone()
	hs.StartTLS()
	t.Cleanup(hs.Close)
	transport := &http.Transport{TLSClientConfig: clientTLS.Clone(), MaxConnsPerHost: 1}
	t.Cleanup(transport.CloseIdleConnections)
	hc := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	httpCheck := func(client *http.Client, wantStatus int, wantReused bool) {
		t.Helper()
		reused := false
		ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused },
		})
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, hs.URL+"/healthz", nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := client.Do(req)
		if wantStatus == 0 {
			if err == nil {
				_ = res.Body.Close()
				t.Fatal("revoked client completed a fresh TLS connection")
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, res.Body); err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode != wantStatus || reused != wantReused {
			t.Fatalf("HTTP status=%d reused=%t, want %d/%t", res.StatusCode, reused, wantStatus, wantReused)
		}
	}
	httpCheck(hc, http.StatusNoContent, false)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	counter := &connectionCounter{}
	gs := grpc.NewServer(grpc.Creds(credentials.NewTLS(serverTLS.Clone())), grpc.StatsHandler(counter))
	// An intentionally empty request exercises the authentication and request
	// validation boundary before any application service call.
	authzv1.RegisterAuthorizationServiceServer(gs, grpcapi.NewServer(nil, v.Check))
	go func() { _ = gs.Serve(listener) }()
	t.Cleanup(gs.Stop)
	dial := func() *grpc.ClientConn {
		t.Helper()
		conn, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(clientTLS.Clone())), grpc.WithDisableRetry())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	gc := dial()
	rpcCheck := func(conn *grpc.ClientConn, want codes.Code) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		response, err := authzv1.NewAuthorizationServiceClient(conn).Check(ctx, &authzv1.CheckRequest{})
		if response != nil || status.Code(err) != want {
			t.Fatalf("RPC status=%v, want %v", status.Code(err), want)
		}
	}
	rpcCheck(gc, codes.InvalidArgument)
	if counter.count.Load() != 1 {
		t.Fatal("expected exactly one established gRPC connection")
	}

	if err := updateCRL(dir, p("orders-client.crt")); err != nil {
		t.Fatal(err)
	}
	if err := updateCRL(dir, ""); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1200 * time.Millisecond) // refresh bound is one second
	httpCheck(hc, http.StatusForbidden, true)
	rpcCheck(gc, codes.Unauthenticated)
	if counter.count.Load() != 1 {
		t.Fatal("gRPC rejection did not use the established connection")
	}

	fresh := &http.Transport{TLSClientConfig: clientTLS.Clone(), DisableKeepAlives: true}
	t.Cleanup(fresh.CloseIdleConnections)
	httpCheck(&http.Client{Transport: fresh, Timeout: 3 * time.Second}, 0, false)
	rpcCheck(dial(), codes.Unavailable)
}
