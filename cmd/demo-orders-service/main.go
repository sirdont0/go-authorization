package main

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/sirdont0/order-confirmation-authorization/internal/orders/audit"
	"github.com/sirdont0/order-confirmation-authorization/internal/orders/pep"
	"github.com/sirdont0/order-confirmation-authorization/internal/orders/repository"
	"github.com/sirdont0/order-confirmation-authorization/internal/platform/config"
	"github.com/sirdont0/order-confirmation-authorization/internal/platform/timing"
	"github.com/sirdont0/order-confirmation-authorization/internal/platform/tlsutil"
	pepsdk "github.com/sirdont0/order-confirmation-authorization/sdk/pep"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := run(logger); err != nil {
		logger.Error("orders service stopped", "error", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) (runErr error) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	caFile, err := config.Required("TLS_CA_CERT")
	if err != nil {
		return err
	}
	crlFile, err := config.Required("TLS_CLIENT_CRL_FILE")
	if err != nil {
		return err
	}
	revocation, err := tlsutil.NewClientRevocation(caFile, crlFile)
	if err != nil {
		return err
	}
	serverCert, err := config.Required("ORDERS_SERVER_CERT")
	if err != nil {
		return err
	}
	serverKey, err := config.Required("ORDERS_SERVER_KEY")
	if err != nil {
		return err
	}
	clientCert, err := config.Required("ORDERS_CLIENT_CERT")
	if err != nil {
		return err
	}
	clientKey, err := config.Required("ORDERS_CLIENT_KEY")
	if err != nil {
		return err
	}
	edgeURI, err := config.Required("ORDERS_EDGE_URI_SAN")
	if err != nil {
		return err
	}
	policyVersion := config.String("POLICY_VERSION", "demo-policy-v1")
	auditPath, err := config.Required("PEP_AUDIT_PATH")
	if err != nil {
		return err
	}
	pdpTimeout, err := config.Duration("PDP_TIMEOUT", 300*time.Millisecond)
	if err != nil || pdpTimeout > time.Second {
		return errors.New("PDP_TIMEOUT must be at most one second")
	}

	pdpClient, err := pepsdk.New(pepsdk.Config{
		Target:     config.String("AUTH_GRPC_TARGET", "127.0.0.1:9443"),
		ServerName: config.String("AUTH_GRPC_SERVER_NAME", "auth-service"),
		CertFile:   clientCert, KeyFile: clientKey, CAFile: caFile,
		CallerID: "orders-pep", PolicyVersion: policyVersion, Timeout: pdpTimeout,
	})
	if err != nil {
		return err
	}
	defer func() { _ = pdpClient.Close() }()

	auditSink, err := audit.NewFileSink(auditPath)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := auditSink.Close(); closeErr != nil {
			logger.Error("PEP audit sink close failed", "error", closeErr)
			runErr = errors.Join(runErr, closeErr)
		}
	}()
	if err := timing.StartDebugServer(ctx, os.Getenv("AUTHZ_TIMING_LISTEN_ADDR"), nil, logger); err != nil {
		return err
	}

	serverTLS, err := tlsutil.ServerConfig(serverCert, serverKey, caFile)
	if err != nil {
		return err
	}
	serverTLS.VerifyConnection = func(state tls.ConnectionState) error {
		span := timing.Default.Start(timing.TLSVerifyConnection)
		defer span.End()
		return revocation.Check(state)
	}
	httpServer := &http.Server{
		Addr:              config.String("ORDERS_HTTP_LISTEN_ADDR", "127.0.0.1:8445"),
		Handler:           pep.NewHandler(pdpClient, repository.NewMemory(), auditSink, edgeURI, revocation.Check),
		TLSConfig:         serverTLS,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 * 1024,
	}
	listener, err := net.Listen("tcp", httpServer.Addr)
	if err != nil {
		return err
	}
	errCh := make(chan error, 1)
	go func() { errCh <- httpServer.Serve(tls.NewListener(listener, serverTLS)) }()
	logger.Info("orders PEP ready", "http_listener", httpServer.Addr, "pdp_target", config.String("AUTH_GRPC_TARGET", "127.0.0.1:9443"))

	select {
	case <-ctx.Done():
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		_ = httpServer.Close()
	}
	return nil
}
