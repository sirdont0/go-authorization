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

	authzv1 "github.com/sirdont0/order-confirmation-authorization/gen/authz/v1"
	"github.com/sirdont0/order-confirmation-authorization/internal/auth/service"
	authpostgres "github.com/sirdont0/order-confirmation-authorization/internal/auth/store/postgres"
	"github.com/sirdont0/order-confirmation-authorization/internal/auth/transport/grpcapi"
	"github.com/sirdont0/order-confirmation-authorization/internal/auth/transport/httpapi"
	"github.com/sirdont0/order-confirmation-authorization/internal/platform/config"
	"github.com/sirdont0/order-confirmation-authorization/internal/platform/dbconfig"
	"github.com/sirdont0/order-confirmation-authorization/internal/platform/timing"
	"github.com/sirdont0/order-confirmation-authorization/internal/platform/tlsutil"

	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := run(logger); err != nil {
		logger.Error("auth service stopped", "error", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	databaseURL, err := config.Required("AUTHZ_DATABASE_URL")
	if err != nil {
		return err
	}
	localDemo := os.Getenv("AUTHZ_LOCAL_DEMO") == "1"
	certFile, err := config.Required("AUTH_SERVER_CERT")
	if err != nil {
		return err
	}
	keyFile, err := config.Required("AUTH_SERVER_KEY")
	if err != nil {
		return err
	}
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
	edgeURI, err := config.Required("AUTH_EDGE_URI_SAN")
	if err != nil {
		return err
	}

	poolConfig, err := dbconfig.Parse(databaseURL, localDemo)
	if err != nil {
		return err
	}
	poolConfig.MaxConns = 20
	poolConfig.MinConns = 2
	poolConfig.MaxConnLifetime = 30 * time.Minute
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := timing.StartDebugServer(ctx, os.Getenv("AUTHZ_TIMING_LISTEN_ADDR"), func() map[string]any {
		stats := pool.Stat()
		return map[string]any{
			"pgx_pool": map[string]any{
				"acquire_count":          stats.AcquireCount(),
				"acquire_duration_ns":    stats.AcquireDuration().Nanoseconds(),
				"empty_acquire_count":    stats.EmptyAcquireCount(),
				"empty_acquire_wait_ns":  stats.EmptyAcquireWaitTime().Nanoseconds(),
				"canceled_acquire_count": stats.CanceledAcquireCount(),
				"acquired_conns":         stats.AcquiredConns(),
				"idle_conns":             stats.IdleConns(),
				"total_conns":            stats.TotalConns(),
				"max_conns":              stats.MaxConns(),
			},
		}
	}, logger); err != nil {
		return err
	}
	pingCtx, cancelPing := context.WithTimeout(ctx, 5*time.Second)
	if err := pool.Ping(pingCtx); err != nil {
		cancelPing()
		return errors.New("auth database is unavailable")
	}
	cancelPing()

	hashConcurrency, err := config.Int("AUTH_HASH_CONCURRENCY", 2)
	if err != nil || hashConcurrency > 8 {
		return errors.New("AUTH_HASH_CONCURRENCY must be between 1 and 8")
	}
	loginLimit, err := config.Int("AUTH_LOGIN_LIMIT", 10)
	if err != nil {
		return err
	}
	loginWindow, err := config.Duration("AUTH_LOGIN_WINDOW", time.Minute)
	if err != nil {
		return err
	}
	sessionTTL, err := config.Duration("SESSION_TTL", 30*time.Minute)
	if err != nil || sessionTTL > 30*time.Minute {
		return errors.New("SESSION_TTL must be between zero and 30 minutes")
	}
	authService, err := service.New(authpostgres.New(pool), service.Options{
		SessionTTL:      sessionTTL,
		HashConcurrency: hashConcurrency,
		LoginLimit:      loginLimit,
		LoginWindow:     loginWindow,
	})
	if err != nil {
		return err
	}
	serverTLS, err := tlsutil.ServerConfig(certFile, keyFile, caFile)
	if err != nil {
		return err
	}
	serverTLS.VerifyConnection = func(state tls.ConnectionState) error {
		span := timing.Default.Start(timing.TLSVerifyConnection)
		defer span.End()
		return revocation.Check(state)
	}
	grpcTLS := serverTLS.Clone()
	grpcServer := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(grpcTLS)),
		grpc.MaxRecvMsgSize(64*1024),
		grpc.MaxSendMsgSize(64*1024),
		grpc.MaxHeaderListSize(16*1024),
		grpc.MaxConcurrentStreams(256),
	)
	authzv1.RegisterAuthorizationServiceServer(grpcServer, grpcapi.NewServer(authService, revocation.Check))

	httpTLS := serverTLS.Clone()
	httpServer := &http.Server{
		Addr:              config.String("AUTH_HTTP_LISTEN_ADDR", "127.0.0.1:8444"),
		Handler:           httpapi.NewHandler(authService, edgeURI, 4096, pool.Ping, revocation.Check),
		TLSConfig:         httpTLS,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 * 1024,
	}

	grpcAddress := config.String("AUTH_GRPC_LISTEN_ADDR", "127.0.0.1:9443")
	grpcListener, err := net.Listen("tcp", grpcAddress)
	if err != nil {
		return err
	}
	httpAddress := httpServer.Addr
	httpListener, err := net.Listen("tcp", httpAddress)
	if err != nil {
		_ = grpcListener.Close()
		return err
	}

	errCh := make(chan error, 2)
	go func() { errCh <- grpcServer.Serve(grpcListener) }()
	go func() { errCh <- httpServer.Serve(tls.NewListener(httpListener, httpTLS)) }()
	logger.Info("auth service ready", "http_listener", httpAddress, "grpc_listener", grpcAddress)

	select {
	case <-ctx.Done():
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}

	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelShutdown()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		_ = httpServer.Close()
	}
	grpcDone := make(chan struct{})
	go func() {
		grpcServer.GracefulStop()
		close(grpcDone)
	}()
	select {
	case <-grpcDone:
	case <-shutdownCtx.Done():
		grpcServer.Stop()
	}
	return nil
}
