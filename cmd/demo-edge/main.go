package main

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/sirdont0/order-confirmation-authorization/internal/edge"
	"github.com/sirdont0/order-confirmation-authorization/internal/platform/config"
	"github.com/sirdont0/order-confirmation-authorization/internal/platform/timing"
	"github.com/sirdont0/order-confirmation-authorization/internal/platform/tlsutil"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := run(logger); err != nil {
		logger.Error("demo edge stopped", "error", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	caFile, err := config.Required("TLS_CA_CERT")
	if err != nil {
		return err
	}
	serverCert, err := config.Required("EDGE_SERVER_CERT")
	if err != nil {
		return err
	}
	serverKey, err := config.Required("EDGE_SERVER_KEY")
	if err != nil {
		return err
	}
	clientCert, err := config.Required("EDGE_CLIENT_CERT")
	if err != nil {
		return err
	}
	clientKey, err := config.Required("EDGE_CLIENT_KEY")
	if err != nil {
		return err
	}

	authTarget, err := url.Parse(config.String("EDGE_AUTH_BACKEND_URL", "https://127.0.0.1:8444"))
	if err != nil {
		return errors.New("invalid auth backend URL")
	}
	ordersTarget, err := url.Parse(config.String("EDGE_ORDERS_BACKEND_URL", "https://127.0.0.1:8445"))
	if err != nil {
		return errors.New("invalid orders backend URL")
	}
	authTLS, err := tlsutil.ClientConfig(clientCert, clientKey, caFile, config.String("EDGE_AUTH_SERVER_NAME", "auth-service"))
	if err != nil {
		return err
	}
	ordersTLS, err := tlsutil.ClientConfig(clientCert, clientKey, caFile, config.String("EDGE_ORDERS_SERVER_NAME", "orders-service"))
	if err != nil {
		return err
	}
	transport := func(tlsConfig *tls.Config) *http.Transport {
		return &http.Transport{
			Proxy:                 nil,
			TLSClientConfig:       tlsConfig,
			MaxIdleConns:          32,
			MaxIdleConnsPerHost:   16,
			IdleConnTimeout:       60 * time.Second,
			TLSHandshakeTimeout:   5 * time.Second,
			ResponseHeaderTimeout: 5 * time.Second,
		}
	}
	publicOrigin := config.String("EDGE_PUBLIC_ORIGIN", "https://localhost:8443")
	handler, err := edge.NewHandler(authTarget, ordersTarget, transport(authTLS), transport(ordersTLS), publicOrigin, logger)
	if err != nil {
		return err
	}
	if err := timing.StartDebugServer(ctx, os.Getenv("AUTHZ_TIMING_LISTEN_ADDR"), nil, logger); err != nil {
		return err
	}
	publicTLS, err := tlsutil.PublicServerConfig(serverCert, serverKey)
	if err != nil {
		return err
	}
	httpServer := &http.Server{
		Addr:              config.String("EDGE_LISTEN_ADDR", "127.0.0.1:8443"),
		Handler:           handler,
		TLSConfig:         publicTLS,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 * 1024,
	}
	listener, err := net.Listen("tcp", httpServer.Addr)
	if err != nil {
		return err
	}
	errCh := make(chan error, 1)
	go func() { errCh <- httpServer.Serve(tls.NewListener(listener, publicTLS)) }()
	logger.Info("demo edge ready", "listen_addr", httpServer.Addr, "origin", publicOrigin)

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
