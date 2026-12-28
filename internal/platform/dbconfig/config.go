package dbconfig

import (
	"crypto/tls"
	"errors"
	"net"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Parse validates the effective configuration, including every pgx fallback.
// Plaintext is permitted only for the explicitly selected local demo profile.
func Parse(dsn string, localDemo bool) (*pgxpool.Config, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, errors.New("invalid database configuration")
	}
	if err := validateEndpoint(cfg.ConnConfig.Host, cfg.ConnConfig.TLSConfig, localDemo); err != nil {
		return nil, err
	}
	for _, fallback := range cfg.ConnConfig.Fallbacks {
		if err := validateEndpoint(fallback.Host, fallback.TLSConfig, localDemo); err != nil {
			return nil, err
		}
	}
	cfg.ConnConfig.ValidateConnect = pgconn.ValidateConnectTargetSessionAttrsReadWrite
	if cfg.ConnConfig.ConnectTimeout <= 0 || cfg.ConnConfig.ConnectTimeout > 5*time.Second {
		cfg.ConnConfig.ConnectTimeout = 5 * time.Second
	}
	return cfg, nil
}

func validateEndpoint(host string, cfg *tls.Config, localDemo bool) error {
	if localDemo {
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return errors.New("local demo database must use a numeric loopback address")
		}
		if cfg == nil {
			return nil
		}
	}
	if cfg == nil || cfg.InsecureSkipVerify || cfg.ServerName == "" || cfg.ServerName != host {
		return errors.New("database endpoint requires TLS with certificate and hostname verification (sslmode=verify-full)")
	}
	if cfg.MinVersion < tls.VersionTLS12 {
		cfg.MinVersion = tls.VersionTLS12
	}
	if cfg.MaxVersion != 0 && cfg.MaxVersion < cfg.MinVersion {
		return errors.New("database TLS version must be at least TLS 1.2")
	}
	return nil
}
