package main

import (
	"context"
	"log/slog"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	authservice "github.com/sirdont0/order-confirmation-authorization/internal/auth/service"
	authpostgres "github.com/sirdont0/order-confirmation-authorization/internal/auth/store/postgres"
	"github.com/sirdont0/order-confirmation-authorization/internal/platform/config"
	"github.com/sirdont0/order-confirmation-authorization/internal/platform/dbconfig"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	dsn := os.Getenv("AUTHZ_MIGRATION_DATABASE_URL")
	if dsn == "" {
		logger.Error("AUTHZ_MIGRATION_DATABASE_URL is required")
		os.Exit(2)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	localDemo := os.Getenv("AUTHZ_LOCAL_DEMO") == "1"
	cfg, err := dbconfig.Parse(dsn, localDemo)
	if err != nil {
		logger.Error("invalid migration database configuration", "error", err)
		os.Exit(1)
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		logger.Error("create migration pool failed")
		os.Exit(1)
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		logger.Error("connect to migration database failed")
		os.Exit(1)
	}
	if err := authpostgres.Migrate(ctx, pool); err != nil {
		logger.Error("apply auth migrations", "error", err)
		os.Exit(1)
	}
	if localDemo {
		clientAPassword, err := config.Required("DEMO_CLIENT_A_PASSWORD")
		if err != nil {
			logger.Error("local demo fixture configuration is invalid", "error", err)
			os.Exit(1)
		}
		clientBPassword, err := config.Required("DEMO_CLIENT_B_PASSWORD")
		if err != nil {
			logger.Error("local demo fixture configuration is invalid", "error", err)
			os.Exit(1)
		}
		seeder, err := authservice.New(authpostgres.New(pool), authservice.Options{})
		if err != nil {
			logger.Error("initialize local demo fixture seeder", "error", err)
			os.Exit(1)
		}
		if err := seeder.SeedDemoUsers(ctx, clientAPassword, clientBPassword); err != nil {
			logger.Error("seed local demo users", "error", err)
			os.Exit(1)
		}
	}
	logger.Info("auth database migrations are current")
}
