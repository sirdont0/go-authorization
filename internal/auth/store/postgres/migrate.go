package postgres

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	paths, err := fs.Glob(migrationFiles, "migrations/*.sql")
	if err != nil {
		return fmt.Errorf("list auth migrations: %w", err)
	}

	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return fmt.Errorf("begin migration transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(7319042026)`); err != nil {
		return fmt.Errorf("lock auth migrations: %w", err)
	}
	if _, err := tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version text PRIMARY KEY,
		checksum text NOT NULL,
		applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
	)`); err != nil {
		return fmt.Errorf("create migration ledger: %w", err)
	}

	for _, path := range paths {
		version := strings.TrimSuffix(strings.TrimPrefix(path, "migrations/"), ".sql")
		source, err := migrationFiles.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read migration %s: %w", version, err)
		}
		sum := sha256.Sum256(source)
		checksum := hex.EncodeToString(sum[:])
		var appliedChecksum string
		err = tx.QueryRow(ctx, `SELECT checksum FROM schema_migrations WHERE version = $1`, version).Scan(&appliedChecksum)
		if err == nil {
			if appliedChecksum != checksum {
				return fmt.Errorf("migration %s checksum mismatch: applied=%s current=%s", version, appliedChecksum, checksum)
			}
			continue
		}
		if err != pgx.ErrNoRows {
			return fmt.Errorf("read migration ledger: %w", err)
		}
		if _, err := tx.Exec(ctx, string(source), pgx.QueryExecModeSimpleProtocol); err != nil {
			return fmt.Errorf("apply auth migration %s: %w", version, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations(version, checksum) VALUES ($1, $2)`, version, checksum); err != nil {
			return fmt.Errorf("record auth migration %s: %w", version, err)
		}
	}
	// Database ACLs are not consistently preserved by database-only backup
	// restores. Reapply the runtime boundary on every migration run.
	if _, err := tx.Exec(ctx, `DO $$
	DECLARE
		database_name text := current_database();
	BEGIN
		EXECUTE format('REVOKE CONNECT ON DATABASE %I FROM PUBLIC', database_name);
		EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC, authz_runtime', database_name);
		EXECUTE format('GRANT CONNECT ON DATABASE %I TO authz_runtime, authz_migrator', database_name);
	END;
	$$`); err != nil {
		return fmt.Errorf("harden runtime database privileges: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit auth migrations: %w", err)
	}
	return nil
}
