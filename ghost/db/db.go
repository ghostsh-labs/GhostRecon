// Package db owns GHOST's Postgres persistence: the connection pool and the
// idempotent dual-graph schema. See knowledge/artex-review/04-ghost-go-design.md.
package db

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed schema.sql
var schemaSQL string

//go:embed migrations/001_finding_review.up.sql
var findingReviewSQL string

//go:embed migrations/002_program_identity.up.sql
var programIdentitySQL string

//go:embed migrations/003_dedup_fingerprints.up.sql
var dedupFingerprintsSQL string

//go:embed migrations/004_fact_confidence.up.sql
var factConfidenceSQL string

//go:embed migrations/005_invocation_records.up.sql
var invocationRecordsSQL string

//go:embed migrations/006_program_headers.up.sql
var programHeadersSQL string

//go:embed migrations/007_fact_evidence.up.sql
var factEvidenceSQL string

// DB is the GHOST data layer: a pgx pool over the dual-graph schema.
type DB struct{ Pool *pgxpool.Pool }

// DefaultDSN resolves the Postgres DSN from GHOST_PG_DSN, else the local default
// matching the pgvector docker container in the README. Inside a test binary there
// is no default: an unset variable, or one naming the live database, panics with
// the reason (see testguard.go).
func DefaultDSN() string {
	if testing.Testing() {
		dsn, err := testDSN()
		if err != nil {
			panic(err.Error())
		}
		return dsn
	}
	if v := os.Getenv("GHOST_PG_DSN"); v != "" {
		return v
	}
	return "postgres://postgres:ghost@127.0.0.1:5432/ghost?sslmode=disable"
}

// Open returns a usable store only after the base schema and migrations commit.
func Open(ctx context.Context, dsn string) (*DB, error) {
	if err := guardTestDSN(dsn); err != nil {
		return nil, err
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping (is Postgres up? see ghost/README.md): %w", err)
	}
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		// Serialize schema startup and rollback, including first startup on an empty DB.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(306155246420)`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, schemaSQL, pgx.QueryExecModeSimpleProtocol); err != nil {
			return err
		}
		if err := migrateFindingReview(ctx, tx); err != nil {
			return err
		}
		if err := applyMigration(ctx, tx, "002_program_identity", programIdentitySQL); err != nil {
			return err
		}
		if err := applyMigration(ctx, tx, "003_dedup_fingerprints", dedupFingerprintsSQL); err != nil {
			return err
		}
		if err := applyMigration(ctx, tx, "004_fact_confidence", factConfidenceSQL); err != nil {
			return err
		}
		if err := applyMigration(ctx, tx, "005_invocation_records", invocationRecordsSQL); err != nil {
			return err
		}
		if err := applyMigration(ctx, tx, "006_program_headers", programHeadersSQL); err != nil {
			return err
		}
		return applyMigration(ctx, tx, "007_fact_evidence", factEvidenceSQL)
	})
	if err != nil {
		pool.Close()
		return nil, fmt.Errorf("apply schema: %w", err)
	}
	return &DB{Pool: pool}, nil
}

func migrateFindingReview(ctx context.Context, tx pgx.Tx) error {
	return applyMigration(ctx, tx, "001_finding_review", findingReviewSQL)
}

func applyMigration(ctx context.Context, tx pgx.Tx, name, sql string) error {
	// Hash identical SQL identically on Windows and Unix checkouts.
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(strings.ReplaceAll(sql, "\r\n", "\n"))))
	var saved string
	err := tx.QueryRow(ctx, `SELECT sha256 FROM schema_migrations WHERE name=$1`, name).Scan(&saved)
	switch err {
	case nil:
		if saved != digest {
			return fmt.Errorf("migration %s checksum differs from applied SQL", name)
		}
		return nil
	case pgx.ErrNoRows:
		if _, err := tx.Exec(ctx, sql, pgx.QueryExecModeSimpleProtocol); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		_, err = tx.Exec(ctx, `INSERT INTO schema_migrations(name, sha256) VALUES ($1, $2)`, name, digest)
		return err
	default:
		return err
	}
}

// Close releases the pool.
func (d *DB) Close() {
	if d != nil && d.Pool != nil {
		d.Pool.Close()
	}
}
