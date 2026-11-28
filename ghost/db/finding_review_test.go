package db

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

//go:embed migrations/001_finding_review.down.sql
var findingReviewDownSQL string

func TestFindingReviewMigration(t *testing.T) {
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, DefaultDSN())
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	defer conn.Close(ctx)
	exec := func(sql string) {
		t.Helper()
		if _, err := conn.Exec(ctx, sql, pgx.QueryExecModeSimpleProtocol); err != nil {
			t.Fatal(err)
		}
	}
	count := func(sql string, want int) {
		t.Helper()
		var got int
		if err := conn.QueryRow(ctx, sql).Scan(&got); err != nil || got != want {
			t.Fatalf("%s: got %d, want %d, error %v", sql, got, want, err)
		}
	}
	migrate := func() {
		t.Helper()
		if err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			return migrateFindingReview(ctx, tx)
		}); err != nil {
			t.Fatal(err)
		}
	}
	blockedRollback := func() {
		t.Helper()
		_, err := conn.Exec(ctx, findingReviewDownSQL, pgx.QueryExecModeSimpleProtocol)
		if err == nil || !strings.Contains(err.Error(), "rollback would lose") {
			t.Fatalf("expected rollback to protect review data: %v", err)
		}
		exec("ROLLBACK")
	}
	// A private schema keeps the original graph, migration ledger and down script
	// isolated from every other fixture, even if a migration fails partway.
	schema := pgx.Identifier{fmt.Sprintf("finding_review_test_%d", time.Now().UnixNano())}.Sanitize()
	exec("CREATE SCHEMA " + schema)
	defer exec("DROP SCHEMA " + schema + " CASCADE")
	exec("SET search_path TO " + schema + ", public")
	exec(schemaSQL)
	exec("SET search_path TO " + schema)
	exec(`INSERT INTO tasks (title, goal) VALUES ('fixture','review');
		INSERT INTO explorations (task_id, goal) VALUES (1,'review');
		INSERT INTO exploration_nodes (exploration_id, kind, state, payload, updated_at) VALUES
		(1,'finding','confirmed','{"summary":"prior evidence"}','2020-01-01Z'),
		(1,'finding','confirmed','{}','2020-01-01Z'),
		(1,'fact','confirmed','{}',now()), (1,'finding','dismissed','{}',now())`)
	// Simulate the requested mixed-version input. The original state constraint
	// otherwise prevents even seeding a pending row before the migration.
	exec(`ALTER TABLE exploration_nodes DROP CONSTRAINT ck_node_state;
		ALTER TABLE exploration_nodes ADD CONSTRAINT ck_node_state
			CHECK (kind <> 'finding' OR state IN ('confirmed','pending_review','dismissed'));
		INSERT INTO exploration_nodes (exploration_id, kind, state) VALUES (1,'finding','pending_review')`)
	count(`SELECT count(*) FROM exploration_nodes WHERE kind='finding' AND state='confirmed'`, 2)
	count(`SELECT count(*) FROM exploration_nodes WHERE state='legacy_confirmed'`, 0)
	count(`SELECT count(*) FROM exploration_nodes WHERE state='pending_review'`, 1)
	t.Log("before: unmarked confirmed=2, legacy_confirmed=0, pending_review=1, confirmed with acceptance=0 (no acceptance fields)")
	migrate()
	checkMigrated := func() {
		t.Helper()
		count(`SELECT count(*) FROM finding_reviews WHERE state='legacy_confirmed' AND NOT submission_ready`, 2)
		count(`SELECT count(*) FROM finding_reviews WHERE state='pending_review' AND NOT submission_ready`, 1)
		count(`SELECT count(*) FROM finding_reviews WHERE submission_ready`, 0)
		count(`SELECT count(*) FROM finding_reviews WHERE accepted_at IS NOT NULL OR reviewer IS NOT NULL OR reproduction_attested IS NOT NULL`, 0)
		count(`SELECT count(*) FROM exploration_nodes WHERE kind='fact' AND state='confirmed'`, 1)
		count(`SELECT count(*) FROM finding_reviews WHERE state='dismissed'`, 1)
		count(`SELECT count(*) FROM exploration_nodes WHERE state='legacy_confirmed' AND updated_at='2020-01-01Z'`, 2)
		count(`SELECT count(*) FROM exploration_nodes WHERE id=1 AND payload->>'summary'='prior evidence'`, 1)
		count(`SELECT count(*) FROM schema_migrations WHERE name='001_finding_review'`, 1)
	}
	checkMigrated()
	migrate()
	checkMigrated()
	t.Log("after first and second application: legacy_confirmed=2, pending_review=1, confirmed with acceptance=0")
	blockedRollback()
	checkMigrated()

	for _, set := range []string{
		"state='confirmed'",
		"state='confirmed', reviewer='   ', accepted_at=now(), reproduction_attested=true",
		"state='confirmed', reviewer='fixture reviewer', accepted_at=now(), reproduction_attested=false",
		"state='confirmed', reviewer='fixture reviewer', accepted_at=now()",
		"reviewer='fixture reviewer'",
	} {
		_, err := conn.Exec(ctx, "UPDATE exploration_nodes SET "+set+" WHERE state='pending_review'")
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.ConstraintName != "ck_finding_acceptance" {
			t.Fatalf("expected acceptance check to reject %s: %v", set, err)
		}
	}
	// Synthetic positive control for the projection. A startup after a complete
	// acceptance must never mark it legacy or erase the acceptance.
	exec(`UPDATE exploration_nodes SET state='confirmed', reviewer='fixture reviewer',
		accepted_at=now(), reproduction_attested=true WHERE state='pending_review'`)
	migrate()
	count(`SELECT count(*) FROM finding_reviews WHERE task_id=1 AND submission_ready`, 1)
	blockedRollback()
	count(`SELECT count(*) FROM finding_reviews WHERE submission_ready`, 1)
	// Remove only the synthetic positive control; remaining rows are representable
	// under the old schema. Exercise the exact standalone down script and re-upgrade.
	exec(`DELETE FROM exploration_nodes WHERE kind='finding' AND reviewer='fixture reviewer'`)
	exec(findingReviewDownSQL)
	count(`SELECT count(*) FROM exploration_nodes WHERE kind='finding' AND state='confirmed' AND updated_at='2020-01-01Z'`, 2)
	count(`SELECT count(*) FROM schema_migrations WHERE name='001_finding_review'`, 0)
	count(`SELECT count(*) FROM pg_attribute WHERE attrelid='exploration_nodes'::regclass
		AND attname IN ('accepted_at','reviewer','reproduction_attested') AND NOT attisdropped`, 0)
	count(`SELECT count(*) WHERE to_regclass('finding_reviews') IS NOT NULL`, 0)
	_, err = conn.Exec(ctx, `INSERT INTO exploration_nodes (exploration_id,kind,state) VALUES (1,'finding','pending_review')`)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.ConstraintName != "ck_node_state" {
		t.Fatalf("rollback did not restore original state constraint: %v", err)
	}
	migrate()
	count(`SELECT count(*) FROM finding_reviews WHERE state='legacy_confirmed' AND NOT submission_ready`, 2)
}
