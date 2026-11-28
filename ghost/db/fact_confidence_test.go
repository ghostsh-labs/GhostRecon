package db

import (
	"context"
	_ "embed"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

//go:embed migrations/004_fact_confidence.down.sql
var factConfidenceDownSQL string

// 004 relabels hypotheses as 'inferred', keeps evidence-attributed facts 'confirmed',
// leaves every other node and every timestamp alone, and rolls back losslessly.
func TestFactConfidenceMigration(t *testing.T) {
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, DefaultDSN())
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	defer conn.Close(ctx)
	exec := func(sql string) error {
		_, err := conn.Exec(ctx, sql, pgx.QueryExecModeSimpleProtocol)
		return err
	}
	must := func(sql string) {
		t.Helper()
		if err := exec(sql); err != nil {
			t.Fatalf("%v\n%s", err, sql)
		}
	}
	state := func(summary string) string {
		t.Helper()
		var s string
		if err := conn.QueryRow(ctx, `SELECT state FROM exploration_nodes WHERE payload->>'summary'=$1`, summary).Scan(&s); err != nil {
			t.Fatalf("%s: %v", summary, err)
		}
		return s
	}
	apply := func() {
		t.Helper()
		if err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			return applyMigration(ctx, tx, "004_fact_confidence", factConfidenceSQL)
		}); err != nil {
			t.Fatal(err)
		}
	}
	schema := pgx.Identifier{fmt.Sprintf("fact_confidence_test_%d", time.Now().UnixNano())}.Sanitize()
	must("CREATE SCHEMA " + schema)
	defer func() { _ = exec("DROP SCHEMA " + schema + " CASCADE") }()
	must("SET search_path TO " + schema + ", public")
	must(schemaSQL)
	must("SET search_path TO " + schema)
	if err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error { return migrateFindingReview(ctx, tx) }); err != nil {
		t.Fatal(err)
	}
	must(`INSERT INTO tasks (title, goal) VALUES ('fixture','facts');
		INSERT INTO explorations (task_id, goal) VALUES (1,'facts');
		INSERT INTO exploration_nodes (exploration_id, kind, state, payload, updated_at) VALUES
		(1,'fact','confirmed','{"summary":"guess","confidence":"inferred","source":"inference"}','2020-01-01Z'),
		(1,'fact','confirmed','{"summary":"seen","confidence":"observed","source":"target_response"}','2020-01-01Z'),
		(1,'fact','confirmed','{"summary":"tool","confidence":"observed","source":"tool_output"}','2020-01-01Z'),
		(1,'fact','confirmed','{"summary":"contradiction","confidence":"observed","source":"inference"}','2020-01-01Z'),
		(1,'fact','confirmed','{"summary":"bare"}','2020-01-01Z'),
		(1,'fact','dismissed','{"summary":"dismissed guess","confidence":"inferred"}','2020-01-01Z'),
		(1,'finding','pending_review','{"summary":"finding"}','2020-01-01Z')`)
	if exec(`INSERT INTO exploration_nodes (exploration_id, kind, state) VALUES (1,'fact','inferred')`) == nil {
		t.Fatal("pre-004 constraint accepted an inferred fact")
	}

	apply()
	apply() // idempotent: checksum verified, nothing re-run
	want := map[string]string{"guess": "inferred", "seen": "confirmed", "tool": "confirmed",
		"contradiction": "inferred", "bare": "inferred", "dismissed guess": "dismissed", "finding": "pending_review"}
	for sum, st := range want {
		if got := state(sum); got != st {
			t.Errorf("after 004: %q = %q, want %q", sum, got, st)
		}
	}
	var touched int
	_ = conn.QueryRow(ctx, `SELECT count(*) FROM exploration_nodes WHERE updated_at <> '2020-01-01Z'`).Scan(&touched)
	if touched != 0 {
		t.Errorf("%d rows had updated_at rewritten by the relabel", touched)
	}
	must(`INSERT INTO exploration_nodes (exploration_id, kind, state, payload) VALUES (1,'fact','inferred','{"summary":"new"}')`)
	if exec(`INSERT INTO exploration_nodes (exploration_id, kind, state) VALUES (1,'finding','inferred')`) == nil {
		t.Error("004 allowed an inferred finding")
	}

	must(factConfidenceDownSQL)
	for _, sum := range []string{"guess", "seen", "contradiction", "bare", "new"} {
		if got := state(sum); got != "confirmed" {
			t.Errorf("after down: %q = %q, want confirmed", sum, got)
		}
	}
	var ledger int
	_ = conn.QueryRow(ctx, `SELECT count(*) FROM schema_migrations WHERE name='004_fact_confidence'`).Scan(&ledger)
	if ledger != 0 {
		t.Error("down migration left its ledger row")
	}
	apply() // re-apply restores the labels from the untouched payloads
	if state("guess") != "inferred" || state("seen") != "confirmed" {
		t.Error("re-applied 004 did not restore labels")
	}
}
