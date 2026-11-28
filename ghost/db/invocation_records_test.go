package db

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

//go:embed migrations/005_invocation_records.down.sql
var invocationRecordsDownSQL string

// Ledger checksums that must never change once deployed (005 is new in Phase 6).
var migrationChecksums = map[string]string{
	"001_finding_review":     "b775bbf60af78b9dfbf8be87fa1d34f1d279f4008aff5cc3658f46618f7a5004",
	"002_program_identity":   "faf043ee4fdf3f10294278905640a3e70fd4b2deb9b7545726231d3b720e0968",
	"003_dedup_fingerprints": "e503043b82794bc1c516e47cbc27cbf641d9d52001d321dea66d566672d2195e",
	"004_fact_confidence":    "6f155b29237a662f068c860cf4c290469fa553dca1078020d833bb4d6e6a0aff",
	"005_invocation_records": "0008079154e6f3711a98d3c93a5d388d93e17cf1e52938caf4c2fd8fe5c4f009",
	"006_program_headers":    "6a3adf320d5eff16af3762d2239803a408d00ccba5cb015c55365984328d02b2",
	"007_fact_evidence":      "dc10ed9a441414268a37631912c3bef97dece88eab8b03d61806733ef8dc9c81",
}

func TestMigrationChecksums(t *testing.T) {
	for name, sql := range map[string]string{
		"001_finding_review": findingReviewSQL, "002_program_identity": programIdentitySQL,
		"003_dedup_fingerprints": dedupFingerprintsSQL, "004_fact_confidence": factConfidenceSQL,
		"005_invocation_records": invocationRecordsSQL, "006_program_headers": programHeadersSQL, "007_fact_evidence": factEvidenceSQL,
	} {
		got := fmt.Sprintf("%x", sha256.Sum256([]byte(strings.ReplaceAll(sql, "\r\n", "\n"))))
		if got != migrationChecksums[name] {
			t.Errorf("%s checksum %s, want %s", name, got, migrationChecksums[name])
		}
	}
}

// 005 adds two tables and touches nothing else; its down migration drops exactly
// those tables and its ledger row, leaving every pre-existing row as it was, and the
// up migration re-applies cleanly afterwards.
func TestInvocationRecordsMigration(t *testing.T) {
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, DefaultDSN())
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	defer conn.Close(ctx)
	exec := func(sql string, args ...any) error {
		_, err := conn.Exec(ctx, sql, args...)
		return err
	}
	must := func(sql string) {
		t.Helper()
		if _, err := conn.Exec(ctx, sql, pgx.QueryExecModeSimpleProtocol); err != nil {
			t.Fatalf("%v\n%s", err, sql)
		}
	}
	count := func(sql string) int {
		t.Helper()
		var n int
		if err := conn.QueryRow(ctx, sql).Scan(&n); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
		return n
	}
	apply := func() {
		t.Helper()
		if err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			return applyMigration(ctx, tx, "005_invocation_records", invocationRecordsSQL)
		}); err != nil {
			t.Fatal(err)
		}
	}
	schema := pgx.Identifier{fmt.Sprintf("invocation_records_test_%d", time.Now().UnixNano())}.Sanitize()
	must("CREATE SCHEMA " + schema)
	defer func() { _, _ = conn.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE", pgx.QueryExecModeSimpleProtocol) }()
	must("SET search_path TO " + schema + ", public")
	must(schemaSQL)
	must("SET search_path TO " + schema)
	if err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		if err := migrateFindingReview(ctx, tx); err != nil {
			return err
		}
		return applyMigration(ctx, tx, "004_fact_confidence", factConfidenceSQL)
	}); err != nil {
		t.Fatal(err)
	}
	must(`INSERT INTO tasks (title, goal) VALUES ('fixture','transcripts');
		INSERT INTO explorations (task_id, goal) VALUES (1,'transcripts');
		INSERT INTO exploration_nodes (exploration_id, kind, state, payload, updated_at) VALUES
		(1,'intent','done','{"summary":"pre-005 intent"}','2020-01-01Z'),
		(1,'fact','inferred','{"summary":"pre-005 fact","confidence":"inferred"}','2020-01-01Z')`)
	snapshot := func() string {
		var s string
		if err := conn.QueryRow(ctx, `SELECT string_agg(id || ':' || kind || ':' || state || ':' || payload::text || ':' || updated_at::text, '|' ORDER BY id)
			FROM exploration_nodes`).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	before := snapshot()

	apply()
	apply() // idempotent: checksum verified, nothing re-run
	var saved string
	if err := conn.QueryRow(ctx, `SELECT sha256 FROM schema_migrations WHERE name='005_invocation_records'`).Scan(&saved); err != nil {
		t.Fatal(err)
	}
	if saved != migrationChecksums["005_invocation_records"] {
		t.Errorf("ledger checksum %s", saved)
	}
	if err := exec(`INSERT INTO invocation_records (task_id, exploration_id, iteration_id, role, prompt_text,
		response_text, model_name, started_at, finished_at) VALUES (1,1,42,'planner','sent','received','m',now(),now())`); err != nil {
		t.Fatal(err)
	}
	if err := exec(`INSERT INTO iteration_nodes (node_id, exploration_id, iteration_id) VALUES (1,1,42)`); err != nil {
		t.Fatal(err)
	}
	if exec(`INSERT INTO invocation_records (task_id, exploration_id, iteration_id, role, prompt_text, started_at, finished_at)
		VALUES (1,1,42,'operator','x',now(),now())`) == nil {
		t.Error("005 accepted an unknown role")
	}
	if exec(`INSERT INTO invocation_records (task_id, exploration_id, iteration_id, role, prompt_text, started_at, finished_at)
		VALUES (1,1,0,'worker','x',now(),now())`) == nil {
		t.Error("005 accepted iteration_id 0")
	}
	if snapshot() != before {
		t.Error("005 changed pre-existing nodes")
	}

	must(invocationRecordsDownSQL)
	if n := count(`SELECT count(*) FROM pg_tables WHERE schemaname=current_schema() AND tablename IN ('invocation_records','iteration_nodes')`); n != 0 {
		t.Errorf("down left %d of its tables", n)
	}
	if n := count(`SELECT count(*) FROM schema_migrations WHERE name='005_invocation_records'`); n != 0 {
		t.Error("down migration left its ledger row")
	}
	if n := count(`SELECT count(*) FROM schema_migrations`); n != 2 {
		t.Errorf("down touched other ledger rows: %d left, want 2", n)
	}
	if snapshot() != before || count(`SELECT count(*) FROM tasks`) != 1 || count(`SELECT count(*) FROM explorations`) != 1 {
		t.Error("down migration changed pre-existing rows")
	}
	apply() // re-apply after rollback
	if n := count(`SELECT count(*) FROM invocation_records`); n != 0 {
		t.Errorf("re-applied 005 has %d rows, want an empty table", n)
	}
}
