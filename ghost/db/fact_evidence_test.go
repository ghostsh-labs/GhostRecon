package db

import (
	"context"
	_ "embed"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

//go:embed migrations/007_fact_evidence.down.sql
var factEvidenceDownSQL string

// 007: http_exchanges, and a trigger that refuses a confirmed fact without a stored
// response of the same exploration whose hash the fact repeats. Pre-existing rows are
// untouched; the down migration drops exactly what 007 added.
func TestFactEvidenceMigration(t *testing.T) {
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, DefaultDSN())
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	defer conn.Close(ctx)
	exec := func(sql string, args ...any) error { _, err := conn.Exec(ctx, sql, args...); return err }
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
			return applyMigration(ctx, tx, "007_fact_evidence", factEvidenceSQL)
		}); err != nil {
			t.Fatal(err)
		}
	}
	schema := pgx.Identifier{fmt.Sprintf("fact_evidence_test_%d", time.Now().UnixNano())}.Sanitize()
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
	must(`INSERT INTO tasks (title, goal) VALUES ('a','g'), ('b','g');
		INSERT INTO explorations (task_id, goal) VALUES (1,'g'), (2,'g');
		INSERT INTO exploration_nodes (exploration_id, kind, state, payload, updated_at) VALUES
		(1,'fact','confirmed','{"summary":"pre-007 confirmed fact"}','2020-01-01Z')`)
	snapshot := func() string {
		var s string
		if err := conn.QueryRow(ctx, `SELECT string_agg(id || ':' || state || ':' || payload::text || ':' || updated_at::text, '|' ORDER BY id) FROM exploration_nodes`).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	before := snapshot()

	apply()
	apply() // idempotent
	var saved string
	if err := conn.QueryRow(ctx, `SELECT sha256 FROM schema_migrations WHERE name='007_fact_evidence'`).Scan(&saved); err != nil || saved != migrationChecksums["007_fact_evidence"] {
		t.Fatalf("ledger checksum %q, %v", saved, err)
	}
	if snapshot() != before {
		t.Fatal("007 changed pre-existing nodes")
	}
	sha := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	ins := func(exp int, url string, status int, errText, hash string) int64 {
		t.Helper()
		var id int64
		if err := conn.QueryRow(ctx, `INSERT INTO http_exchanges (task_id, exploration_id, method, url, status, error_text, response_sha256)
			VALUES ($1,$1,'GET',$2,$3,$4,$5) RETURNING id`, exp, url, status, errText, hash).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	good := ins(1, "https://app.example.com/", 200, "", sha)
	failed := ins(1, "https://app.example.com/down", 0, "timeout", "")
	foreign := ins(2, "https://app.example.com/", 200, "", sha)
	fact := func(payload string) error {
		return exec(`INSERT INTO exploration_nodes (exploration_id, kind, state, payload) VALUES (1,'fact','confirmed',$1::jsonb)`, payload)
	}
	if err := fact(fmt.Sprintf(`{"summary":"ok","evidence_exchange_id":"%d","evidence_sha256":"%s"}`, good, sha)); err != nil {
		t.Fatalf("grounded confirmed fact refused: %v", err)
	}
	for name, payload := range map[string]string{
		"no reference":        `{"summary":"x"}`,
		"non-numeric id":      `{"summary":"x","evidence_exchange_id":"1 OR 1=1","evidence_sha256":"` + sha + `"}`,
		"missing exchange":    `{"summary":"x","evidence_exchange_id":"999999","evidence_sha256":"` + sha + `"}`,
		"hash mismatch":       fmt.Sprintf(`{"summary":"x","evidence_exchange_id":"%d","evidence_sha256":"%s"}`, good, "c"+sha[1:]),
		"no response":         fmt.Sprintf(`{"summary":"x","evidence_exchange_id":"%d","evidence_sha256":""}`, failed),
		"another exploration": fmt.Sprintf(`{"summary":"x","evidence_exchange_id":"%d","evidence_sha256":"%s"}`, foreign, sha),
	} {
		if fact(payload) == nil {
			t.Errorf("%s: confirmed fact accepted", name)
		}
	}
	if err := exec(`INSERT INTO exploration_nodes (exploration_id, kind, state, payload) VALUES (1,'fact','inferred','{"summary":"no evidence needed"}')`); err != nil {
		t.Errorf("inferred fact refused: %v", err)
	}
	if exec(`UPDATE exploration_nodes SET state='confirmed' WHERE payload->>'summary'='no evidence needed'`) == nil {
		t.Error("promotion to confirmed without evidence accepted")
	}
	if err := exec(`UPDATE exploration_nodes SET updated_at=now() WHERE payload->>'summary'='pre-007 confirmed fact'`); err != nil {
		t.Errorf("unrelated update of a legacy confirmed fact refused: %v", err)
	}
	if exec(`INSERT INTO http_exchanges (task_id, exploration_id, method, url) VALUES (1,1,'POST','https://x.example/')`) == nil {
		t.Error("non-GET exchange accepted")
	}
	if exec(`INSERT INTO http_exchanges (task_id, exploration_id, method, url, status) VALUES (1,1,'GET','https://x.example/',200)`) == nil {
		t.Error("response without a hash accepted")
	}

	must(factEvidenceDownSQL)
	if n := count(`SELECT count(*) FROM pg_tables WHERE schemaname=current_schema() AND tablename='http_exchanges'`); n != 0 {
		t.Error("down left http_exchanges")
	}
	if n := count(`SELECT count(*) FROM pg_trigger tg JOIN pg_class c ON c.oid=tg.tgrelid
		JOIN pg_namespace ns ON ns.oid=c.relnamespace WHERE tg.tgname='trg_fact_evidence' AND ns.nspname=current_schema()`); n != 0 {
		t.Error("down left the trigger")
	}
	if n := count(`SELECT count(*) FROM schema_migrations WHERE name='007_fact_evidence'`); n != 0 {
		t.Error("down left its ledger row")
	}
	if err := exec(`INSERT INTO exploration_nodes (exploration_id, kind, state, payload) VALUES (1,'fact','confirmed','{"summary":"after down"}')`); err != nil {
		t.Errorf("down did not remove the check: %v", err)
	}
	apply()
	if n := count(`SELECT count(*) FROM http_exchanges`); n != 0 {
		t.Errorf("re-applied table not empty: %d", n)
	}
}
