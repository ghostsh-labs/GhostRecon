package db

import (
	"context"
	_ "embed"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

//go:embed migrations/006_program_headers.down.sql
var programHeadersDownSQL string

// 006 adds company_headers and touches nothing else; its CHECK constraints refuse
// credential, routing and malformed headers; the down migration drops exactly that
// table and its ledger row; the up migration re-applies cleanly afterwards.
func TestProgramHeadersMigration(t *testing.T) {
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
			return applyMigration(ctx, tx, "006_program_headers", programHeadersSQL)
		}); err != nil {
			t.Fatal(err)
		}
	}
	schema := pgx.Identifier{fmt.Sprintf("program_headers_test_%d", time.Now().UnixNano())}.Sanitize()
	must("CREATE SCHEMA " + schema)
	defer func() { _, _ = conn.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE", pgx.QueryExecModeSimpleProtocol) }()
	must("SET search_path TO " + schema + ", public")
	must(schemaSQL)
	must("SET search_path TO " + schema)
	if err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		if err := migrateFindingReview(ctx, tx); err != nil {
			return err
		}
		return applyMigration(ctx, tx, "005_invocation_records", invocationRecordsSQL)
	}); err != nil {
		t.Fatal(err)
	}
	must(`INSERT INTO companies (name) VALUES ('fixture a'), ('fixture b')`)
	snapshot := func() string {
		var s string
		if err := conn.QueryRow(ctx, `SELECT string_agg(id || ':' || name || ':' || updated_at::text, '|' ORDER BY id) FROM companies`).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	before := snapshot()

	apply()
	apply() // idempotent
	var saved string
	if err := conn.QueryRow(ctx, `SELECT sha256 FROM schema_migrations WHERE name='006_program_headers'`).Scan(&saved); err != nil {
		t.Fatal(err)
	}
	if saved != migrationChecksums["006_program_headers"] {
		t.Errorf("ledger checksum %s", saved)
	}
	if err := exec(`INSERT INTO company_headers (company_id, name, value) VALUES (1,'X-HackerOne-Researcher','fixture')`); err != nil {
		t.Fatalf("valid header refused: %v", err)
	}
	if exec(`INSERT INTO company_headers (company_id, name, value) VALUES (1,'x-hackerone-researcher','dup')`) == nil {
		t.Error("006 accepted the same header name twice for one program (case-insensitive)")
	}
	if err := exec(`INSERT INTO company_headers (company_id, name, value) VALUES (2,'X-HackerOne-Researcher','other')`); err != nil {
		t.Errorf("same name for a different program refused: %v", err)
	}
	for _, bad := range [][2]string{
		{"Authorization", "Bearer x"}, {"Cookie", "a=b"}, {"X-Api-Key", "k"}, {"X-Auth-Token", "t"},
		{"Host", "evil.example"}, {"X-Forwarded-For", "1.2.3.4"}, {"X-Original-URL", "/admin"},
		{"X-HTTP-Method-Override", "DELETE"}, {"Bad Name", "v"}, {"X-Ok", ""}, {"X-Ok", "line1\nline2"},
	} {
		if exec(`INSERT INTO company_headers (company_id, name, value) VALUES (2,$1,$2)`, bad[0], bad[1]) == nil {
			t.Errorf("006 accepted forbidden header %q: %q", bad[0], bad[1])
		}
	}
	if snapshot() != before {
		t.Error("006 changed pre-existing companies")
	}
	must(`DELETE FROM companies WHERE id=1`)
	if n := count(`SELECT count(*) FROM company_headers WHERE company_id=1`); n != 0 {
		t.Error("headers outlived their program")
	}

	must(programHeadersDownSQL)
	if n := count(`SELECT count(*) FROM pg_tables WHERE schemaname=current_schema() AND tablename='company_headers'`); n != 0 {
		t.Error("down left company_headers")
	}
	if n := count(`SELECT count(*) FROM schema_migrations WHERE name='006_program_headers'`); n != 0 {
		t.Error("down left its ledger row")
	}
	if n := count(`SELECT count(*) FROM schema_migrations WHERE name='005_invocation_records'`); n != 1 {
		t.Error("down touched an earlier ledger row")
	}
	apply()
	if n := count(`SELECT count(*) FROM company_headers`); n != 0 {
		t.Errorf("re-applied table not empty: %d", n)
	}
}
