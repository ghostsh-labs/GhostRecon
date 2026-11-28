package db

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// Opt in only on a disposable pre-002 restore. No task data is logged.
func TestSevenTaskIdentityMigration(t *testing.T) {
	name := os.Getenv("GHOST_SEVEN_TASK_FIXTURE")
	if !strings.HasPrefix(name, "ghost_id_seven_") {
		t.Skip("requires a disposable seven-task restore")
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, DefaultDSN())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var actual string
	if err := conn.QueryRow(ctx, "SELECT current_database()").Scan(&actual); err != nil || actual != name {
		t.Fatal("fixture name mismatch")
	}
	var total, cols int
	if err := conn.QueryRow(ctx, `SELECT (SELECT count(*) FROM tasks),(SELECT count(*) FROM information_schema.columns
		WHERE table_schema=current_schema() AND table_name='companies' AND column_name='program_id')`).Scan(&total, &cols); err != nil || total != 7 || cols != 0 {
		t.Fatalf("unexpected pre-migration fixture %d tasks %d columns: %v", total, cols, err)
	}
	t.Log("before: 7 tasks, no registry column, 0 linked / 7 unlinked")
	// Compare the actual stored scope rows, targets and rules before migration,
	// after migration, and after exercising links, without printing their values.
	const boundaries = `SELECT md5(jsonb_build_array(
		(SELECT jsonb_agg(s ORDER BY id) FROM company_scope s),
		(SELECT jsonb_agg(s ORDER BY id) FROM task_scope s),
		(SELECT jsonb_agg(s ORDER BY id) FROM task_constraints s))::text)`
	var before string
	if err := conn.QueryRow(ctx, boundaries).Scan(&before); err != nil {
		t.Fatal(err)
	}
	store, err := Open(ctx, DefaultDSN())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var unlinked, linked int
	if err := conn.QueryRow(ctx, `SELECT count(*) FILTER(WHERE program_id IS NULL),count(program_id)
		FROM tasks t LEFT JOIN companies c ON c.id=t.company_id`).Scan(&unlinked, &linked); err != nil || unlinked != 7 || linked != 0 {
		t.Fatalf("post-migration %d unlinked, %d linked: %v", unlinked, linked, err)
	}
	t.Log("after: 7 tasks, 0 linked / 7 unlinked")
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	rows, err := tx.Query(ctx, "SELECT id FROM tasks ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		t.Fatal(err)
	}
	choice := ProgramChoice{Name: "Fixture", Platform: "private", Reference: "fixture/authorization", VerifiedBy: "fixture"}
	for _, id := range ids {
		if err := LinkProgram(ctx, tx, id, choice); err != nil {
			t.Fatal(err)
		}
		if err := tx.QueryRow(ctx, `SELECT program_id FROM companies c JOIN tasks t ON t.company_id=c.id WHERE t.id=$1`, id).Scan(&choice.ID); err != nil {
			t.Fatal(err)
		}
	}
	var after string
	if err := tx.QueryRow(ctx, boundaries).Scan(&after); err != nil || before != after {
		t.Fatalf("migration or linking changed saved fetch boundaries or rules: %v", err)
	}
}
