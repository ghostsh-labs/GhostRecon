package db_test

import (
	"context"
	"strconv"
	"testing"
	"time"

	"ghost/db"
	"ghost/intake"
)

func hookFixture(t *testing.T, linked bool) (*db.DB, *intake.Result, int64) {
	t.Helper()
	ctx := context.Background()
	d, err := db.Open(ctx, db.DefaultDSN())
	if err != nil {
		t.Fatalf("fixture database: %v", err)
	}
	t.Cleanup(d.Close)
	s := strconv.FormatInt(time.Now().UnixNano()%1e9, 10)
	p := intake.Program{Name: "writer-hook-" + s, InScope: []string{"app.example.com"}}
	if linked {
		p.Identity = &db.ProgramChoice{Name: "Hook " + s, Platform: "private", Reference: "fixture/hook-" + s, VerifiedBy: "fixture"}
	}
	res, err := intake.CreateTask(ctx, d, p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteCompany(context.Background(), res.CompanyID) })
	var program int64
	_ = d.Pool.QueryRow(ctx, `SELECT coalesce(program_id,0) FROM companies WHERE id=$1`, res.CompanyID).Scan(&program)
	return d, res, program
}

func TestPendingFindingQueuedInSameTransaction(t *testing.T) {
	ctx := context.Background()
	d, res, program := hookFixture(t, true)
	id, err := d.AddPendingFinding(ctx, res.ExplorationID, map[string]any{"summary": "linked finding"})
	if err != nil {
		t.Fatal(err)
	}
	var n int
	var queuedProgram int64
	var state string
	if err := d.Pool.QueryRow(ctx, `SELECT count(*), max(program_id), max(state) FROM finding_check_queue WHERE finding_id=$1`, id).
		Scan(&n, &queuedProgram, &state); err != nil || n != 1 || queuedProgram != program || state != "queued" {
		t.Fatalf("queue rows=%d program=%d state=%q err=%v; want one queued row for program %d", n, queuedProgram, state, err, program)
	}
}

func TestPendingFindingUnlinkedIsNotQueued(t *testing.T) {
	ctx := context.Background()
	d, res, _ := hookFixture(t, false)
	id, err := d.AddPendingFinding(ctx, res.ExplorationID, map[string]any{"summary": "unlinked finding"})
	if err != nil {
		t.Fatal(err)
	}
	var n int
	_ = d.Pool.QueryRow(ctx, `SELECT count(*) FROM finding_check_queue WHERE finding_id=$1`, id).Scan(&n)
	if n != 0 {
		t.Fatalf("unverified program finding was queued")
	}
}

// If the queue insert fails, the finding is not saved either.
func TestPendingFindingRollsBackWithQueueFailure(t *testing.T) {
	ctx := context.Background()
	d, res, _ := hookFixture(t, true)
	marker := "rollback-marker-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	for _, q := range []string{
		`CREATE OR REPLACE FUNCTION fixture_fail_queue() RETURNS trigger LANGUAGE plpgsql AS $$
		 BEGIN RAISE EXCEPTION 'fixture: queue insert refused'; END $$`,
		`CREATE TRIGGER fixture_fail_queue BEFORE INSERT ON finding_check_queue FOR EACH ROW EXECUTE FUNCTION fixture_fail_queue()`,
	} {
		if _, err := d.Pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	defer func() {
		_, _ = d.Pool.Exec(ctx, `DROP TRIGGER IF EXISTS fixture_fail_queue ON finding_check_queue`)
		_, _ = d.Pool.Exec(ctx, `DROP FUNCTION IF EXISTS fixture_fail_queue()`)
	}()
	if _, err := d.AddPendingFinding(ctx, res.ExplorationID, map[string]any{"summary": marker}); err == nil {
		t.Fatal("queue failure was not reported")
	}
	var n int
	_ = d.Pool.QueryRow(ctx, `SELECT count(*) FROM exploration_nodes WHERE payload->>'summary'=$1`, marker).Scan(&n)
	if n != 0 {
		t.Fatalf("finding committed without its duplicate-check request (%d rows)", n)
	}
}
