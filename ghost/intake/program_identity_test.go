package intake

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"testing"
	"time"

	"ghost/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestProgramIdentityIntakeAndCorrection(t *testing.T) {
	ctx := context.Background()
	// Registry/audit rows deliberately outlive tasks. Keep this suite in its
	// own schema so an operator running it repeatedly accumulates no test data.
	conn, err := pgx.Connect(ctx, db.DefaultDSN())
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	defer conn.Close(ctx)
	schema := "identity_test_" + time.Now().Format("20060102150405000000000") + "_" + randSuffix()
	if _, err := conn.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := conn.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Error(err)
		}
	}()
	dsn, err := url.Parse(db.DefaultDSN())
	if err != nil {
		t.Fatal(err)
	}
	params := dsn.Query()
	params.Set("search_path", schema+",public")
	dsn.RawQuery = params.Encode()
	d, err := db.Open(ctx, dsn.String())
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	suffix := randSuffix()
	base := Program{Name: "registry-fixture-" + suffix, InScope: []string{"example.com"}, OutScope: []string{"excluded.example.com"}}
	create := func(choice *db.ProgramChoice) *Result {
		t.Helper()
		p := base
		p.Identity = choice
		r, err := CreateTask(ctx, d, p)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	first := db.ProgramChoice{Name: "Same display name", Platform: " HackerOne ", Reference: "https://HACKERONE.COM/fixture-" + suffix + "/",
		Aliases: []string{"https://hackerone.com/old-" + suffix}, VerifiedBy: "operator A"}
	a := create(&first)
	identity := func(task *Result) db.TaskIdentity {
		i, err := d.TaskIdentity(ctx, task.ExplorationID)
		if err != nil {
			t.Fatal(err)
		}
		return i
	}
	id := identity(a).ProgramID
	if id == 0 || identity(a).Reference != "https://hackerone.com/fixture-"+suffix {
		t.Fatal("missing normalized registry entry")
	}
	b := create(&db.ProgramChoice{ID: id, VerifiedBy: "operator B"})
	if identity(b).ProgramID != id || a.CompanyID == b.CompanyID {
		t.Fatal("repeat intake lost its separate company or program association")
	}
	second := first
	second.Reference = "https://hackerone.com/other-" + suffix
	second.Aliases = nil
	c := create(&second)
	newID := identity(c).ProgramID
	if newID == id {
		t.Fatal("display names merged distinct listings")
	}
	u := create(nil)
	node := func(task *Result, kind, state string) int64 {
		n, err := d.AddNode(ctx, task.ExplorationID, kind, state, map[string]string{"summary": "fixture"})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	want := []int64{node(u, "finding", "pending_review"), node(u, "finding", "legacy_confirmed")}
	node(u, "fact", "inferred") // a non-finding node; 007 requires stored evidence for confirmed facts
	node(b, "finding", "pending_review")
	link := func(choice db.ProgramChoice) error {
		return pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error { return db.LinkProgram(ctx, tx, u.TaskID, choice) })
	}
	if err := link(db.ProgramChoice{Name: "Private", Platform: "private", Reference: "ambiguous", VerifiedBy: "operator"}); !errors.Is(err, db.ErrProgramInput) {
		t.Fatalf("ambiguous private identity: %v", err)
	}
	count := func(sql string, args ...any) int {
		t.Helper()
		var n int
		if err := d.Pool.QueryRow(ctx, sql, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if identity(u).ProgramID != 0 || count("SELECT count(*) FROM verified_program_findings WHERE task_id=$1", u.TaskID) != 0 {
		t.Fatal("unverified findings exposed")
	}
	checkQueue := func(program int64) {
		rows, err := d.Pool.Query(ctx, `SELECT finding_id FROM finding_check_queue WHERE program_id=$1 ORDER BY finding_id`, program)
		if err != nil {
			t.Fatal(err)
		}
		got, err := pgx.CollectRows(rows, pgx.RowTo[int64])
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("queue=%v want=%v error=%v", got, want, err)
		}
	}
	if err := link(db.ProgramChoice{ID: id, VerifiedBy: "operator A"}); err != nil {
		t.Fatal(err)
	}
	checkQueue(id)
	if count("SELECT count(*) FROM verified_program_findings WHERE task_id=$1 AND program_id=$2", u.TaskID, id) != 2 {
		t.Fatal("wrong verified membership")
	}
	revision := func(id int64) int { return count("SELECT membership_revision FROM program_registry WHERE id=$1", id) }
	beforeOld, beforeNew := revision(id), revision(newID)
	if err := link(db.ProgramChoice{ID: newID, VerifiedBy: "stale session"}); !errors.Is(err, db.ErrStaleProgram) {
		t.Fatalf("stale correction accepted: %v", err)
	}
	if err := link(db.ProgramChoice{ExpectedID: id, ID: newID, VerifiedBy: "operator B"}); err != nil {
		t.Fatal(err)
	}
	checkQueue(newID)
	if count("SELECT count(*) FROM finding_check_queue WHERE program_id=$1", id) != 0 || revision(id) != beforeOld+1 || revision(newID) != beforeNew+1 {
		t.Fatal("correction did not invalidate both memberships")
	}
	if count(`SELECT count(*) FROM program_link_history WHERE task_id=$1 AND previous_program_id=$2 AND program_id=$3 AND verified_by='operator B' AND linked_at IS NOT NULL`, u.TaskID, id, newID) != 1 {
		t.Fatal("missing correction audit")
	}

	// A new primary reference conflicts with an existing alias. Every intake write,
	// including the new registry record, must roll back.
	before := count("SELECT count(*) FROM companies WHERE name=$1", base.Name)
	conflict := first
	conflict.Reference = first.Aliases[0]
	base.Identity = &conflict
	_, err = CreateTask(ctx, d, base)
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Code != "23505" || count("SELECT count(*) FROM companies WHERE name=$1", base.Name) != before {
		t.Fatalf("failed registry constraint did not roll back intake: %v", err)
	}

	// Two independent transactions claiming one normalized private reference.
	claim := db.ProgramChoice{Name: "Race", Platform: "private", Reference: "issuer/doc-" + suffix, VerifiedBy: "reviewer"}
	base.Identity = &claim
	start := make(chan struct{})
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() { <-start; _, e := CreateTask(ctx, d, base); results <- e }()
	}
	close(start)
	var success, collision int
	for i := 0; i < 2; i++ {
		e := <-results
		if e == nil {
			success++
		} else if errors.As(e, &pe) && pe.Code == "23505" {
			collision++
		} else {
			t.Fatalf("concurrent intake: %v", e)
		}
	}
	if success != 1 || collision != 1 {
		t.Fatalf("concurrent results %d/%d", success, collision)
	}
}
