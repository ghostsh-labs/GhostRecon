package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"ghost/agent"
	"ghost/db"
	"ghost/intake"
)

// Stand in for the planner CLI in the positive RunOnce fixture. No model or
// network is involved. The worker's gated request path has a separate fixture.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "--print" {
		if os.Getenv("GHOST_TEST_EMPTY_PLAN") == "1" {
			fmt.Println(`{"result":"[]"}`)
			return
		}
		// Recon-sweep fixtures: answer by role. The planner either proposes one in-scope
		// intent every round ("ceiling", to drive the round breaker) or nothing ("empty",
		// to drain immediately); the reasoning worker records one inferred fact so the
		// intent completes and the next round runs.
		if mode := os.Getenv("GHOST_TEST_SWEEP"); mode != "" {
			if strings.Contains(systemArg(), "PLANNER") {
				if mode == "empty" {
					fmt.Println(`{"result":"[]"}`)
				} else {
					fmt.Println(`{"result":"[{\"summary\":\"https://a.example.com/ enumerate the exposed surface here\"}]"}`)
				}
				return
			}
			fmt.Println(`{"result":"{\"fact\":{\"summary\":\"noted\",\"detail\":\"d\",\"confidence\":\"inferred\",\"source\":\"inference\"}}"}`)
			return
		}
	}
	os.Exit(m.Run())
}

// systemArg returns the value passed after --system-prompt in this process's args, so a
// stubbed CLI can answer differently for the planner and the worker.
func systemArg() string {
	for i, a := range os.Args {
		if a == "--system-prompt" && i+1 < len(os.Args) {
			return os.Args[i+1]
		}
	}
	return ""
}

func TestRunOnceRequiresReadableLiveTaskTargets(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, db.DefaultDSN())
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	defer store.Close()
	task, err := intake.CreateTask(ctx, store, intake.Program{Name: "task-boundary-test", InScope: []string{"*.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.DeleteCompany(ctx, task.CompanyID); err != nil {
			t.Error(err)
		}
	}()
	targets, err := store.TaskTargets(ctx, task.TaskID)
	if err != nil || !slices.Equal(targets, []db.TaskTarget{{Kind: "root_domain", Value: "example.com"}}) {
		t.Fatalf("intake did not retain the exact task host: %+v, %v", targets, err)
	}

	// Shadow task_scope only on this test connection. Empty and broken reads
	// exercise the production RunOnce path without changing the shared table.
	cfg := store.Pool.Config()
	cfg.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	isolated := &db.DB{Pool: pool}
	if _, err := pool.Exec(ctx, `CREATE TEMP TABLE task_scope (id bigint, task_id bigint, kind text, value text)`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO pg_temp.task_scope VALUES (1,$1,'subdomain','*.example.com')`, task.TaskID+1); err != nil {
		t.Fatal(err)
	}
	oldLive := agent.LiveFetch
	agent.LiveFetch = true
	defer func() { agent.LiveFetch = oldLive }()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GHOST_TEST_EMPTY_PLAN", "1")
	t.Setenv("GHOST_CLAUDE_BIN", self)
	identity, err := store.TaskIdentity(ctx, task.ExplorationID)
	if err != nil || identity.ProgramID != 0 {
		t.Fatalf("expected unlinked task: %+v, %v", identity, err)
	}
	if err := RunOnce(ctx, store, agent.Claude, task.TaskID); err != nil {
		t.Fatalf("unlinked task with saved scope could not run: %v", err)
	}
	var completed bool
	if err := store.Pool.QueryRow(ctx, `SELECT status='paused' AND EXISTS(SELECT 1 FROM activity WHERE exploration_id=$2 AND summary='no open intent to work this iteration') FROM tasks WHERE id=$1`, task.TaskID, task.ExplorationID).Scan(&completed); err != nil || !completed {
		t.Fatalf("live iteration did not complete: %v", err)
	}
	if err := store.SetTaskStatus(ctx, task.TaskID, "created"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GHOST_CLAUDE_BIN", filepath.Join(t.TempDir(), "absent-cli"))
	if err := RunOnce(ctx, isolated, agent.Claude, task.TaskID); err == nil || !strings.Contains(err.Error(), "requires a recorded task target") {
		t.Fatalf("empty legacy scope (another task has a wildcard): %v", err)
	}
	if _, err := pool.Exec(ctx, `ALTER TABLE pg_temp.task_scope RENAME COLUMN value TO unavailable`); err != nil {
		t.Fatal(err)
	}
	err = RunOnce(ctx, isolated, agent.Claude, task.TaskID)
	var queryErr *pgconn.PgError
	if !errors.As(err, &queryErr) || queryErr.Code != "42703" || !strings.Contains(err.Error(), "read task targets") {
		t.Fatalf("expected a task-target lookup failure: %v", err)
	}
	var status string
	if err := pool.QueryRow(ctx, `SELECT status FROM tasks WHERE id=$1`, task.TaskID).Scan(&status); err != nil || status != "created" {
		t.Fatalf("step advanced despite missing scope: status=%q, err=%v", status, err)
	}
}
