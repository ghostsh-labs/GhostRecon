package engine

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"ghost/agent"
	"ghost/db"
	"ghost/intake"
)

// sweepTask makes a disposable reasoning-only recon task and returns it with a cleanup.
func sweepTask(t *testing.T) (*db.DB, *intake.Result) {
	t.Helper()
	ctx := context.Background()
	store, err := db.Open(ctx, db.DefaultDSN())
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	res, err := intake.CreateTask(ctx, store, intake.Program{
		Name:    "sweep-test-" + t.Name(),
		InScope: []string{"*.example.com"},
	})
	if err != nil {
		store.Close()
		t.Fatalf("CreateTask: %v", err)
	}
	t.Cleanup(func() {
		_ = store.DeleteCompany(context.Background(), res.CompanyID)
		store.Close()
	})
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GHOST_CLAUDE_BIN", self)
	return store, res
}

// With the planner proposing nothing, the sweep drains in one round and completes —
// it does not loop forever on an empty frontier.
func TestReconSweepCompletesWhenFrontierEmpty(t *testing.T) {
	store, res := sweepTask(t)
	t.Setenv("GHOST_TEST_SWEEP", "empty")
	ctx := context.Background()
	if err := RunReconSweep(ctx, store, agent.Claude, res.TaskID); err != nil {
		t.Fatalf("empty-frontier sweep should finish cleanly, got: %v", err)
	}
	var status string
	if err := store.Pool.QueryRow(ctx, `SELECT status FROM tasks WHERE id=$1`, res.TaskID).Scan(&status); err != nil || status != "paused" {
		t.Fatalf("task status = %q (err %v), want paused", status, err)
	}
	if !sweepActivity(t, store, res.ExplorationID, "recon sweep complete") {
		t.Error("no 'recon sweep complete' activity was logged")
	}
}

// With the planner proposing an intent every round, the sweep stops at the round
// ceiling with a CeilingStop (a notice, not a failure) rather than running unbounded.
func TestReconSweepTripsRoundCeiling(t *testing.T) {
	store, res := sweepTask(t)
	t.Setenv("GHOST_TEST_SWEEP", "ceiling")
	ctx := context.Background()
	err := RunReconSweep(ctx, store, agent.Claude, res.TaskID)
	var ceil *CeilingStop
	if !errors.As(err, &ceil) {
		t.Fatalf("expected a CeilingStop, got: %v", err)
	}
	if !strings.Contains(ceil.Reason, "planner rounds") {
		t.Errorf("ceiling reason = %q, want it to name the planner-round ceiling", ceil.Reason)
	}
	// The sweep worked intents along the way: the graph has facts, and the task paused.
	nodes, _ := store.Nodes(ctx, res.ExplorationID)
	facts := 0
	for _, n := range nodes {
		if n.Kind == "fact" {
			facts++
		}
	}
	if facts == 0 {
		t.Error("ceiling sweep recorded no facts — it did not work any intent")
	}
	if !sweepActivity(t, store, res.ExplorationID, "Safety ceiling reached") {
		t.Error("the safety-ceiling warning was not logged to activity")
	}
}

func sweepActivity(t *testing.T, store *db.DB, expID int64, sub string) bool {
	t.Helper()
	acts, err := store.RecentActivity(context.Background(), expID, 0, 500)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range acts {
		if strings.Contains(a.Summary, sub) {
			return true
		}
	}
	return false
}
