package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ghost/db"
	"ghost/engine"
)

// postRun posts a run request with the given mode ("" sends {}), returning the recorder.
func postRun(t *testing.T, h http.Handler, taskID int64, mode string) *httptest.ResponseRecorder {
	t.Helper()
	body := "{}"
	if mode != "" {
		body = fmt.Sprintf(`{"mode":%q}`, mode)
	}
	r := httptest.NewRequest("POST", fmt.Sprintf("/api/tasks/%d/run", taskID), strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// waitIdle polls /api/state until no iteration is in flight for exp, returning the last
// state snapshot. The run goroutine finishes slightly after the 202, so a second run
// must wait for the tracker to clear.
func waitIdle(t *testing.T, h http.Handler, exp int64) map[string]any {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		r := httptest.NewRequest("GET", fmt.Sprintf("/api/state?exp=%d", exp), nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var s map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &s)
		if s["running_iteration_id"] == nil {
			return s
		}
		if time.Now().After(deadline) {
			t.Fatal("iteration never cleared")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// The run mode field routes to the right engine entry point: "step"/"" to a single
// iteration, "recon" to the sweep; an unknown mode is a 400 and runs nothing.
func TestRunModeDispatch(t *testing.T) {
	d, task := reviewFixture(t)
	var steps, sweeps atomic.Int64
	origI, origS := runIteration, runSweep
	t.Cleanup(func() { runIteration, runSweep = origI, origS })
	runIteration = func(ctx context.Context, d *db.DB, id int64) error { steps.Add(1); return nil }
	runSweep = func(ctx context.Context, d *db.DB, id int64) error { sweeps.Add(1); return nil }
	h := New(d).Handler()

	if w := postRun(t, h, task.TaskID, "step"); w.Code != 202 {
		t.Fatalf("step run = %d: %s", w.Code, w.Body)
	}
	waitIdle(t, h, task.ExplorationID)
	if w := postRun(t, h, task.TaskID, ""); w.Code != 202 { // default = single step
		t.Fatalf("default run = %d: %s", w.Code, w.Body)
	}
	waitIdle(t, h, task.ExplorationID)
	if w := postRun(t, h, task.TaskID, "recon"); w.Code != 202 {
		t.Fatalf("recon run = %d: %s", w.Code, w.Body)
	}
	waitIdle(t, h, task.ExplorationID)
	if w := postRun(t, h, task.TaskID, "bogus"); w.Code != 400 {
		t.Fatalf("unknown mode = %d, want 400: %s", w.Code, w.Body)
	}

	if steps.Load() != 2 || sweeps.Load() != 1 {
		t.Fatalf("dispatch: steps=%d sweeps=%d, want 2 and 1", steps.Load(), sweeps.Load())
	}
}

// A sweep that stops at a safety ceiling is surfaced as a notice, not an error, so the
// Attention panel can show it without flagging a failure.
func TestReconSweepCeilingIsNoticeNotError(t *testing.T) {
	d, task := reviewFixture(t)
	const reason = "Safety ceiling reached (500 requests) — run the sweep again to continue."
	origS := runSweep
	t.Cleanup(func() { runSweep = origS })
	runSweep = func(ctx context.Context, d *db.DB, id int64) error { return &engine.CeilingStop{Reason: reason} }
	h := New(d).Handler()

	if w := postRun(t, h, task.TaskID, "recon"); w.Code != 202 {
		t.Fatalf("recon run = %d: %s", w.Code, w.Body)
	}
	s := waitIdle(t, h, task.ExplorationID)
	if got, _ := s["last_completed_iteration_notice"].(string); got != reason {
		t.Errorf("notice = %q, want the ceiling reason", got)
	}
	if got, _ := s["last_completed_iteration_error"].(string); got != "" {
		t.Errorf("a ceiling stop was reported as an error: %q", got)
	}
}
