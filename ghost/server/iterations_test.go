package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ghost/db"
)

// TestRunControlBrowser drives the real embedded dashboard in Edge against a stubbed
// engine iteration. Opt-in like the review browser fixture.
func TestRunControlBrowser(t *testing.T) {
	if os.Getenv("GHOST_UI_TESTS") != "1" {
		t.Skip("set GHOST_UI_TESTS=1 with Python Playwright and Edge installed")
	}
	d, task := reviewFixture(t)
	var calls atomic.Int64
	origIter, origSweep := runIteration, runSweep
	t.Cleanup(func() { runIteration, runSweep = origIter, origSweep })
	runIteration = func(ctx context.Context, d *db.DB, taskID int64) error {
		delay := 300 * time.Millisecond
		if calls.Add(1) == 1 {
			delay = 6 * time.Second
		}
		time.Sleep(delay)
		return nil
	}
	// A recon sweep is a separate, quick stub: the fixture asserts the mode=recon POST
	// and the selector toggles; it is not counted against the single-step total.
	runSweep = func(ctx context.Context, d *db.DB, taskID int64) error {
		time.Sleep(300 * time.Millisecond)
		return nil
	}
	srv := httptest.NewServer(New(d).Handler())
	defer srv.Close()
	out, err := exec.Command("python", "testdata/run_page_fixture.py", srv.URL, fmt.Sprint(task.ExplorationID)).CombinedOutput()
	if err != nil {
		t.Fatalf("page fixture: %v\n%s", err, out)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if got := strings.TrimSpace(lines[len(lines)-1]); got != fmt.Sprintf("POSTS=%d", calls.Load()) {
		t.Fatalf("browser saw %q, stub ran %d iterations", got, calls.Load())
	}
	t.Logf("%s; stub iterations %d", lines[len(lines)-1], calls.Load())
}

func TestIterationTrackerAck(t *testing.T) {
	tr := newIterationTracker()
	if st := tr.status(7); st.Running != nil || st.LastCompleted != nil {
		t.Fatalf("unknown exploration reported %+v", st)
	}
	id, ok := tr.start(7)
	if !ok || id == 0 {
		t.Fatalf("start = %d, %t", id, ok)
	}
	if again, ok := tr.start(7); ok || again != id {
		t.Fatalf("second start while in flight = %d, %t; want refusal naming %d", again, ok, id)
	}
	other, ok := tr.start(8)
	if !ok || other == id {
		t.Fatalf("other exploration start = %d, %t", other, ok)
	}
	if st := tr.status(7); st.Running == nil || *st.Running != id || st.LastCompleted != nil {
		t.Fatalf("in-flight status %+v", st)
	}
	tr.finish(7, id+999, nil) // a stale or foreign ID must not complete the running one
	if st := tr.status(7); st.LastCompleted != nil {
		t.Fatalf("foreign finish completed: %+v", st)
	}
	tr.finish(7, id, errors.New("boom"))
	st := tr.status(7)
	if st.Running != nil || st.LastCompleted == nil || *st.LastCompleted != id || st.LastError != "boom" {
		t.Fatalf("completed status %+v", st)
	}
	next, ok := tr.start(7)
	if !ok || next <= id {
		t.Fatalf("restart after completion = %d, %t", next, ok)
	}
	tr.finish(7, next, nil)
	if st := tr.status(7); *st.LastCompleted != next || st.LastError != "" {
		t.Fatalf("success after error kept stale error: %+v", st)
	}
	// A new process never reissues an ID handed out earlier.
	time.Sleep(2 * time.Millisecond)
	if newIterationTracker().next <= next {
		t.Fatal("new tracker seeded below IDs already issued")
	}
}

type iterState struct {
	TaskStatus    string `json:"task_status"`
	Running       *int64 `json:"running_iteration_id"`
	LastCompleted *int64 `json:"last_completed_iteration_id"`
	LastError     string `json:"last_completed_iteration_error"`
}

func TestRunReportsIterationAck(t *testing.T) {
	d, task := reviewFixture(t)
	release := make(chan error)
	original := runIteration
	t.Cleanup(func() { runIteration = original })
	runIteration = func(ctx context.Context, d *db.DB, taskID int64) error { return <-release }
	h := New(d).Handler()

	post := func(want int) map[string]any {
		t.Helper()
		r := httptest.NewRequest("POST", fmt.Sprintf("/api/tasks/%d/run", task.TaskID), strings.NewReader("{}"))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var body map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		if w.Code != want {
			t.Fatalf("POST run = %d %s, want %d", w.Code, w.Body.String(), want)
		}
		return body
	}
	state := func() iterState {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", fmt.Sprintf("/api/state?exp=%d", task.ExplorationID), nil))
		var s iterState
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &s) != nil {
			t.Fatalf("GET state = %d %s", w.Code, w.Body.String())
		}
		return s
	}
	waitCompleted := func(id int64) iterState {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if s := state(); s.LastCompleted != nil && *s.LastCompleted == id {
				return s
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("iteration %d never reported complete", id)
		return iterState{}
	}

	// Before any run: the task reads paused/created with no iteration ID, which must
	// not count as an acknowledgement of anything.
	if err := d.SetTaskStatus(context.Background(), task.TaskID, "paused"); err != nil {
		t.Fatal(err)
	}
	if s := state(); s.TaskStatus != "paused" || s.LastCompleted != nil || s.Running != nil {
		t.Fatalf("stale paused task reported iteration IDs: %+v", s)
	}

	first := post(202)
	id := int64(first["iteration_id"].(float64))
	if id == 0 || first["status"] != "running" {
		t.Fatalf("POST run body %v", first)
	}
	s := state()
	if s.Running == nil || *s.Running != id || s.LastCompleted != nil {
		t.Fatalf("in-flight state %+v, want running %d and no completion", s, id)
	}
	// Re-entry: a second request while the first is in flight is refused.
	refused := post(409)
	if int64(refused["running_iteration_id"].(float64)) != id {
		t.Fatalf("409 body %v", refused)
	}

	release <- nil
	s = waitCompleted(id)
	if s.Running != nil || s.LastError != "" {
		t.Fatalf("completed state %+v", s)
	}

	// A stale completion (id) must not acknowledge the next iteration.
	second := int64(post(202)["iteration_id"].(float64))
	if second <= id {
		t.Fatalf("second iteration id %d not after %d", second, id)
	}
	if s := state(); *s.LastCompleted != id || *s.Running != second {
		t.Fatalf("second in flight: %+v", s)
	}
	release <- errors.New("planner engine error")
	s = waitCompleted(second)
	if s.LastError != "planner engine error" {
		t.Fatalf("error not reported with its iteration: %+v", s)
	}
}
