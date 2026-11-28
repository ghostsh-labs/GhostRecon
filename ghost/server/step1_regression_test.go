package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ghost/agent"
	"ghost/db"
	"ghost/intake"
)

// Code-review finding: in live mode a task with no saved target can never run (the
// Phase 1 gate in engine.RunOnce is correct), but handleRun answered 202 and the
// reason only reached the server log. The operator must get the reason in the
// response, and the request must not start a background iteration.
func TestRunReportsMissingLiveTargetInsteadOfAccepting(t *testing.T) {
	ctx := context.Background()
	d, err := db.Open(ctx, db.DefaultDSN())
	if err != nil {
		t.Skipf("Postgres unavailable: %v", err)
	}
	defer d.Close()
	task, err := intake.CreateTask(ctx, d, intake.Program{Name: "targetless-run-fixture",
		InScope: []string{"example.com"},
		Goal:    "[targetless] Summarize the program policy and list the operator questions it leaves open."})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteCompany(ctx, task.CompanyID)

	prev := agent.LiveFetch
	agent.LiveFetch = true
	defer func() { agent.LiveFetch = prev }()

	r := httptest.NewRequest("POST", fmt.Sprintf("/api/tasks/%d/run", task.TaskID), strings.NewReader("{}"))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	New(d).Handler().ServeHTTP(w, r)
	if w.Code != http.StatusConflict {
		t.Fatalf("run without a saved task target: got %d %s, want 409 with the reason", w.Code, w.Body)
	}
	var body map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if !strings.Contains(body["error"], "task target") {
		t.Fatalf("409 does not name the missing task target: %q", body["error"])
	}
	var status string
	if err := d.Pool.QueryRow(ctx, `SELECT status FROM tasks WHERE id=$1`, task.TaskID).Scan(&status); err != nil || status == "running" {
		t.Fatalf("refused run still started the task: status=%q err=%v", status, err)
	}
}

func TestRunMissingTaskIs404(t *testing.T) {
	d, err := db.Open(context.Background(), db.DefaultDSN())
	if err != nil {
		t.Skipf("Postgres unavailable: %v", err)
	}
	defer d.Close()
	r := httptest.NewRequest("POST", "/api/tasks/987654321/run", strings.NewReader("{}"))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	New(d).Handler().ServeHTTP(w, r)
	if w.Code != http.StatusNotFound {
		t.Fatalf("run for a nonexistent task: got %d %s, want 404", w.Code, w.Body)
	}
}

// Code-review finding (pre-existing): a cross-site page could POST to the local API
// and start an iteration. Every state-changing route must refuse cross-site requests
// and simple (non-JSON) bodies. These requests are refused before any handler or
// database work, so no Postgres is needed.
func TestStateChangingRoutesRefuseCrossSiteRequests(t *testing.T) {
	h := New(nil).Handler()
	routes := []string{"/api/tasks/1/run", "/api/intake", "/api/intake/parse",
		"/api/tasks/1/program", "/api/tasks/1/findings/1/accept"}
	cases := []struct {
		name    string
		headers map[string]string
		want    int
	}{
		{"no-cors fetch from another site", map[string]string{"Sec-Fetch-Site": "cross-site", "Content-Type": "text/plain"}, http.StatusForbidden},
		{"foreign Origin with JSON", map[string]string{"Origin": "https://evil.example", "Content-Type": "application/json"}, http.StatusForbidden},
		{"same-site but not same-origin", map[string]string{"Sec-Fetch-Site": "same-site", "Content-Type": "application/json"}, http.StatusForbidden},
		{"bare POST without JSON (old browser, no fetch metadata)", map[string]string{}, http.StatusUnsupportedMediaType},
		{"form post", map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, http.StatusUnsupportedMediaType},
	}
	for _, route := range routes {
		for _, c := range cases {
			r := httptest.NewRequest("POST", route, strings.NewReader("{}"))
			r.Host = "127.0.0.1:8787"
			for k, v := range c.headers {
				r.Header.Set(k, v)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != c.want {
				t.Errorf("%s %s: got %d, want %d", route, c.name, w.Code, c.want)
			}
		}
	}
}

// /api/state for an exploration that does not exist is 404, not a 500 that the
// dashboard retries forever.
func TestStateMissingExplorationIs404(t *testing.T) {
	d, err := db.Open(context.Background(), db.DefaultDSN())
	if err != nil {
		t.Skipf("Postgres unavailable: %v", err)
	}
	defer d.Close()
	w := httptest.NewRecorder()
	New(d).Handler().ServeHTTP(w, httptest.NewRequest("GET", "/api/state?exp=987654321", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("missing exploration: got %d %s, want 404", w.Code, w.Body)
	}
}
