package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"

	"ghost/db"
	"ghost/intake"
)

// POST /api/tasks/{id}/headers stores validated headers for the task's program, shows
// them in /api/state, refuses credential/routing headers and cross-origin posts, and
// keeps programs separate.
func TestProgramHeadersEndpoint(t *testing.T) {
	d, a := reviewFixture(t)
	_, b := reviewFixture(t)
	h := New(d).Handler()
	post := func(task int64, body string, origin string, want int) string {
		t.Helper()
		r := httptest.NewRequest("POST", fmt.Sprintf("/api/tasks/%d/headers", task), strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if origin != "" {
			r.Header.Set("Origin", origin)
			r.Header.Set("Sec-Fetch-Site", "cross-site")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("POST headers task %d: %d, want %d (%s)", task, w.Code, want, w.Body)
		}
		return w.Body.String()
	}
	stateHeaders := func(exp int64) []map[string]string {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", fmt.Sprintf("/api/state?exp=%d", exp), nil))
		var s struct {
			Headers []map[string]string `json:"program_headers"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &s); err != nil || s.Headers == nil {
			t.Fatalf("state: %v %s", err, w.Body)
		}
		return s.Headers
	}

	if got := stateHeaders(a.ExplorationID); len(got) != 0 {
		t.Fatalf("new program has headers: %v", got)
	}
	post(a.TaskID, `{"headers":["X-HackerOne-Researcher: handle-a","User-Agent: ghost (h1: handle-a)"]}`, "", 200)
	got := stateHeaders(a.ExplorationID)
	if len(got) != 2 || got[0]["name"] != "X-HackerOne-Researcher" || got[0]["value"] != "handle-a" {
		t.Fatalf("state headers: %v", got)
	}
	if other := stateHeaders(b.ExplorationID); len(other) != 0 {
		t.Fatalf("headers leaked to another program: %v", other)
	}
	if body := post(a.TaskID, `{"headers":["Authorization: Bearer x"]}`, "", 400); !strings.Contains(body, "credentials") {
		t.Errorf("credential refusal message: %s", body)
	}
	post(a.TaskID, `{"headers":["X-Original-URL: /admin"]}`, "", 400)
	if len(stateHeaders(a.ExplorationID)) != 2 {
		t.Error("a refused update changed the saved headers")
	}
	post(a.TaskID, `{"headers":["X-HackerOne-Researcher: x"]}`, "https://evil.example", 403)
	post(999999999, `{"headers":[]}`, "", 404)
	post(a.TaskID, `{"headers":[]}`, "", 200)
	if len(stateHeaders(a.ExplorationID)) != 0 {
		t.Error("empty list did not clear headers")
	}
}

// Intake accepts headers with the program and refuses credential headers before
// writing anything.
func TestIntakeStoresProgramHeaders(t *testing.T) {
	d, _ := reviewFixture(t)
	ctx := context.Background()
	res, err := intake.CreateTask(ctx, d, intake.Program{Name: "headers intake fixture", InScope: []string{"example.com"},
		Headers: []string{"X-HackerOne-Researcher: intake-handle"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteCompany(ctx, res.CompanyID) })
	got, err := d.ExplorationHeaders(ctx, res.ExplorationID)
	if err != nil || len(got) != 1 || got[0].Value != "intake-handle" {
		t.Fatalf("intake headers: %+v %v", got, err)
	}
	var before, after int
	_ = d.Pool.QueryRow(ctx, `SELECT count(*) FROM companies`).Scan(&before)
	if _, err := intake.CreateTask(ctx, d, intake.Program{Name: "bad headers fixture", InScope: []string{"example.com"},
		Headers: []string{"Cookie: session=1"}}); err == nil {
		t.Fatal("intake accepted a credential header")
	}
	_ = d.Pool.QueryRow(ctx, `SELECT count(*) FROM companies`).Scan(&after)
	if after != before {
		t.Error("refused intake still wrote a program")
	}
}

// TestProgramHeadersBrowser drives the Researcher headers card in the Program scope
// panel: empty-state warning, refusal message, save, list, persistence across refresh.
func TestProgramHeadersBrowser(t *testing.T) {
	if os.Getenv("GHOST_UI_TESTS") != "1" {
		t.Skip("set GHOST_UI_TESTS=1 with Python Playwright and Edge installed")
	}
	d, task := reviewFixture(t)
	hs := httptest.NewServer(New(d).Handler())
	defer hs.Close()
	out, err := exec.Command("python", "testdata/headers_browser.py", hs.URL, fmt.Sprint(task.ExplorationID)).CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatalf("headers browser fixture: %v", err)
	}
}

// TestUIPolishBrowser drives the UI polish 3a layout: neutral flat surfaces, no focus
// frame on <main>, the one-row run toolbar, per-role Agents now rows, and the
// conversation pane's default size, Expand/Collapse, keyboard resize and persistence.
func TestUIPolishBrowser(t *testing.T) {
	if os.Getenv("GHOST_UI_TESTS") != "1" {
		t.Skip("set GHOST_UI_TESTS=1 with Python Playwright and Edge installed")
	}
	d, task := reviewFixture(t)
	ctx := context.Background()
	for _, a := range []db.Activity{
		{ExplorationID: task.ExplorationID, Worker: "planner", Kind: "text", Summary: "ui3a planner event"},
		{ExplorationID: task.ExplorationID, Worker: "worker", Kind: "text", Summary: "ui3a worker event 1"},
		{ExplorationID: task.ExplorationID, Worker: "worker", Kind: "text", Summary: "ui3a worker event 2"},
	} {
		if _, err := d.LogActivity(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	hs := httptest.NewServer(New(d).Handler())
	defer hs.Close()
	out, err := exec.Command("python", "testdata/ui3a_browser.py", hs.URL, fmt.Sprint(task.ExplorationID)).CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatalf("UI polish browser fixture: %v", err)
	}
}
