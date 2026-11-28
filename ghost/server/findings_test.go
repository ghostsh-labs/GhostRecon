package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"ghost/db"
	"ghost/intake"
)

func reviewFixture(t *testing.T) (*db.DB, *intake.Result) {
	t.Helper()
	ctx := context.Background()
	d, err := db.Open(ctx, db.DefaultDSN())
	if err != nil {
		t.Skipf("Postgres unavailable: %v", err)
	}
	t.Cleanup(d.Close)
	task, err := intake.CreateTask(ctx, d, intake.Program{Name: "review fixture", InScope: []string{"example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.DeleteCompany(ctx, task.CompanyID); err != nil {
			t.Error(err)
		}
	})
	return d, task
}

func reviewNode(t *testing.T, d *db.DB, exp int64, state string) int64 {
	t.Helper()
	id, err := d.AddNode(context.Background(), exp, "finding", state, map[string]string{
		"summary": state + " example", "endpoint": "https://example.com/fixture",
		"excerpt": "fixture excerpt", "receipt": "fixture receipt",
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestAcceptFinding(t *testing.T) {
	ctx := context.Background()
	d, task := reviewFixture(t)
	_, other := reviewFixture(t)
	h := New(d).Handler()
	const valid = `{"reviewer":"  Fixture Reviewer  ","reproduction_attested":true,"note":"fixture note"}`
	post := func(h http.Handler, taskID, id int64, body string, want int) string {
		t.Helper()
		r := httptest.NewRequest("POST", fmt.Sprintf("/api/tasks/%d/findings/%d/accept", taskID, id), strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("accept #%d: HTTP %d, want %d (%s)", id, w.Code, want, w.Body.String())
		}
		return w.Body.String()
	}
	for _, state := range []string{"pending_review", "legacy_confirmed"} {
		id := reviewNode(t, d, task.ExplorationID, state)
		foreign := post(h, other.TaskID, id, valid, 404)
		if foreign != post(h, other.TaskID, 9223372036854775807, valid, 404) {
			t.Fatal("404 disclosed ownership")
		}
		for _, body := range []string{
			`{"reproduction_attested":true}`, `{"reviewer":"  ","reproduction_attested":true}`,
			`{"reviewer":"R","reproduction_attested":false}`, `{"reviewer":"R","reproduction_attested":true,"accepted_at":"2020-01-01"}`,
		} {
			post(h, task.TaskID, id, body, 400)
		}
		post(h, task.TaskID, id, valid, 204)
		post(h, task.TaskID, id, `{"reviewer":"Different","reproduction_attested":true}`, 409)
		var accepted bool
		err := d.Pool.QueryRow(ctx, `SELECT state='confirmed' AND submission_ready AND accepted_at IS NOT NULL
			AND reviewer='Fixture Reviewer' AND reproduction_attested FROM finding_reviews WHERE task_id=$1 AND finding_id=$2`,
			task.TaskID, id).Scan(&accepted)
		if err != nil || !accepted {
			t.Fatalf("bad acceptance from %s: %v", state, err)
		}
		var events int
		err = d.Pool.QueryRow(ctx, `SELECT count(*) FROM activity WHERE exploration_id=$1 AND node_id=$2
			AND kind='finding_accepted' AND worker='operator' AND detail='fixture note'`, task.ExplorationID, id).Scan(&events)
		if err != nil || events != 1 {
			t.Fatalf("got %d acceptance events: %v", events, err)
		}
	}
	id := reviewNode(t, d, task.ExplorationID, "dismissed")
	post(h, task.TaskID, id, valid, 409)

	// A connection-local check rejects the event after the finding update succeeds.
	cfg := d.Pool.Config()
	cfg.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if _, err := pool.Exec(ctx, `CREATE TEMP TABLE activity (LIKE activity INCLUDING DEFAULTS, CHECK (kind <> 'finding_accepted'))`); err != nil {
		t.Fatal(err)
	}
	id = reviewNode(t, d, task.ExplorationID, "pending_review")
	post(New(&db.DB{Pool: pool}).Handler(), task.TaskID, id, valid, 500)
	var rolledBack bool
	err = d.Pool.QueryRow(ctx, `SELECT state='pending_review' AND NOT submission_ready AND accepted_at IS NULL
		AND reviewer IS NULL AND reproduction_attested IS NULL FROM finding_reviews WHERE finding_id=$1`, id).Scan(&rolledBack)
	if err != nil || !rolledBack {
		t.Fatalf("failed event left partial acceptance: %v", err)
	}
}

func TestFindingReviewBrowser(t *testing.T) {
	if os.Getenv("GHOST_UI_TESTS") != "1" {
		t.Skip("set GHOST_UI_TESTS=1 with Python Playwright and Edge installed")
	}
	d, task := reviewFixture(t)
	for _, state := range []string{"pending_review", "legacy_confirmed", "dismissed"} {
		reviewNode(t, d, task.ExplorationID, state)
	}
	server := httptest.NewServer(New(d).Handler())
	defer server.Close()
	cmd := exec.Command("python", "testdata/review_browser.py", server.URL, fmt.Sprint(task.ExplorationID))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("browser fixture: %v\n%s", err, out)
	}
}
