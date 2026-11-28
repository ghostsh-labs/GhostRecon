package intake

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ghost/db"
)

// testDB opens the default Postgres; the whole integration test is skipped when no
// database is reachable, so `go test ./...` stays green without one.
func testDB(t *testing.T) *db.DB {
	t.Helper()
	d, err := db.Open(context.Background(), db.DefaultDSN())
	if err != nil {
		t.Skipf("no Postgres reachable, skipping integration test: %v", err)
	}
	return d
}

func randSuffix() string { return strconv.FormatInt(time.Now().UnixNano()%1000000000, 10) }

func TestIntakeRejectsExcludedPrimaryBeforeSaving(t *testing.T) {
	p := Program{
		Name:     "scope-review",
		InScope:  []string{"*.example.com"},
		OutScope: []string{"internal.example.com"},
		Goal:     "Review the published boundary for internal.example.com and document the program policy for the operator.",
	}
	if _, err := CreateTask(context.Background(), nil, p); err == nil || !strings.Contains(err.Error(), "explicitly excluded") {
		t.Fatalf("expected excluded primary target to be rejected before storage, got %v", err)
	}
}

func TestIntakeRollsBackUnwritablePolicy(t *testing.T) {
	ctx := context.Background()
	d := testDB(t)
	defer d.Close()
	p := Program{Name: "rollback-" + randSuffix(), InScope: []string{"example.com"}, Rules: []string{"deny: bad\x00rule"}}
	if _, err := CreateTask(ctx, d, p); err == nil {
		t.Fatal("expected PostgreSQL to reject a rule containing a null byte")
	}
	var exists bool
	if err := d.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM companies WHERE name=$1)`, p.Name).Scan(&exists); err != nil || exists {
		t.Fatalf("partial intake after rule failure: exists=%v err=%v", exists, err)
	}
}

func TestCreateTaskIntegration(t *testing.T) {
	ctx := context.Background()
	d := testDB(t)
	defer d.Close()

	p := Program{
		Name:     "ghost-selftest-" + randSuffix(),
		Platform: "hackerone",
		InScope:  []string{"*.example.com", "api.example.com"},
		OutScope: []string{"blog.example.com"},
	}
	res, err := CreateTask(ctx, d, p)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	defer d.DeleteCompany(ctx, res.CompanyID)

	if res.TaskID == 0 || res.ExplorationID == 0 {
		t.Fatalf("expected task+exploration ids, got %+v", res)
	}
	if !strings.Contains(res.Goal, "example.com") {
		t.Errorf("default goal missing in-scope host: %q", res.Goal)
	}
	if res.MatchedHost == "" {
		t.Errorf("expected a matched in-scope host")
	}

	goal, status, boundary, err := d.DashboardBrief(ctx, res.ExplorationID)
	if err != nil || goal != res.Goal || status != "created" ||
		!slices.Equal(boundary.Included, p.InScope) || !slices.Equal(boundary.Excluded, p.OutScope) ||
		!slices.Equal(boundary.Selected, []string{res.MatchedHost}) {
		t.Fatalf("dashboard brief: goal=%q status=%q scope=%+v err=%v", goal, status, boundary, err)
	}

	pats, err := d.InScopePatterns(ctx, res.CompanyID)
	if err != nil {
		t.Fatalf("InScopePatterns: %v", err)
	}
	if len(pats) != 2 {
		t.Errorf("expected 2 in-scope patterns, got %v", pats)
	}

	if _, err := d.LogActivity(ctx, db.Activity{ExplorationID: res.ExplorationID, Worker: "system", Kind: "text", Summary: "task created"}); err != nil {
		t.Fatalf("LogActivity: %v", err)
	}
	acts, err := d.RecentActivity(ctx, res.ExplorationID, 0, 10)
	if err != nil {
		t.Fatalf("RecentActivity: %v", err)
	}
	if len(acts) != 1 || acts[0].Summary != "task created" {
		t.Errorf("expected 1 activity 'task created', got %+v", acts)
	}
}

func TestCreateTaskRejectsOutOfScope(t *testing.T) {
	ctx := context.Background()
	d := testDB(t)
	defer d.Close()
	p := Program{
		Name:    "ghost-selftest-" + randSuffix(),
		InScope: []string{"*.example.com"},
		Goal:    "Assess https://app.evil.com/login for broken access control and report reproducible evidence here now please",
	}
	if res, err := CreateTask(ctx, d, p); err == nil {
		d.DeleteCompany(ctx, res.CompanyID)
		t.Fatal("expected out-of-scope goal to be rejected")
	}
}

func TestCreateTaskRequiresScope(t *testing.T) {
	// pure validation: returns before touching the DB, so a nil *db.DB is safe here.
	if _, err := CreateTask(context.Background(), nil, Program{Name: "x", InScope: nil}); err == nil {
		t.Fatal("expected error when no in-scope asset is given")
	}
}
