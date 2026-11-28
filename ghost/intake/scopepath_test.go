package intake

import (
	"context"
	"strings"
	"testing"

	"ghost/db"
)

// A path-scoped exclusion no longer excludes its whole host at intake (it used to fail
// closed); a goal naming the excluded path itself is still refused, and so is one
// outside a host's included-only paths.
func TestGoalGatePathRules(t *testing.T) {
	in := []string{"*.example.com", "https://partner.example.org/api"}
	out := []string{"https://app.example.com/admin", "blog.example.com"}
	host, err := CheckInScopeExcluding("Test app.example.com for IDOR", in, out)
	if err != nil || host != "app.example.com" {
		t.Fatalf("host with only a path exclusion refused: %q %v", host, err)
	}
	if _, err := CheckInScopeExcluding("Test blog.example.com", in, out); err == nil {
		t.Error("host-level exclusion no longer refused")
	}
	for goal, ok := range map[string]bool{
		"Test https://app.example.com/products for IDOR":      true,
		"Test https://app.example.com/admin/users for IDOR":   false,
		"Look at app.example.com/admin for auth bypass":       false,
		"Probe https://partner.example.org/api/v2/orders":     true,
		"Probe https://partner.example.org/dashboard":         false,
		"Check https://app.example.com/public/../admin first": false,
	} {
		if err := CheckGoalPaths(goal, in, out); (err == nil) != ok {
			t.Errorf("CheckGoalPaths(%q) = %v, want ok=%v", goal, err, ok)
		}
	}
	if h, ok := primaryHost([]string{"app.example.com"}, out); !ok || h != "app.example.com" {
		t.Errorf("primaryHost skipped a host that only has a path exclusion: %q %v", h, ok)
	}
}

// Intake keeps path-scoped values verbatim (not widened to host-only) and refuses a
// task whose goal names an excluded path.
func TestIntakePreservesPathScope(t *testing.T) {
	ctx := context.Background()
	d, err := db.Open(ctx, db.DefaultDSN())
	if err != nil {
		t.Skipf("Postgres unavailable: %v", err)
	}
	defer d.Close()
	res, err := CreateTask(ctx, d, Program{Name: "path scope fixture", InScope: []string{"*.example.com"},
		OutScope: []string{"https://app.example.com/admin"}, Goal: "Test https://app.example.com/products for IDOR and broken access control, and report each issue with reproducible evidence."})
	if err != nil {
		t.Fatalf("goal on a host with a path exclusion refused: %v", err)
	}
	defer d.DeleteCompany(ctx, res.CompanyID)
	outs, err := d.OutScopePatterns(ctx, res.CompanyID)
	if err != nil || len(outs) != 1 || outs[0] != "https://app.example.com/admin" {
		t.Fatalf("exclusion not stored verbatim: %v %v", outs, err)
	}
	_, err = CreateTask(ctx, d, Program{Name: "path scope fixture 2", InScope: []string{"*.example.com"},
		OutScope: []string{"https://app.example.com/admin"}, Goal: "Test https://app.example.com/admin/users for IDOR and broken access control, and report each issue with reproducible evidence."})
	if err == nil || !strings.Contains(err.Error(), "out of scope") {
		t.Fatalf("goal naming an excluded path accepted: %v", err)
	}
}

func TestPathRulesText(t *testing.T) {
	if PathRulesText([]string{"*.example.com"}, []string{"blog.example.com"}) != "" {
		t.Error("host-only scope produced path rules")
	}
	txt := PathRulesText([]string{"app.example.com", "https://app.example.com/api"}, []string{"*.example.com/internal"})
	if !strings.Contains(txt, "NEVER test or propose anything under /internal on *.example.com") {
		t.Errorf("missing exclusion rule: %s", txt)
	}
	if strings.Contains(txt, "ONLY paths under /api") {
		t.Errorf("path inclusion shown although a host-level inclusion admits the whole host: %s", txt)
	}
}
