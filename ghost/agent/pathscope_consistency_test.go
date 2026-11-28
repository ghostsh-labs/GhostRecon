package agent

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"ghost/db"
	"ghost/intake"
)

var pathProgram = struct{ in, out []string }{
	in:  []string{"*.example.com", "https://partner.example.org/api"},
	out: []string{"https://app.example.com/admin", "*.example.com/internal/*", "blog.example.com"},
}

// One rule, three layers: intake's URL check (goal gate), the planner's intent filter
// and the fetch gate agree on every case.
func TestPathScopeConsistentAcrossLayers(t *testing.T) {
	sc := Scope{In: pathProgram.in, Out: pathProgram.out, TaskTargets: []db.TaskTarget{
		{Kind: "root_domain", Value: "*.example.com"}, {Kind: "subdomain", Value: "partner.example.org"}}}
	for raw, allowed := range map[string]bool{
		"https://app.example.com/products":       true,
		"https://app.example.com/administrator":  true,
		"https://app.example.com/admin":          false,
		"https://app.example.com/Admin/users":    false,
		"https://api.example.com/internal/x":     false,
		"https://blog.example.com/":              false,
		"https://partner.example.org/api/v1/me":  true,
		"https://partner.example.org/":           false,
		"https://partner.example.org/apiv2":      false,
	} {
		_, fetchErr := CheckURL(raw, sc)
		intakeErr := intake.CheckURLScope(raw, sc.In, sc.Out)
		planReason := intentScopeViolation("On "+raw+" check access control", sc)
		if (fetchErr == nil) != allowed || (intakeErr == nil) != allowed || (planReason == "") != allowed {
			t.Errorf("%s want allowed=%v: fetch=%v intake=%v planner=%q", raw, allowed, fetchErr, intakeErr, planReason)
		}
		if fetchErr != nil && !errors.Is(fetchErr, ErrOutOfScope) {
			t.Errorf("%s: fetch refusal not classified out-of-scope: %v", raw, fetchErr)
		}
	}
}

// The prompt context spells the path rules out for every role that sees scopeBlock.
func TestPathRulesInPrompts(t *testing.T) {
	block := scopeBlock(Scope{In: pathProgram.in, Out: pathProgram.out})
	for _, want := range []string{
		"PATH RULES",
		"NEVER test or propose anything under /admin on https://app.example.com",
		"NEVER test or propose anything under /internal on *.example.com",
		"On https://partner.example.org, ONLY paths under /api are in scope",
	} {
		if !strings.Contains(block, want) {
			t.Errorf("scope block lacks %q:\n%s", want, block)
		}
	}
	if strings.Contains(scopeBlock(Scope{In: []string{"*.example.com"}, Out: []string{"blog.example.com"}}), "PATH RULES") {
		t.Error("host-only program got a path-rules section")
	}
	p := plannerPrompt("goal", Scope{In: pathProgram.in, Out: pathProgram.out}, nil, nil)
	if !strings.Contains(p, "NEVER test or propose anything under /admin") {
		t.Error("planner prompt lacks the path rules")
	}
}

// The planner's out-of-path intents are dropped (with a warning), in-scope ones kept.
func TestPlannerDropsOutOfPathIntents(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	runEngine = func(_ context.Context, _ Engine, system, prompt string, _ time.Duration) (string, error) {
		if system != plannerSystem {
			t.Fatalf("unexpected role call")
		}
		if !strings.Contains(prompt, "NEVER test or propose anything under /admin") {
			t.Error("planner prompt lacks the path rules")
		}
		return `[{"summary":"On https://app.example.com/admin/users test IDOR"},
			{"summary":"Probe app.example.com/internal/debug for stack traces"},
			{"summary":"On https://app.example.com/products test price tampering"}]`, nil
	}
	goal, err := h.d.GoalNodeID(ctx, h.expID)
	if err != nil {
		t.Fatal(err)
	}
	sc := Scope{In: pathProgram.in, Out: pathProgram.out}
	n, err := Plan(ctx, h.d, Claude, h.expID, goal, "goal", sc, nil, nil)
	if err != nil || n != 1 {
		t.Fatalf("Plan added %d intents (%v), want 1", n, err)
	}
	var kept []string
	for _, node := range h.nodes("intent") {
		if node.State == "open" {
			kept = append(kept, node.Summary)
		}
	}
	if len(kept) != 1 || !strings.Contains(kept[0], "/products") {
		t.Errorf("open intents %v, want only the /products one", kept)
	}
	if !h.activityContains("dropped out-of-scope intent") || !h.activityContains("/admin is explicitly out of scope") {
		t.Error("dropped intents not logged")
	}
}
