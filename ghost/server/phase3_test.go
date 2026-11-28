package server

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"

	"ghost/db"
)

// TestPhase3Browser drives the real dashboard over a seeded task: inspector fact
// state tags, the findings kill chain, in-pane review, and attention items derived
// from pending/legacy findings, the unverified program, a running iteration and the
// last iteration error. Opt-in like the other browser fixtures.
func TestPhase3Browser(t *testing.T) {
	if os.Getenv("GHOST_UI_TESTS") != "1" {
		t.Skip("set GHOST_UI_TESTS=1 with Python Playwright and Edge installed")
	}
	ctx := context.Background()
	d, task := reviewFixture(t)
	exp := task.ExplorationID
	node := func(kind, state string, payload map[string]any) int64 {
		t.Helper()
		id, err := d.AddNode(ctx, exp, kind, state, payload)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	inferred := node("fact", "inferred", map[string]any{"summary": "phase3 inferred fact", "confidence": "inferred", "source": "inference"})
	confirmed := node("fact", "confirmed", withEvidence(t, d, exp, map[string]any{"summary": "phase3 confirmed fact", "confidence": "observed", "source": "target_response"}))
	intent := node("intent", "done", map[string]any{"summary": "phase3 probe the debug endpoint"})
	if _, err := d.LogActivity(ctx, db.Activity{ExplorationID: exp, NodeID: &intent, Worker: "worker", Kind: "http",
		Summary: "GET https://example.com/fixture → 200", Detail: "HTTP/1.1 200 OK\nServer: fixture"}); err != nil {
		t.Fatal(err)
	}
	pending := node("finding", "pending_review", map[string]any{
		"summary": "phase3 pending finding", "severity": "high", "endpoint": "https://example.com/fixture",
		"excerpt": "fixture excerpt", "evidence": "GET /fixture returned the excerpt", "rationale": "fixture rationale",
		"receipt": "fixture receipt body", "verified": "endpoint + excerpt confirmed against the stored response",
	})
	if err := d.AddEdge(ctx, exp, intent, pending, "proves"); err != nil {
		t.Fatal(err)
	}
	legacy := node("finding", "legacy_confirmed", map[string]any{"summary": "phase3 legacy finding"})
	if _, err := d.LogActivity(ctx, db.Activity{ExplorationID: exp, Worker: "system", Kind: "error", IsError: true,
		Summary: "step stopped: fixture planner failure"}); err != nil {
		t.Fatal(err)
	}

	srv := New(d)
	failed, _ := srv.iters.start(exp)
	srv.iters.finish(exp, failed, errors.New("fixture planner failure"))
	running, _ := srv.iters.start(exp) // left in flight: attention shows it
	hs := httptest.NewServer(srv.Handler())
	defer hs.Close()
	out, err := exec.Command("python", "testdata/phase3_browser.py", hs.URL, fmt.Sprint(exp),
		fmt.Sprint(inferred), fmt.Sprint(confirmed), fmt.Sprint(intent), fmt.Sprint(pending), fmt.Sprint(legacy),
		fmt.Sprint(running)).CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatalf("phase 3 browser fixture: %v", err)
	}
}
