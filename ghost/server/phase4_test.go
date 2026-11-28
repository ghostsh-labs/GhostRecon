package server

import (
	"context"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"

	"ghost/db"
)

// TestPhase4Browser drives the chat-shaped record inspector over a seeded task:
// pinned composer, request/response bubbles, always-visible honesty subtitle,
// source toggle, intent -> result navigation, fact-state tags, the "Not recorded"
// line, error bubbles, no agent persona, and the Exploration "facts" caption.
// Opt-in like the other browser fixtures.
func TestPhase4Browser(t *testing.T) {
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
	intent := node("intent", "done", map[string]any{"summary": "phase4 check the login form"})
	fact := node("fact", "inferred", map[string]any{"summary": "phase4 login may lack rate limiting", "confidence": "inferred", "source": "inference"})
	if err := d.AddEdge(ctx, exp, intent, fact, "yields"); err != nil {
		t.Fatal(err)
	}
	confirmed := node("fact", "confirmed", withEvidence(t, d, exp, map[string]any{"summary": "phase4 server header nginx", "confidence": "observed", "source": "target_response"}))
	for i := 0; i < 3; i++ {
		if _, err := d.LogActivity(ctx, db.Activity{ExplorationID: exp, NodeID: &intent, Worker: "worker", Kind: "text",
			Summary: fmt.Sprintf("phase4 activity %d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	hs := httptest.NewServer(New(d).Handler())
	defer hs.Close()
	out, err := exec.Command("python", "testdata/phase4_browser.py", hs.URL, fmt.Sprint(exp),
		fmt.Sprint(intent), fmt.Sprint(fact), fmt.Sprint(confirmed)).CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatalf("phase 4 browser fixture: %v", err)
	}
}
