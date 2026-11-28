package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"reflect"
	"sort"
	"testing"

	"ghost/db"
)

func goalNode(t *testing.T, d *db.DB, exp int64) int64 {
	t.Helper()
	nodes, err := d.Nodes(context.Background(), exp)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes {
		if n.Kind == "goal" {
			return n.ID
		}
	}
	t.Fatal("fixture task has no goal node")
	return 0
}

func mustNode(t *testing.T, d *db.DB, exp int64, kind, state, summary string) int64 {
	t.Helper()
	id, err := d.AddNode(context.Background(), exp, kind, state, map[string]any{"summary": summary})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func mustEdge(t *testing.T, d *db.DB, exp, src, dst int64, rel string) {
	t.Helper()
	if err := d.AddEdge(context.Background(), exp, src, dst, rel); err != nil {
		t.Fatal(err)
	}
}

// TestLineageEdges covers GET /api/tasks/{id}/edges: shape, task scoping (an unknown
// task and another task's exploration are indistinguishable 404s), and an empty list.
func TestLineageEdges(t *testing.T) {
	d, a := reviewFixture(t)
	_, b := reviewFixture(t)
	goal := goalNode(t, d, a.ExplorationID)
	intent := mustNode(t, d, a.ExplorationID, "intent", "done", "phase5 intent")
	fact := mustNode(t, d, a.ExplorationID, "fact", "inferred", "phase5 fact")
	mustEdge(t, d, a.ExplorationID, goal, intent, "spawns")
	mustEdge(t, d, a.ExplorationID, intent, fact, "yields")
	h := New(d).Handler()
	get := func(path string, want int) string {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != want {
			t.Fatalf("GET %s = %d, want %d: %s", path, rec.Code, want, rec.Body)
		}
		return rec.Body.String()
	}

	for _, path := range []string{
		fmt.Sprintf("/api/tasks/%d/edges", a.TaskID),
		fmt.Sprintf("/api/tasks/%d/edges?exp=%d", a.TaskID, a.ExplorationID),
	} {
		var raw struct{ Edges []map[string]any }
		if err := json.Unmarshal([]byte(get(path, 200)), &raw); err != nil {
			t.Fatal(err)
		}
		if len(raw.Edges) != 2 {
			t.Fatalf("%s: %d edges, want 2", path, len(raw.Edges))
		}
		var keys []string
		for k := range raw.Edges[0] {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if want := []string{"exploration_id", "from_node_id", "kind", "to_node_id"}; !reflect.DeepEqual(keys, want) {
			t.Fatalf("edge fields %v, want %v", keys, want)
		}
		got := map[string][2]int64{}
		for _, e := range raw.Edges {
			if int64(e["exploration_id"].(float64)) != a.ExplorationID {
				t.Fatalf("edge from another exploration: %v", e)
			}
			got[e["kind"].(string)] = [2]int64{int64(e["from_node_id"].(float64)), int64(e["to_node_id"].(float64))}
		}
		if want := map[string][2]int64{"spawns": {goal, intent}, "yields": {intent, fact}}; !reflect.DeepEqual(got, want) {
			t.Fatalf("edges %v, want %v", got, want)
		}
	}

	if body := get(fmt.Sprintf("/api/tasks/%d/edges", b.TaskID), 200); body != `{"edges":[]}`+"\n" && body != `{"edges":[]}` {
		t.Fatalf("task without edges: %q", body)
	}
	cross := get(fmt.Sprintf("/api/tasks/%d/edges?exp=%d", b.TaskID, a.ExplorationID), 404)
	missing := get("/api/tasks/999999999/edges", 404)
	if cross != missing {
		t.Fatalf("cross-task 404 %q differs from unknown-task 404 %q", cross, missing)
	}
	get(fmt.Sprintf("/api/tasks/%d/edges?exp=%d", a.TaskID, b.ExplorationID), 404)
	get("/api/tasks/x/edges", 400)
	get(fmt.Sprintf("/api/tasks/%d/edges?exp=0", a.TaskID), 400)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", fmt.Sprintf("/api/tasks/%d/edges", a.TaskID), nil))
	if rec.Code != 405 {
		t.Fatalf("POST edges = %d, want 405 (read-only route)", rec.Code)
	}
}

// TestPhase5Browser drives the Exploration lineage graph: drawn for a task with edges,
// tiered fallback for a task without, a "Show graph" toggle above 50 nodes, and node
// clicks opening the existing record inspector. Opt-in like the other browser fixtures.
func TestPhase5Browser(t *testing.T) {
	if os.Getenv("GHOST_UI_TESTS") != "1" {
		t.Skip("set GHOST_UI_TESTS=1 with Python Playwright and Edge installed")
	}
	d, a := reviewFixture(t)
	_, b := reviewFixture(t)
	_, c := reviewFixture(t)
	ea := a.ExplorationID
	goal := goalNode(t, d, ea)
	i1 := mustNode(t, d, ea, "intent", "done", "phase5 probe login")
	i2 := mustNode(t, d, ea, "intent", "open", "phase5 probe headers")
	inferred := mustNode(t, d, ea, "fact", "inferred", "phase5 login may lack rate limit")
	confirmed, err := d.AddNode(context.Background(), ea, "fact", "confirmed", withEvidence(t, d, ea, map[string]any{"summary": "phase5 server header nginx"}))
	if err != nil {
		t.Fatal(err)
	}
	finding := reviewNode(t, d, ea, "pending_review")
	mustEdge(t, d, ea, goal, i1, "spawns")
	mustEdge(t, d, ea, goal, i2, "spawns")
	mustEdge(t, d, ea, i1, inferred, "yields")
	mustEdge(t, d, ea, i2, confirmed, "yields")
	mustEdge(t, d, ea, i1, finding, "proves")
	mustEdge(t, d, ea, confirmed, inferred, "derived_from")

	ec := c.ExplorationID
	gc := goalNode(t, d, ec)
	// 56 intents, every third done with one fact (alternately confirmed / inferred), the
	// rest open, interleaved by id like a real exploration (GCash #53: 56 done, 68 open).
	for i := 0; i < 56; i++ {
		state := "open"
		if i%3 == 0 {
			state = "done"
		}
		in := mustNode(t, d, ec, "intent", state, fmt.Sprintf("phase5 bulk intent %d", i))
		mustEdge(t, d, ec, gc, in, "spawns")
		if state == "done" {
			var fact int64
			if i%2 == 0 {
				fact, err = d.AddNode(context.Background(), ec, "fact", "confirmed", withEvidence(t, d, ec, map[string]any{"summary": fmt.Sprintf("phase5 bulk fact %d", i)}))
				if err != nil {
					t.Fatal(err)
				}
			} else {
				fact = mustNode(t, d, ec, "fact", "inferred", fmt.Sprintf("phase5 bulk fact %d", i))
			}
			mustEdge(t, d, ec, in, fact, "yields")
		}
	}

	hs := httptest.NewServer(New(d).Handler())
	defer hs.Close()
	out, err := exec.Command("python", "testdata/phase5_browser.py", hs.URL,
		fmt.Sprint(ea), fmt.Sprint(b.ExplorationID), fmt.Sprint(ec),
		fmt.Sprint(goal), fmt.Sprint(i1), fmt.Sprint(inferred), fmt.Sprint(finding)).CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatalf("phase 5 browser fixture: %v", err)
	}
}

// withEvidence records a stored HTTP exchange for exp and adds the evidence fields a
// confirmed fact must carry (migration 007's trigger checks them).
func withEvidence(t *testing.T, d *db.DB, exp int64, payload map[string]any) map[string]any {
	t.Helper()
	const sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	id, err := d.RecordExchange(context.Background(), db.HTTPExchange{ExplorationID: exp, Method: "GET",
		URL: "https://example.com/fixture", Status: 200, ResponseBody: "Server: nginx", ResponseSHA256: sha, ResponseBytes: 13})
	if err != nil {
		t.Fatal(err)
	}
	payload["evidence_exchange_id"] = fmt.Sprint(id)
	payload["evidence_sha256"] = sha
	return payload
}
