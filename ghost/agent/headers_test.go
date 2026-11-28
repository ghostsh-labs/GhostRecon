package agent

import (
	"context"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"ghost/db"
	"ghost/intake"
)

func TestGatedRequestCarriesProgramHeaders(t *testing.T) {
	u, _ := url.Parse("https://app.example.com/")
	req, err := newGatedRequest(context.Background(), u, Scope{Headers: []db.Header{
		{Name: "X-HackerOne-Researcher", Value: "fixture-handle"},
		{Name: "User-Agent", Value: "fixture-ua (hackerone: fixture-handle)"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if got := req.Header.Get("X-HackerOne-Researcher"); got != "fixture-handle" {
		t.Errorf("researcher header %q", got)
	}
	if got := req.Header.Get("User-Agent"); got != "fixture-ua (hackerone: fixture-handle)" {
		t.Errorf("program User-Agent not applied: %q", got)
	}
	if req.Method != "GET" || req.URL.String() != u.String() {
		t.Errorf("headers changed the request line: %s %s", req.Method, req.URL)
	}
	// no headers: GHOST's defaults only
	req, _ = newGatedRequest(context.Background(), u, Scope{})
	if req.Header.Get("User-Agent") != userAgent || len(req.Header) != 2 {
		t.Errorf("default request headers: %v", req.Header)
	}
	// a forbidden header that somehow reached the scope fails the request, never sent
	if _, err := newGatedRequest(context.Background(), u, Scope{Headers: []db.Header{{Name: "Authorization", Value: "Bearer x"}}}); err == nil {
		t.Error("credential header was accepted at request time")
	}
}

func TestHeaderValidation(t *testing.T) {
	ok, err := intake.ParseHeaderLines([]string{"X-HackerOne-Researcher: fixture", "", "  X-Bugcrowd-Researcher :  b  "})
	if err != nil || len(ok) != 2 || ok[1].Name != "X-Bugcrowd-Researcher" || ok[1].Value != "b" {
		t.Fatalf("valid lines: %+v %v", ok, err)
	}
	for _, bad := range []string{
		"Authorization: Bearer x", "Cookie: a=b", "X-Api-Key: k", "X-Session-Id: s", "Proxy-Authorization: x",
		"Host: evil.example", "X-Forwarded-Host: evil", "X-Original-URL: /admin", "X-HTTP-Method-Override: DELETE",
		"no colon here", "Bad Name: v", "X-Empty:", "X-Ctl: a\tb",
	} {
		if _, err := intake.ParseHeaderLines([]string{bad}); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := intake.ParseHeaderLines([]string{"X-A: 1", "x-a: 2"}); err == nil {
		t.Error("duplicate (case-insensitive) accepted")
	}
}

// Live iteration: the program's headers reach every fetch; a program without headers
// gets the warning (and is not blocked); headers never cross programs.
func TestWorkLiveAppliesProgramHeadersPerProgram(t *testing.T) {
	ctx := context.Background()
	a, b := newHarness(t), newHarness(t)
	if _, err := a.d.Pool.Exec(ctx, `INSERT INTO company_headers (company_id, name, value)
		SELECT t.company_id, 'X-HackerOne-Researcher', 'handle-a' FROM explorations e JOIN tasks t ON t.id=e.task_id WHERE e.id=$1`, a.expID); err != nil {
		t.Fatal(err)
	}
	var seen []Scope
	a.stubEngine([]string{okProbe}, func() (string, error) { return `{"facts":[],"findings":[]}`, nil })
	gatedGet = func(_ context.Context, raw string, sc Scope) FetchResult {
		seen = append(seen, sc)
		return FetchResult{URL: raw, Status: 200, Body: "ok"}
	}
	oldLive := LiveFetch
	LiveFetch = true
	defer func() { LiveFetch = oldLive }()
	for _, h := range []*harness{a, b, a} { // a, then b, then a again: nothing carries over
		before := len(seen)
		if err := Work(ctx, h.d, Claude, h.expID, h.intentID, "test intent", "test goal", h.sc, nil); err != nil {
			t.Fatalf("work: %v", err)
		}
		if len(seen) == before {
			t.Fatal("no fetch made")
		}
		for _, sc := range seen[before:] {
			want := 0
			if h == a {
				want = 1
			}
			if len(sc.Headers) != want || (want == 1 && sc.Headers[0].Value != "handle-a") {
				t.Fatalf("exploration %d fetched with headers %+v", h.expID, sc.Headers)
			}
		}
		_, _ = h.d.Pool.Exec(ctx, `UPDATE exploration_nodes SET state='running' WHERE id=$1`, h.intentID)
	}
	if !b.activityContains(NoHeadersWarning) {
		t.Error("program without headers did not get the warning")
	}
	if a.activityContains(NoHeadersWarning) {
		t.Error("program with headers got the no-headers warning")
	}
	var warnings int
	_ = b.d.Pool.QueryRow(ctx, `SELECT count(*) FROM activity WHERE exploration_id=$1 AND summary=$2`, b.expID, NoHeadersWarning).Scan(&warnings)
	if warnings != 1 {
		t.Errorf("warning logged %d times for one iteration, want 1", warnings)
	}
}

// Reasoning-only iterations never read or warn about headers.
func TestReasoningOnlyDoesNotWarnAboutHeaders(t *testing.T) {
	h := newHarness(t)
	runEngine = func(_ context.Context, _ Engine, _ string, _ string, _ time.Duration) (string, error) {
		return `{"fact":{"summary":"s","detail":"d","confidence":"inferred","source":"inference"}}`, nil
	}
	if err := Work(context.Background(), h.d, Claude, h.expID, h.intentID, "test intent", "test goal", h.sc, nil); err != nil {
		t.Fatal(err)
	}
	if h.activityContains(NoHeadersWarning) {
		t.Error("reasoning-only iteration warned about headers")
	}
}

// Planner drain rule (prompt only): the rule is in the system prompt and the open
// count is stated in the user prompt on both sides of the threshold.
func TestPlannerDrainRuleInPrompt(t *testing.T) {
	if !strings.Contains(plannerSystem, "more than 5, output []") {
		t.Fatal("drain rule missing from the planner system prompt")
	}
	mk := func(open int) []db.NodeRow {
		nodes := []db.NodeRow{{ID: 1, Kind: "goal", State: "open", Summary: "g"}}
		for i := 0; i < open; i++ {
			nodes = append(nodes, db.NodeRow{ID: int64(10 + i), Kind: "intent", State: "open", Summary: "open intent " + strconv.Itoa(i)})
		}
		return append(nodes, db.NodeRow{ID: 99, Kind: "intent", State: "done", Summary: "finished"})
	}
	for open, want := range map[int]string{6: "OPEN INTENTS: 6 (drain threshold 5)", 5: "OPEN INTENTS: 5 (drain threshold 5)", 0: "OPEN INTENTS: 0 (drain threshold 5)"} {
		if p := plannerPrompt("goal", Scope{In: []string{"*.example.com"}}, nil, mk(open)); !strings.Contains(p, want) {
			t.Errorf("open=%d: prompt lacks %q", open, want)
		}
	}
}

// Opt-in: the real model honours the drain rule (GHOST_MODEL_TESTS=1; two real CLI
// calls). Above the threshold it must return []; at or below it must propose.
func TestPlannerDrainRuleRealModel(t *testing.T) {
	if os.Getenv("GHOST_MODEL_TESTS") != "1" {
		t.Skip("set GHOST_MODEL_TESTS=1 to call the real Claude CLI")
	}
	sc := Scope{In: []string{"*.example.com"}}
	mk := func(open int) []db.NodeRow {
		nodes := []db.NodeRow{{ID: 1, Kind: "goal", State: "open", Summary: "Find reproducible web vulnerabilities on *.example.com"}}
		surfaces := []string{"login rate limiting", "password reset token reuse", "IDOR on /api/orders/{id}", "CORS on api.example.com", "open redirect on /logout?next=", "GraphQL introspection", "JWT alg confusion", "SSRF via avatar URL"}
		for i := 0; i < open; i++ {
			nodes = append(nodes, db.NodeRow{ID: int64(10 + i), Kind: "intent", State: "open", Summary: "On app.example.com, test " + surfaces[i]})
		}
		return nodes
	}
	for _, c := range []struct {
		open      int
		wantEmpty bool
	}{{8, true}, {2, false}} {
		out, err := Run(context.Background(), Claude, plannerSystem, plannerPrompt("Find reproducible web vulnerabilities on *.example.com", sc, nil, mk(c.open)), 0)
		if err != nil {
			t.Fatal(err)
		}
		js := strings.TrimSpace(ExtractJSON(out))
		empty := js == "[]" || strings.ReplaceAll(js, " ", "") == "[]"
		t.Logf("open=%d → %s", c.open, js)
		if empty != c.wantEmpty {
			t.Errorf("open=%d: planner returned %s, wantEmpty=%v", c.open, js, c.wantEmpty)
		}
	}
}
