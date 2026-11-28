package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ghost/agent"
	"ghost/db"
)

// The server test binary doubles as a fake claude CLI (GHOST_FAKE_CLAUDE), so a real
// engine.RunOnce can run through the real adapter without spending quota.
func TestMain(m *testing.M) {
	if mode := os.Getenv("GHOST_FAKE_CLAUDE"); mode != "" {
		in, _ := io.ReadAll(os.Stdin)
		if p := os.Getenv("GHOST_FAKE_CLAUDE_LOG"); p != "" {
			b, _ := json.Marshal(map[string]any{"args": os.Args[1:], "stdin": string(in), "stdout": phase6Envelope})
			f, _ := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
			_, _ = f.Write(append(b, '\n'))
			f.Close()
		}
		if mode == "fail" {
			os.Stderr.WriteString("phase6 fixture failure")
			os.Exit(3)
		}
		os.Stdout.WriteString(phase6Envelope)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// Valid for both roles: the planner reads the array as intents; the reasoning worker
// stores it as an inferred fact.
const phase6Envelope = `{"type":"result","subtype":"success","is_error":false,` +
	`"result":"[{\"summary\":\"phase6 check example.com login\"}]","modelUsage":{"claude-fixture-1":{}}}`

func phase6RunAndWait(t *testing.T, s *Server, taskID, exp int64) int64 {
	t.Helper()
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", fmt.Sprintf("/api/tasks/%d/run", taskID), strings.NewReader("{}"))
	r.Header.Set("Content-Type", "application/json")
	s.Handler().ServeHTTP(w, r)
	if w.Code != 202 {
		t.Fatalf("run: %d %s", w.Code, w.Body)
	}
	var ack struct {
		IterationID int64 `json:"iteration_id"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &ack)
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		if st := s.iters.status(exp); st.LastCompleted != nil && *st.LastCompleted == ack.IterationID {
			return ack.IterationID
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("iteration did not finish")
	return 0
}

func phase6Calls(t *testing.T, d *db.DB, taskID int64) []db.Invocation {
	t.Helper()
	calls, err := d.RecentInvocations(context.Background(), taskID, 50)
	if err != nil {
		t.Fatal(err)
	}
	return calls
}

// A real iteration (engine.RunOnce unchanged, reasoning-only) through the real CLI
// adapter: one invocation row per CLI call, holding exactly what the CLI received and
// printed; the nodes it wrote show that transcript in the record inspector, and a
// node written outside any iteration gets the dated "Not recorded" fallback.
func TestTranscriptRecordedForIteration(t *testing.T) {
	ctx := context.Background()
	d, task := reviewFixture(t)
	exp := task.ExplorationID
	historical, err := d.AddNode(ctx, exp, "fact", "inferred", map[string]any{"summary": "phase6 historical fact"})
	if err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(t.TempDir(), "calls.jsonl")
	t.Setenv("GHOST_CLAUDE_BIN", os.Args[0])
	t.Setenv("GHOST_FAKE_CLAUDE", "ok")
	t.Setenv("GHOST_FAKE_CLAUDE_LOG", log)
	s := New(d)
	iter := phase6RunAndWait(t, s, task.TaskID, exp)

	raw, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	calls := phase6Calls(t, d, task.TaskID)
	if len(calls) != len(lines) || len(calls) != 2 {
		t.Fatalf("%d invocation rows for %d CLI calls, want one per call (2)", len(calls), len(lines))
	}
	for i, line := range lines {
		var c struct {
			Args          []string
			Stdin, Stdout string
		}
		_ = json.Unmarshal([]byte(line), &c)
		sys := ""
		for j, a := range c.Args {
			if a == "--system-prompt" && j+1 < len(c.Args) {
				sys = c.Args[j+1]
			}
		}
		row := calls[i]
		if row.PromptText != "[--system-prompt]\n"+sys+"\n\n[stdin]\n"+c.Stdin {
			t.Errorf("call %d: prompt_text is not what the CLI received", i)
		}
		if row.ResponseText != c.Stdout || row.ErrorText != "" {
			t.Errorf("call %d: response_text %q error %q", i, row.ResponseText, row.ErrorText)
		}
		if row.IterationID != iter || row.TaskID != task.TaskID || row.ExplorationID != exp || row.ModelName != "claude-fixture-1" {
			t.Errorf("call %d: %+v", i, row)
		}
	}
	if calls[0].Role != "planner" || calls[1].Role != "worker" {
		t.Errorf("roles %s, %s", calls[0].Role, calls[1].Role)
	}

	var fact int64
	if err := d.Pool.QueryRow(ctx, `SELECT n.id FROM exploration_nodes n JOIN iteration_nodes l ON l.node_id=n.id
		WHERE n.exploration_id=$1 AND n.kind='fact' AND l.iteration_id=$2`, exp, iter).Scan(&fact); err != nil {
		t.Fatalf("fact written by the iteration is not linked to it: %v", err)
	}
	detail := func(id int64) recordDetail {
		t.Helper()
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, httptest.NewRequest("GET", fmt.Sprintf("/api/tasks/%d/records/nodes/%d?exp=%d", task.TaskID, id, exp), nil))
		if w.Code != 200 {
			t.Fatalf("record %d: %d %s", id, w.Code, w.Body)
		}
		var d recordDetail
		if err := json.Unmarshal(w.Body.Bytes(), &d); err != nil {
			t.Fatal(err)
		}
		return d
	}
	got := detail(fact)
	if got.Transcript.IterationID == nil || *got.Transcript.IterationID != iter || len(got.Transcript.Calls) != 2 {
		t.Fatalf("fact transcript: %+v", got.Transcript)
	}
	if got.Transcript.Calls[1].ReplyText != `[{"summary":"phase6 check example.com login"}]` {
		t.Errorf("reply_text %q", got.Transcript.Calls[1].ReplyText)
	}
	old := detail(historical)
	if old.Transcript.IterationID != nil || len(old.Transcript.Calls) != 0 || old.Transcript.RecordedSince == nil {
		t.Errorf("historical transcript: %+v", old.Transcript)
	}
}

// A failing CLI call inside an iteration still writes its row: error_text set,
// response_text empty. The iteration's error is reported exactly as before.
func TestTranscriptRecordsFailedCall(t *testing.T) {
	d, task := reviewFixture(t)
	t.Setenv("GHOST_CLAUDE_BIN", os.Args[0])
	t.Setenv("GHOST_FAKE_CLAUDE", "fail")
	s := New(d)
	phase6RunAndWait(t, s, task.TaskID, task.ExplorationID)
	calls := phase6Calls(t, d, task.TaskID)
	if len(calls) != 1 {
		t.Fatalf("%d rows, want 1 (the failed planner call)", len(calls))
	}
	c := calls[0]
	if c.Role != "planner" || c.ResponseText != "" || !strings.Contains(c.ErrorText, "claude exited") ||
		!strings.Contains(c.ErrorText, "phase6 fixture failure") {
		t.Errorf("failed call row: %+v", c)
	}
	if st := s.iters.status(task.ExplorationID); !strings.Contains(st.LastError, "claude exited") {
		t.Errorf("iteration error %q", st.LastError)
	}
}

func phase6Seed(t *testing.T, d *db.DB, taskID, exp int64, iters ...int64) {
	t.Helper()
	base := time.Now().Add(-time.Hour)
	for i, it := range iters {
		for j, role := range []string{"planner", "worker"} {
			at := base.Add(time.Duration(i*10+j) * time.Minute)
			if _, err := d.RecordInvocation(context.Background(), db.Invocation{TaskID: taskID, ExplorationID: exp,
				IterationID: it, Role: role, ModelName: "claude-fixture-1", StartedAt: at, FinishedAt: at.Add(time.Second),
				PromptText:   fmt.Sprintf("[stdin]\nprompt %s of iteration %d", role, it),
				ResponseText: fmt.Sprintf(`{"result":"reply %s of iteration %d","is_error":false}`, role, it)}); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func phase6Ask(h http.Handler, taskID int64, body string, mutate ...func(*http.Request)) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", fmt.Sprintf("/api/tasks/%d/ask", taskID), strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	for _, m := range mutate {
		m(r)
	}
	h.ServeHTTP(w, r)
	return w
}

func TestAskEndpoint(t *testing.T) {
	d, task := reviewFixture(t)
	_, empty := reviewFixture(t)
	const it1, it2 = int64(1795644929121001), int64(1795644929121002)
	phase6Seed(t, d, task.TaskID, task.ExplorationID, it1, it2)
	orig := askEngine
	t.Cleanup(func() { askEngine = orig })
	var calls int
	var gotSystem, gotPrompt string
	var gotEngine agent.Engine
	reply, replyErr := "", error(nil)
	askEngine = func(_ context.Context, eng agent.Engine, system, prompt string, _ time.Duration) (string, error) {
		calls++
		gotEngine, gotSystem, gotPrompt = eng, system, prompt
		return reply, replyErr
	}
	h := New(d).Handler()

	// transcripts in context, expected shape, cited IDs parsed (only known ones)
	reply = fmt.Sprintf("The planner proposed the login check in iteration %d because ... (see also 999 and iteration %d).", it2, it1)
	w := phase6Ask(h, task.TaskID, `{"question":"Why the login check?"}`)
	if w.Code != 200 {
		t.Fatalf("ask: %d %s", w.Code, w.Body)
	}
	var got askResponse
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Answer != reply || fmt.Sprint(got.CitedIterations) != fmt.Sprint([]int64{it2, it1}) ||
		fmt.Sprint(got.ContextIterations) != fmt.Sprint([]int64{it1, it2}) {
		t.Errorf("response %+v", got)
	}
	if calls != 1 || gotEngine != agent.Claude || !strings.Contains(gotSystem, "READ-ONLY") {
		t.Errorf("engine call: n=%d eng=%s", calls, gotEngine)
	}
	for _, want := range []string{"prompt planner of iteration 1795644929121001", "reply worker of iteration 1795644929121002",
		fmt.Sprintf("=== iteration %d", it1), "OPERATOR QUESTION:\nWhy the login check?"} {
		if !strings.Contains(gotPrompt, want) {
			t.Errorf("prompt lacks %q", want)
		}
	}
	if strings.Index(gotPrompt, fmt.Sprint(it1)) > strings.Index(gotPrompt, fmt.Sprint(it2)) {
		t.Error("iterations not oldest first")
	}

	// N is configurable: iterations=1 keeps only the newest
	_ = phase6Ask(h, task.TaskID, `{"question":"q","iterations":1}`)
	if strings.Contains(gotPrompt, fmt.Sprintf("iteration %d", it1)) || !strings.Contains(gotPrompt, fmt.Sprintf("iteration %d", it2)) {
		t.Error("iterations=1 did not limit the context to the newest iteration")
	}

	// no citations -> empty list, not null
	reply = "The transcripts do not say."
	w = phase6Ask(h, task.TaskID, `{"question":"q"}`)
	if !strings.Contains(w.Body.String(), `"cited_iterations":[]`) {
		t.Errorf("no-citation body %s", w.Body)
	}

	// no transcripts: message, CLI not called
	calls = 0
	w = phase6Ask(h, empty.TaskID, `{"question":"anything?"}`)
	if w.Code != 409 || !strings.Contains(w.Body.String(), NoTranscriptsMessage) || calls != 0 {
		t.Errorf("no transcripts: %d %s (calls %d)", w.Code, w.Body, calls)
	}

	// CLI error surfaces
	replyErr = errors.New("claude reported a usage/rate limit")
	w = phase6Ask(h, task.TaskID, `{"question":"q"}`)
	if w.Code != 502 || !strings.Contains(w.Body.String(), "Claude CLI error: claude reported a usage/rate limit") {
		t.Errorf("cli error: %d %s", w.Code, w.Body)
	}
	replyErr = nil

	// validation and the shared CSRF guard
	calls = 0
	for _, tc := range []struct {
		body   string
		want   int
		mutate func(*http.Request)
	}{
		{`{"question":"  "}`, 400, nil},
		{`{"question":"q","iterations":51}`, 400, nil},
		{`not json`, 400, nil},
		{`{"question":"q"}`, 415, func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }},
		{`{"question":"q"}`, 403, func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }},
	} {
		var m []func(*http.Request)
		if tc.mutate != nil {
			m = append(m, tc.mutate)
		}
		if w := phase6Ask(h, task.TaskID, tc.body, m...); w.Code != tc.want {
			t.Errorf("%s: %d, want %d", tc.body, w.Code, tc.want)
		}
	}
	if w := phase6Ask(h, 999999999, `{"question":"q"}`); w.Code != 404 {
		t.Errorf("unknown task: %d", w.Code)
	}
	if calls != 0 {
		t.Errorf("refused requests called the CLI %d times", calls)
	}
}

func TestAskContextTruncation(t *testing.T) {
	big := strings.Repeat("é", askFieldCap) // 2 bytes each: forces a cut
	var calls []db.Invocation
	for i := int64(1); i <= 12; i++ {
		calls = append(calls, db.Invocation{IterationID: i, Role: "planner", PromptText: big, ResponseText: "r"})
	}
	text, ids := askContext(1, calls)
	if len(text) > askContextCap+4096 || len(ids) == 0 || ids[len(ids)-1] != 12 || ids[0] == 1 {
		t.Errorf("context %d bytes, ids %v", len(text), ids)
	}
	if !strings.Contains(text, "older iteration(s) were left out") || !strings.Contains(text, "bytes omitted") {
		t.Error("truncation not stated in the context")
	}
	if !strings.Contains(text, "é\n[…") {
		t.Error("cut split a rune")
	}
}

// TestPhase6Browser drives the transcript section, the dated fallback, the mode
// toggle, the ask bubble with cited iterations, the always-visible subtitles, the
// cost note and the absence of a typing indicator. askEngine is stubbed.
func TestPhase6Browser(t *testing.T) {
	if os.Getenv("GHOST_UI_TESTS") != "1" {
		t.Skip("set GHOST_UI_TESTS=1 with Python Playwright and Edge installed")
	}
	ctx := context.Background()
	d, task := reviewFixture(t)
	exp := task.ExplorationID
	const iter = int64(1795644929123001)
	historical, err := d.AddNode(ctx, exp, "fact", "inferred", map[string]any{"summary": "phase6 historical fact", "confidence": "inferred"})
	if err != nil {
		t.Fatal(err)
	}
	ictx := db.WithIteration(ctx, db.IterationScope{TaskID: task.TaskID, ExplorationID: exp, IterationID: iter})
	fact, err := d.AddNode(ictx, exp, "fact", "inferred", map[string]any{"summary": "phase6 recorded fact", "confidence": "inferred"})
	if err != nil {
		t.Fatal(err)
	}
	phase6Seed(t, d, task.TaskID, exp, iter)
	orig := askEngine
	t.Cleanup(func() { askEngine = orig })
	askEngine = func(context.Context, agent.Engine, string, string, time.Duration) (string, error) {
		return fmt.Sprintf("The planner chose the login check in iteration %d.", iter), nil
	}
	hs := httptest.NewServer(New(d).Handler())
	defer hs.Close()
	out, err := exec.Command("python", "testdata/phase6_browser.py", hs.URL, fmt.Sprint(exp),
		fmt.Sprint(fact), fmt.Sprint(historical), fmt.Sprint(iter)).CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatalf("phase 6 browser fixture: %v", err)
	}
}
