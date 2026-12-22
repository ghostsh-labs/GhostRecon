package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"ghostrecon/db"
	"ghostrecon/intake"
)

const testHost = "127.0.0.1:8787"

type caseFixture struct {
	fixture
	ask     func(slug, question string, invocation int64, engine string) (json.RawMessage, error)
	asked   []string
	askedMu sync.Mutex
}

func (f *caseFixture) CaseIndex(context.Context) (json.RawMessage, error) {
	return json.RawMessage(`{"cases":[],"indicators":[]}`), nil
}
func (f *caseFixture) CreateCase(context.Context, db.Case) (json.RawMessage, error) { return nil, nil }
func (f *caseFixture) SnapshotCase(context.Context, string) (json.RawMessage, error) {
	return json.RawMessage(`{}`), nil
}
func (f *caseFixture) RunCase(context.Context, string, intake.Run) (json.RawMessage, error) {
	return json.RawMessage(`{}`), nil
}
func (f *caseFixture) TriageCase(context.Context, string, string, string, bool) (json.RawMessage, error) {
	return json.RawMessage(`{}`), nil
}
func (f *caseFixture) RevealCase(context.Context, string, string) (json.RawMessage, error) {
	return json.RawMessage(`{}`), nil
}
func (f *caseFixture) SaveLayout(context.Context, string, []byte) (json.RawMessage, error) {
	return json.RawMessage(`{}`), nil
}
func (f *caseFixture) Ask(_ context.Context, slug, question string, invocation int64, engine string) (json.RawMessage, error) {
	f.askedMu.Lock()
	f.asked = append(f.asked, slug+":"+question)
	f.askedMu.Unlock()
	return f.ask(slug, question, invocation, engine)
}

func (f *caseFixture) ShowScope(_ context.Context, slug string) (json.RawMessage, error) {
	return json.RawMessage(`{"allow":[],"exclude":[]}`), nil
}
func (f *caseFixture) EditScope(_ context.Context, slug string, edit intake.ScopeEdit) (json.RawMessage, error) {
	if _, err := edit.Args(); err != nil {
		return nil, err
	}
	f.askedMu.Lock()
	f.asked = append(f.asked, "scope:"+edit.Action+":"+strings.Join(edit.Rules, ","))
	f.askedMu.Unlock()
	return json.RawMessage(`{"allow":["example.test"],"exclude":[]}`), nil
}

type sweepFixture struct {
	mu      sync.Mutex
	started []intake.Sweep
	stopped []string
	running bool
	err     error
}

func (s *sweepFixture) Start(slug string, request intake.Sweep) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	s.started = append(s.started, request)
	return nil
}
func (s *sweepFixture) Stop(_ context.Context, slug string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopped = append(s.stopped, slug)
	return nil
}
func (s *sweepFixture) Running(string) bool { return s.running }

// sweepStore creates a case's sweep.sqlite with the schema Python owns.
func sweepStore(t *testing.T, path string) *sql.DB {
	t.Helper()
	schema, err := os.ReadFile(filepath.Join("..", "..", "harness", "sweep_schema.sql"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	if _, err := store.Exec(string(schema)); err != nil {
		t.Fatal(err)
	}
	return store
}

func dashboard(t *testing.T, backend *caseFixture, sweeps *sweepFixture) (http.Handler, Options) {
	t.Helper()
	state := t.TempDir()
	index, err := db.Open(filepath.Join(state, "index.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { index.Close() })
	options := Options{StateDir: state, CasesDir: filepath.Join(state, "cases dir"), Sweeps: sweeps}
	return NewDashboard(backend, testHost, index, options), options
}

func call(t *testing.T, handler http.Handler, method, path, body string, origin ...string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(method, "http://"+testHost+path, strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", "http://"+testHost)
	if len(origin) > 0 {
		request.Header.Set("Origin", origin[0])
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func insertRun(t *testing.T, store *sql.DB, state string, heartbeat time.Time) {
	t.Helper()
	_, err := store.Exec(`INSERT INTO sweep_runs (started_at, heartbeat_at, state, mode, seed_kind, seed_value, engine,
		max_rounds, max_tool_calls, rounds, tool_calls) VALUES (?, ?, ?, 'passive', 'domain', 'example.test', 'claude', 10, 50, 2, 5)`,
		heartbeat.Add(-time.Minute).Format(time.RFC3339Nano), heartbeat.Format(time.RFC3339Nano), state)
	if err != nil {
		t.Fatal(err)
	}
}

func TestSweepHealthIsLimitedToLatestRun(t *testing.T) {
	handler, options := dashboard(t, &caseFixture{}, &sweepFixture{})
	store := sweepStore(t, options.sweepPath("legacy"))
	insertRun(t, store, "completed", time.Now().UTC())
	insertRun(t, store, "completed", time.Now().UTC())
	_, err := store.Exec(`INSERT INTO sweep_tool_runs(run_id,round,tool,target,status,started_at) VALUES
		(1,1,'a','example.test','failed',''), (2,1,'b','example.test','completed',''),
		(2,1,'c','example.test','failed',''), (2,1,'d','example.test','skipped','');
		INSERT INTO sweep_activity(run_id,at,worker,kind,summary) VALUES (2,'','planner','invalid_reply','bad reply')`)
	if err != nil {
		t.Fatal(err)
	}
	var status struct {
		Run sweepRun `json:"run"`
	}
	if err := json.Unmarshal(call(t, handler, "GET", "/api/cases/legacy/sweep", "").Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if status.Run.Health != (sweepHealth{Completed: 1, Failed: 1, Skipped: 1, InvalidReplies: 1, Degraded: true}) {
		t.Fatalf("unexpected health: %+v", status.Run.Health)
	}
}

func TestSweepStatusStartAndStop(t *testing.T) {
	sweeps := &sweepFixture{}
	handler, options := dashboard(t, &caseFixture{}, sweeps)
	response := call(t, handler, "GET", "/api/cases/legacy/sweep", "")
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"run":null`) {
		t.Fatalf("empty status: %d %s", response.Code, response.Body)
	}
	store := sweepStore(t, options.sweepPath("legacy"))
	insertRun(t, store, "running", time.Now().UTC())
	var status struct {
		Run    *sweepRun `json:"run"`
		Active bool      `json:"active"`
		Stale  bool      `json:"stale"`
	}
	json.Unmarshal(call(t, handler, "GET", "/api/cases/legacy/sweep", "").Body.Bytes(), &status)
	if !status.Active || status.Stale || status.Run.Rounds != 2 || status.Run.SeedValue != "example.test" {
		t.Fatalf("fresh running sweep: %+v", status)
	}
	start := `{"seed":"example.test","kind":"domain","mode":"passive","rounds":5,"analyze":true}`
	if code := call(t, handler, "POST", "/api/cases/legacy/sweep", start).Code; code != http.StatusConflict {
		t.Fatalf("start over a live sweep returned %d", code)
	}

	store.Exec(`UPDATE sweep_runs SET heartbeat_at = ?`, time.Now().Add(-time.Hour).UTC().Format(time.RFC3339Nano))
	json.Unmarshal(call(t, handler, "GET", "/api/cases/legacy/sweep", "").Body.Bytes(), &status)
	if status.Active || !status.Stale {
		t.Fatalf("interrupted sweep not reported stale: %+v", status)
	}
	if code := call(t, handler, "POST", "/api/cases/legacy/sweep", start).Code; code != http.StatusAccepted {
		t.Fatalf("start returned %d", code)
	}
	if len(sweeps.started) != 1 || sweeps.started[0].Rounds != 5 || !sweeps.started[0].Analyze {
		t.Fatalf("launcher got %+v", sweeps.started)
	}
	for _, body := range []string{`{"seed":"-x"}`, `{"seed":"a.test","rounds":41}`, `{"seed":"a.test","mode":"loud"}`,
		`{"seed":"a.test","extra":1}`} {
		if code := call(t, handler, "POST", "/api/cases/legacy/sweep", body).Code; code != http.StatusBadRequest {
			t.Errorf("%s returned %d", body, code)
		}
	}
	if code := call(t, handler, "POST", "/api/cases/legacy/sweep", start, "http://evil.test").Code; code != http.StatusForbidden {
		t.Fatalf("cross-origin start returned %d", code)
	}
	sweeps.err = intake.ErrSweepRunning
	if code := call(t, handler, "POST", "/api/cases/legacy/sweep", start).Code; code != http.StatusConflict {
		t.Fatalf("second start returned %d", code)
	}
	if code := call(t, handler, "POST", "/api/cases/legacy/sweep/stop", `{}`).Code; code != http.StatusAccepted || sweeps.stopped[0] != "legacy" {
		t.Fatalf("stop returned %d, %v", code, sweeps.stopped)
	}
	if code := call(t, handler, "POST", "/api/cases/legacy/sweep/stop", ``).Code; code != http.StatusBadRequest {
		t.Fatalf("stop without a JSON body returned %d", code)
	}
	if code := call(t, handler, "GET", "/api/cases/Not-A-Slug!/sweep", "").Code; code != http.StatusBadRequest {
		t.Fatalf("invalid slug returned %d", code)
	}
}

func TestActivityAndTranscriptRoutesReadTheCaseStore(t *testing.T) {
	handler, options := dashboard(t, &caseFixture{}, &sweepFixture{})
	store := sweepStore(t, options.sweepPath("client-a"))
	insertRun(t, store, "completed", time.Now().UTC())
	for i, kind := range []string{"round", "intent", "evidence"} {
		store.Exec(`INSERT INTO sweep_activity (run_id, at, round, worker, kind, summary, artifact_ids)
			VALUES (1, ?, 1, 'planner', ?, ?, ?)`, time.Now().UTC().Format(time.RFC3339Nano), kind, "row "+kind,
			map[bool]string{true: `["` + strings.Repeat("a", 64) + `"]`, false: "[]"}[i == 2])
	}
	store.Exec(`INSERT INTO invocation_records (run_id, round, role, engine, prompt_text, response_text, started_at, finished_at)
		VALUES (1, 1, 'planner', 'claude', '{"instructions":"RECON"}', '[]', 't0', 't1')`)
	store.Exec(`INSERT INTO invocation_records (run_id, round, role, engine, prompt_text, error_text, started_at, finished_at)
		VALUES (NULL, 0, 'ask', 'claude', 'question', 'engine failed', 't2', 't3')`)

	var rows []activityRow
	json.Unmarshal(call(t, handler, "GET", "/api/cases/client-a/activity?after=1", "").Body.Bytes(), &rows)
	if len(rows) != 2 || rows[0].ID != 2 || rows[1].Kind != "evidence" || !strings.Contains(string(rows[1].ArtifactIDs), "aaaa") {
		t.Fatalf("activity after 1: %+v", rows)
	}
	json.Unmarshal(call(t, handler, "GET", "/api/cases/client-a/activity?tail=2", "").Body.Bytes(), &rows)
	if len(rows) != 2 || rows[0].ID != 2 || rows[1].ID != 3 {
		t.Fatalf("activity tail: %+v", rows)
	}
	var calls []invocationRow
	json.Unmarshal(call(t, handler, "GET", "/api/cases/client-a/invocations", "").Body.Bytes(), &calls)
	if len(calls) != 2 || calls[0].Role != "ask" || calls[0].RunID != nil || calls[1].PromptText != "" || calls[1].PromptBytes == 0 {
		t.Fatalf("invocation list: %+v", calls)
	}
	var detail invocationRow
	json.Unmarshal(call(t, handler, "GET", "/api/cases/client-a/invocations/1", "").Body.Bytes(), &detail)
	if detail.PromptText != `{"instructions":"RECON"}` || *detail.RunID != 1 {
		t.Fatalf("invocation detail: %+v", detail)
	}
	if code := call(t, handler, "GET", "/api/cases/client-a/invocations/9", "").Code; code != http.StatusNotFound {
		t.Fatalf("missing invocation returned %d", code)
	}
	if body := call(t, handler, "GET", "/api/cases/other/activity", "").Body.String(); strings.TrimSpace(body) != "[]" {
		t.Fatalf("case without a store returned %s", body)
	}
}

func TestActivityStreamDeliversNewRowsAfterLastEventID(t *testing.T) {
	handler, options := dashboard(t, &caseFixture{}, &sweepFixture{})
	store := sweepStore(t, options.sweepPath("legacy"))
	insertRun(t, store, "running", time.Now().UTC())
	for _, summary := range []string{"first", "second"} {
		store.Exec(`INSERT INTO sweep_activity (run_id, at, worker, kind, summary) VALUES (1, 'now', 'system', 'text', ?)`, summary)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1600*time.Millisecond)
	defer cancel()
	request := httptest.NewRequest("GET", "http://"+testHost+"/api/stream?case=legacy", nil).WithContext(ctx)
	request.Header.Set("Last-Event-ID", "1")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	body := response.Body.String()
	if response.Header().Get("Content-Type") != "text/event-stream" || !strings.Contains(body, "id: 2\n") ||
		strings.Contains(body, "id: 1\n") || !strings.Contains(body, `"summary":"second"`) {
		t.Fatalf("stream body: %q", body)
	}
}

func TestAskRouteValidatesAndAllowsOneQuestionPerCase(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	backend := &caseFixture{ask: func(slug, question string, invocation int64, engine string) (json.RawMessage, error) {
		if question == "slow" {
			entered <- struct{}{}
			<-release
		}
		return json.RawMessage(`{"answer":"From invocation 3.","cited":[3],"engine":"` + engine + `"}`), nil
	}}
	handler, _ := dashboard(t, backend, &sweepFixture{})
	for _, body := range []string{`{"question":"  "}`, `{"question":"` + strings.Repeat("x", intake.MaxAskQuestion+1) + `"}`,
		`{"question":"q","invocation":-1}`, `{"question":"q","engine":"unknown"}`} {
		if code := call(t, handler, "POST", "/api/cases/legacy/ask", body).Code; code != http.StatusBadRequest {
			t.Errorf("ask %.30s returned %d", body, code)
		}
	}
	response := call(t, handler, "POST", "/api/cases/legacy/ask", `{"question":"why ct first?","invocation":3,"engine":"gemini-api"}`)
	if response.Code != 200 || !strings.Contains(response.Body.String(), "From invocation 3") || !strings.Contains(response.Body.String(), "gemini-api") {
		t.Fatalf("ask returned %d %s", response.Code, response.Body)
	}
	agyResp := call(t, handler, "POST", "/api/cases/legacy/ask", `{"question":"why ct first?","invocation":3,"engine":"agy"}`)
	if agyResp.Code != 200 || !strings.Contains(agyResp.Body.String(), `"agy"`) {
		t.Fatalf("ask with agy returned %d %s", agyResp.Code, agyResp.Body)
	}
	done := make(chan int)
	go func() { done <- call(t, handler, "POST", "/api/cases/legacy/ask", `{"question":"slow"}`).Code }()
	<-entered
	if code := call(t, handler, "POST", "/api/cases/legacy/ask", `{"question":"again"}`).Code; code != http.StatusTooManyRequests {
		t.Fatalf("concurrent ask returned %d", code)
	}
	close(release)
	if code := <-done; code != 200 {
		t.Fatalf("slow ask returned %d", code)
	}
}

func TestScopeRoutesValidateEdits(t *testing.T) {
	backend := &caseFixture{}
	handler, _ := dashboard(t, backend, &sweepFixture{})
	if code := call(t, handler, "GET", "/api/cases/legacy/scope", "").Code; code != 200 {
		t.Fatalf("show returned %d", code)
	}
	ok := call(t, handler, "POST", "/api/cases/client-a/scope", `{"action":"add","rules":["example.test","*.example.test"]}`)
	if ok.Code != 200 || backend.asked[0] != "scope:add:example.test,*.example.test" {
		t.Fatalf("add returned %d, %v", ok.Code, backend.asked)
	}
	for _, body := range []string{`{"action":"wipe","rules":["a.test"]}`, `{"action":"add","rules":[]}`,
		`{"action":"add","rules":["--exclude"]}`, `{"action":"add","rules":["a b"]}`} {
		if code := call(t, handler, "POST", "/api/cases/client-a/scope", body).Code; code != http.StatusBadRequest {
			t.Errorf("%s returned %d", body, code)
		}
	}
	if code := call(t, handler, "POST", "/api/cases/client-a/scope", `{"action":"add","rules":["a.test"]}`,
		"http://evil.test").Code; code != http.StatusForbidden {
		t.Fatalf("cross-origin scope edit returned %d", code)
	}
}

type watchFixture struct {
	mu      sync.Mutex
	started []intake.Watch
	stopped []string
	running bool
	err     error
}

func (w *watchFixture) Start(_ string, req intake.Watch) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.err != nil {
		return w.err
	}
	w.started = append(w.started, req)
	w.running = true
	return nil
}

func (w *watchFixture) Stop(_ context.Context, slug string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.stopped = append(w.stopped, slug)
	w.running = false
	return nil
}

func (w *watchFixture) Running(string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.running
}

func TestWatchAndAlertsRoutes(t *testing.T) {
	state := t.TempDir()
	index, err := db.Open(filepath.Join(state, "index.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { index.Close() })
	watches := &watchFixture{}
	options := Options{StateDir: state, CasesDir: filepath.Join(state, "cases"), Sweeps: &sweepFixture{}, Watches: watches}
	handler := NewDashboard(&caseFixture{}, testHost, index, options)

	if err := os.WriteFile(filepath.Join(state, "alerts.jsonl"),
		[]byte(`{"type":"new_subdomain","target":"a.example.test"}`+"\n"+`{"type":"leaked_credential","repo":"acme/web"}`+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	resp := call(t, handler, "GET", "/api/cases/legacy/alerts", "")
	if resp.Code != 200 || !strings.Contains(resp.Body.String(), "leaked_credential") {
		t.Fatalf("alerts returned %d %s", resp.Code, resp.Body)
	}
	startBody := `{"domain":"example.test","org":"acme-corp","mode":"passive","interval":60,"auto_sweep":true,"webhook_url":"https://hooks.slack.com/services/T1/B2/abc"}`
	if code := call(t, handler, "POST", "/api/cases/legacy/watch", startBody).Code; code != http.StatusAccepted {
		t.Fatalf("watch start returned %d", code)
	}
	if len(watches.started) != 1 || watches.started[0].Domain != "example.test" || !watches.started[0].AutoSweep {
		t.Fatalf("watch got %+v", watches.started)
	}
	for _, bad := range []string{`{}`, `{"domain":"example.test","interval":5}`, `{"domain":"example.test","webhook_url":"http://insecure.test"}`} {
		if code := call(t, handler, "POST", "/api/cases/legacy/watch", bad).Code; code != http.StatusBadRequest {
			t.Errorf("bad watch %s returned %d", bad, code)
		}
	}
	if code := call(t, handler, "POST", "/api/cases/legacy/watch/stop", `{}`).Code; code != http.StatusAccepted || watches.stopped[0] != "legacy" {
		t.Fatalf("watch stop returned %d %v", code, watches.stopped)
	}
}

type resumerSweepFixture struct {
	sweepFixture
	resumed []intake.SweepResume
}

func (s *resumerSweepFixture) Resume(_ string, request intake.SweepResume) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	s.resumed = append(s.resumed, request)
	return nil
}

type wave4CaseFixture struct {
	caseFixture
	correlate func(slug string) (json.RawMessage, error)
	audit     func(slug string, llm bool, engine, model string) (json.RawMessage, error)
	brief     func(slug string) ([]byte, error)
}

func (f *wave4CaseFixture) Correlate(_ context.Context, slug string) (json.RawMessage, error) {
	return f.correlate(slug)
}

func (f *wave4CaseFixture) Audit(_ context.Context, slug string, llm bool, engine, model string) (json.RawMessage, error) {
	return f.audit(slug, llm, engine, model)
}

func (f *wave4CaseFixture) Brief(_ context.Context, slug string) ([]byte, error) {
	return f.brief(slug)
}

func TestValidEngineGoalAndSweepResumeArgs(t *testing.T) {
	for _, eng := range []string{"agy", "claude", "codex", "anthropic-api", "gemini-api", "openai-api", "ollama"} {
		if !intake.ValidEngine(eng) {
			t.Errorf("ValidEngine(%q) = false, want true", eng)
		}
	}
	for _, bad := range []string{"", "unknown", "claude;rm", "OPENAI-API"} {
		if intake.ValidEngine(bad) {
			t.Errorf("ValidEngine(%q) = true, want false", bad)
		}
	}
	args, err := intake.Sweep{Seed: "example.test", Goal: "  map shadow AI endpoints  ", Analyze: true}.Args()
	if err != nil {
		t.Fatalf("Sweep with Goal failed: %v", err)
	}
	if !strings.Contains(strings.Join(args, " "), "--goal=map shadow AI endpoints") {
		t.Fatalf("missing --goal in args: %v", args)
	}
	for _, badGoal := range []string{
		strings.Repeat("a", intake.MaxSweepGoal+1),
		"line1\nline2",
		"line1\rline2",
		"null\x00byte",
	} {
		if _, err := (intake.Sweep{Seed: "example.test", Goal: badGoal}).Args(); err == nil {
			t.Errorf("bad goal %q was accepted", badGoal)
		}
	}
	rArgs, err := intake.SweepResume{RunID: 7, Rounds: 4, ToolCalls: 25, Engine: "agy", Model: "gemini-2.5-pro"}.Args()
	if err != nil {
		t.Fatalf("SweepResume.Args failed: %v", err)
	}
	joined := strings.Join(rArgs, " ")
	for _, want := range []string{"auto --resume --quiet", "--run-id=7", "--max-rounds=4", "--max-tool-calls=25", "--engine=agy", "--model=gemini-2.5-pro"} {
		if !strings.Contains(joined, want) {
			t.Errorf("resume args %q missing %q", joined, want)
		}
	}
	for _, good := range []string{"gemini-2.5-pro", "qwen2.5:14b", "org/model:v1"} {
		if !intake.ValidModel(good) {
			t.Errorf("ValidModel rejected valid model %q", good)
		}
	}
	for _, bad := range []string{"-flag", "--flag", ".hidden", "/abs", "a/../b", "a//b", "models/gemini/", "bad model!"} {
		if intake.ValidModel(bad) {
			t.Errorf("ValidModel accepted invalid model %q", bad)
		}
	}
	for _, bad := range []intake.SweepResume{
		{RunID: -1},
		{Rounds: intake.MaxSweepRounds + 1},
		{ToolCalls: intake.MaxSweepToolCalls + 1},
		{Engine: "bogus"},
		{Model: "bad model!"},
		{Model: "models/../secret"},
		{Model: "--inject"},
	} {
		if _, err := bad.Args(); err == nil {
			t.Errorf("bad SweepResume %+v was accepted", bad)
		}
	}
	gaArgs, err := intake.Run{Mode: "passive", Source: "github-actions", Kind: "organization", Seed: "acme"}.Args()
	if err != nil || strings.Join(gaArgs, " ") != "github-actions --org=acme" {
		t.Fatalf("github-actions run args: %v %v", gaArgs, err)
	}
	if _, err := (intake.Run{Mode: "passive", Source: "github-actions", Kind: "domain", Seed: "example.test"}).Args(); err == nil {
		t.Fatal("github-actions accepted domain kind")
	}
}

func TestRunsRouteAndInterruptedDegradedHealth(t *testing.T) {
	handler, options := dashboard(t, &caseFixture{}, &sweepFixture{})
	empty := call(t, handler, "GET", "/api/cases/legacy/runs", "")
	if empty.Code != 200 || strings.TrimSpace(empty.Body.String()) != "[]" {
		t.Fatalf("missing store runs: %d %s", empty.Code, empty.Body)
	}

	store := sweepStore(t, options.sweepPath("legacy"))
	insertRun(t, store, "interrupted", time.Now().UTC())
	_, err := store.Exec(`INSERT INTO sweep_checkpoints (run_id, round, phase, state_json, created_at)
		VALUES (1, 2, 'post_analyze', '{}', '2026-01-01T00:00:00Z')`)
	if err != nil {
		t.Fatal(err)
	}
	var status struct {
		Run sweepRun `json:"run"`
	}
	if err := json.Unmarshal(call(t, handler, "GET", "/api/cases/legacy/sweep", "").Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if !status.Run.Health.Degraded {
		t.Fatalf("interrupted run should mark health degraded: %+v", status.Run.Health)
	}

	var runs []sweepRunRow
	resp := call(t, handler, "GET", "/api/cases/legacy/runs", "")
	if resp.Code != 200 || json.Unmarshal(resp.Body.Bytes(), &runs) != nil {
		t.Fatalf("runs route: %d %s", resp.Code, resp.Body)
	}
	if len(runs) != 1 || runs[0].ID != 1 || runs[0].Phase != "post_analyze" || runs[0].State != "interrupted" {
		t.Fatalf("unexpected runs payload: %+v", runs)
	}

	// Legacy DB lacking sweep_checkpoints and parent_run_id must still succeed cleanly.
	legacyPath := options.sweepPath("old-case")
	if err := os.MkdirAll(filepath.Dir(legacyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	oldDB, err := sql.Open("sqlite", legacyPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { oldDB.Close() })
	_, err = oldDB.Exec(`CREATE TABLE sweep_runs (
		id INTEGER PRIMARY KEY AUTOINCREMENT, started_at TEXT NOT NULL, finished_at TEXT,
		heartbeat_at TEXT NOT NULL, state TEXT NOT NULL, stop_reason TEXT NOT NULL DEFAULT '',
		mode TEXT NOT NULL, seed_kind TEXT NOT NULL, seed_value TEXT NOT NULL,
		goal TEXT NOT NULL DEFAULT '', engine TEXT NOT NULL, max_rounds INTEGER NOT NULL,
		max_tool_calls INTEGER NOT NULL, rounds INTEGER NOT NULL DEFAULT 0, tool_calls INTEGER NOT NULL DEFAULT 0,
		new_artifacts INTEGER NOT NULL DEFAULT 0, new_exposures INTEGER NOT NULL DEFAULT 0, pid INTEGER NOT NULL DEFAULT 0
	);
	INSERT INTO sweep_runs (started_at, heartbeat_at, state, mode, seed_kind, seed_value, engine, max_rounds, max_tool_calls)
	VALUES ('t0', 't1', 'completed', 'passive', 'domain', 'old.test', 'claude', 10, 50);`)
	if err != nil {
		t.Fatal(err)
	}
	oldResp := call(t, handler, "GET", "/api/cases/old-case/runs", "")
	var oldRuns []sweepRunRow
	if oldResp.Code != 200 || json.Unmarshal(oldResp.Body.Bytes(), &oldRuns) != nil || len(oldRuns) != 1 || oldRuns[0].SeedValue != "old.test" || oldRuns[0].Phase != "" {
		t.Fatalf("legacy runs route failed: %d %s", oldResp.Code, oldResp.Body)
	}
}

func TestSweepResumeRoute(t *testing.T) {
	state := t.TempDir()
	index, err := db.Open(filepath.Join(state, "index.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { index.Close() })
	sweeps := &resumerSweepFixture{}
	options := Options{StateDir: state, CasesDir: filepath.Join(state, "cases"), Sweeps: sweeps}
	handler := NewDashboard(&caseFixture{}, testHost, index, options)

	resp := call(t, handler, "POST", "/api/cases/legacy/sweep/resume", `{"run_id":2,"rounds":5,"engine":"claude"}`)
	if resp.Code != http.StatusAccepted || !strings.Contains(resp.Body.String(), `"resumed":true`) {
		t.Fatalf("resume returned %d %s", resp.Code, resp.Body)
	}
	if len(sweeps.resumed) != 1 || sweeps.resumed[0].RunID != 2 || sweeps.resumed[0].Rounds != 5 {
		t.Fatalf("unexpected resume args: %+v", sweeps.resumed)
	}
	if code := call(t, handler, "POST", "/api/cases/legacy/sweep/resume", `{"extra":1}`).Code; code != http.StatusBadRequest {
		t.Fatalf("unknown field returned %d", code)
	}
	if code := call(t, handler, "POST", "/api/cases/legacy/sweep/resume", `{}`, "http://evil.test").Code; code != http.StatusForbidden {
		t.Fatalf("cross-origin resume returned %d", code)
	}
	sweeps.running = true
	if code := call(t, handler, "POST", "/api/cases/legacy/sweep/resume", `{}`).Code; code != http.StatusConflict {
		t.Fatalf("resume over running sweep returned %d", code)
	}
}

func TestChainsAuditAndBriefRoutes(t *testing.T) {
	state := t.TempDir()
	index, err := db.Open(filepath.Join(state, "index.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { index.Close() })

	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	var auditCalls int
	var auditMu sync.Mutex
	backend := &wave4CaseFixture{
		correlate: func(slug string) (json.RawMessage, error) {
			return json.RawMessage(`{"chains":[{"id":"c1","severity":"high","blast_radius_score":80,"title":"Origin bypass"}],"highest_leverage_fix":null,"summary":{"total_chains":1}}`), nil
		},
		audit: func(slug string, llm bool, engine, model string) (json.RawMessage, error) {
			auditMu.Lock()
			auditCalls++
			auditMu.Unlock()
			if llm && model == "slow-model" {
				entered <- struct{}{}
				<-release
			}
			if llm {
				return json.RawMessage(`{"coverage":{"completeness_pct":85},"executive_note":"Solid coverage.","engine":"` + engine + `"}`), nil
			}
			return json.RawMessage(`{"completeness_pct":72,"blind_spots":[]}`), nil
		},
		brief: func(slug string) ([]byte, error) {
			return []byte("# GhostRecon Brief (" + slug + ")\n\nSummary.\n"), nil
		},
	}
	options := Options{StateDir: state, CasesDir: filepath.Join(state, "cases"), Sweeps: &resumerSweepFixture{}}
	handler := NewDashboard(backend, testHost, index, options)

	// Chains
	chainsResp := call(t, handler, "GET", "/api/cases/legacy/chains", "")
	if chainsResp.Code != 200 || !strings.Contains(chainsResp.Body.String(), "Origin bypass") {
		t.Fatalf("chains returned %d %s", chainsResp.Code, chainsResp.Body)
	}

	// Audit GET: no cached row -> invokes backend
	auditResp := call(t, handler, "GET", "/api/cases/legacy/audit", "")
	if auditResp.Code != 200 || !strings.Contains(auditResp.Body.String(), `"completeness_pct":72`) {
		t.Fatalf("audit GET returned %d %s", auditResp.Code, auditResp.Body)
	}
	// Seed cached audit in sweep.sqlite -> GET returns cached row without backend call; ?fresh=1 bypasses cache
	store := sweepStore(t, options.sweepPath("legacy"))
	_, err = store.Exec(`INSERT INTO sweep_audits (run_id, created_at, completeness_pct, audit_json) VALUES (NULL, 't0', 91, '{"completeness_pct":91,"cached":true}')`)
	if err != nil {
		t.Fatal(err)
	}
	cachedResp := call(t, handler, "GET", "/api/cases/legacy/audit", "")
	if cachedResp.Code != 200 || !strings.Contains(cachedResp.Body.String(), `"cached":true`) {
		t.Fatalf("cached audit GET returned %d %s", cachedResp.Code, cachedResp.Body)
	}
	freshResp := call(t, handler, "GET", "/api/cases/legacy/audit?fresh=1", "")
	if freshResp.Code != 200 || !strings.Contains(freshResp.Body.String(), `"completeness_pct":72`) {
		t.Fatalf("fresh audit GET returned %d %s", freshResp.Code, freshResp.Body)
	}

	// Audit POST: validation, same-origin, LLM concurrency guard
	if code := call(t, handler, "POST", "/api/cases/legacy/audit", `{"llm":true}`, "http://evil.test").Code; code != http.StatusForbidden {
		t.Fatalf("cross-origin audit POST returned %d", code)
	}
	for _, bad := range []string{`{"llm":true,"engine":"bad"}`, `{"llm":true,"model":"bad model"}`, `{"extra":1}`} {
		if code := call(t, handler, "POST", "/api/cases/legacy/audit", bad).Code; code != http.StatusBadRequest {
			t.Errorf("bad audit POST %s returned %d", bad, code)
		}
	}
	postResp := call(t, handler, "POST", "/api/cases/legacy/audit", `{"llm":true,"engine":"gemini-api","model":"gemini-2.5-pro"}`)
	if postResp.Code != 200 || !strings.Contains(postResp.Body.String(), "Solid coverage.") {
		t.Fatalf("audit POST returned %d %s", postResp.Code, postResp.Body)
	}
	done := make(chan int)
	go func() {
		done <- call(t, handler, "POST", "/api/cases/legacy/audit", `{"llm":true,"engine":"agy","model":"slow-model"}`).Code
	}()
	<-entered
	if code := call(t, handler, "POST", "/api/cases/legacy/audit", `{"llm":true,"engine":"agy"}`).Code; code != http.StatusTooManyRequests {
		t.Fatalf("concurrent LLM audit returned %d", code)
	}
	close(release)
	if code := <-done; code != 200 {
		t.Fatalf("slow LLM audit returned %d", code)
	}

	// Brief GET (inline and download=1)
	briefResp := call(t, handler, "GET", "/api/cases/client-a/brief", "")
	if briefResp.Code != 200 || !strings.HasPrefix(briefResp.Header().Get("Content-Type"), "text/markdown") ||
		!strings.Contains(briefResp.Body.String(), "# GhostRecon Brief (client-a)") ||
		briefResp.Header().Get("Content-Disposition") != "" ||
		briefResp.Header().Get("Cache-Control") != "no-store" ||
		briefResp.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("brief inline returned %d ct=%q cd=%q cc=%q xcto=%q body=%q", briefResp.Code,
			briefResp.Header().Get("Content-Type"), briefResp.Header().Get("Content-Disposition"),
			briefResp.Header().Get("Cache-Control"), briefResp.Header().Get("X-Content-Type-Options"),
			briefResp.Body.String())
	}
	dlResp := call(t, handler, "GET", "/api/cases/client-a/brief?download=1", "")
	if dlResp.Code != 200 || dlResp.Header().Get("Content-Disposition") != `attachment; filename="ghostrecon-brief-client-a.md"` ||
		dlResp.Header().Get("Cache-Control") != "no-store" ||
		dlResp.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("brief download returned %d cd=%q cc=%q xcto=%q", dlResp.Code,
			dlResp.Header().Get("Content-Disposition"), dlResp.Header().Get("Cache-Control"),
			dlResp.Header().Get("X-Content-Type-Options"))
	}
}
