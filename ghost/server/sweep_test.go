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
