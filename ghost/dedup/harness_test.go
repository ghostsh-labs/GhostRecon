package dedup

import (
	"context"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"ghost/db"
	"ghost/intake"
)

// stubOllama speaks Ollama's /api/tags and /api/embed over real HTTP, so tests run
// the production client. Vectors are chosen per redacted title.
type stubOllama struct {
	t   *testing.T
	srv *httptest.Server

	mu         sync.Mutex
	down       bool
	digest     string
	delay      time.Duration
	vectors    map[string][]float32 // redacted title -> vector
	empty      map[string]bool      // redacted title -> respond with no embedding
	inputs     []string             // every embed input received
	tagCalls   int
	embedCalls int
}

func newStub(t *testing.T) *stubOllama {
	s := &stubOllama{t: t, digest: "stubdigest01", vectors: map[string][]float32{}, empty: map[string]bool{}}
	s.srv = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *stubOllama) set(f func(*stubOllama)) { s.mu.Lock(); f(s); s.mu.Unlock() }

func (s *stubOllama) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	down, delay := s.down, s.delay
	s.mu.Unlock()
	if down { // like a stopped service: the connection drops with no response
		if hj, ok := w.(http.Hijacker); ok {
			if c, _, err := hj.Hijack(); err == nil {
				c.Close()
				return
			}
		}
		panic(http.ErrAbortHandler)
	}
	if delay > 0 {
		time.Sleep(delay)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch r.URL.Path {
	case "/api/tags":
		s.tagCalls++
		_ = json.NewEncoder(w).Encode(map[string]any{"models": []map[string]string{
			{"name": "nomic-embed-text:v1.5", "model": "nomic-embed-text:v1.5", "digest": s.digest},
			{"name": "nomic-embed-text:v1.5-next", "model": "nomic-embed-text:v1.5-next", "digest": "nextdigest"}}})
	case "/api/embed":
		s.embedCalls++
		var req struct{ Model, Input string }
		_ = json.NewDecoder(r.Body).Decode(&req)
		s.inputs = append(s.inputs, req.Input)
		title := titleOf(req.Input)
		if s.empty[title] {
			_, _ = w.Write([]byte(`{"embeddings":[]}`))
			return
		}
		v, ok := s.vectors[title]
		if !ok {
			v = hashVec(title)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"model": req.Model, "embeddings": [][]float32{v}})
	default:
		http.NotFound(w, r)
	}
}

func titleOf(input string) string {
	s := strings.TrimPrefix(input, TaskPrefix+"title: ")
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return s
}

// hashVec gives an unrelated title a deterministic, roughly orthogonal vector.
func hashVec(title string) []float32 {
	h := fnv.New64a()
	h.Write([]byte(title))
	seed := h.Sum64()
	v := make([]float32, Dimensions)
	for i := range v {
		seed = seed*6364136223846793005 + 1442695040888963407
		v[i] = float32(int64(seed>>33)%2001-1000) / 1000
	}
	return v
}

// mix returns a vector at cosine c to basis vector 0 (components on axes 0 and 1).
func mix(c float64, axis int) []float32 {
	v := make([]float32, Dimensions)
	v[0] = float32(c)
	v[axis] = float32(math.Sqrt(1 - c*c))
	return v
}

func basis(i int) []float32 { v := make([]float32, Dimensions); v[i] = 1; return v }

type clock struct {
	mu sync.Mutex
	t  time.Time
}

// clockLead puts the fake clock ahead of the database clock. Queue rows default
// next_attempt_at to the database's now(), and rows a test inserts are written after the
// clock is seeded, so the consumer's "now" must stay ahead of every such row for them to
// be due. (A fixed calendar date used to be the seed; once real time passed it, every
// queued row was "in the future" and the dedup tests failed.)
const clockLead = time.Hour

// newTestClock seeds the fake clock from the database clock, truncated to the second,
// plus clockLead. After that, time only moves when a test calls Add: deterministic and
// controllable, independent of the wall-clock date. Production uses time.Now (Config.Now).
func newTestClock(t *testing.T, ctx context.Context, d *db.DB) *clock {
	t.Helper()
	var dbNow time.Time
	if err := d.Pool.QueryRow(ctx, `SELECT now()`).Scan(&dbNow); err != nil {
		t.Fatalf("read database clock: %v", err)
	}
	return &clock{t: dbNow.UTC().Truncate(time.Second).Add(clockLead)}
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type logs struct {
	mu    sync.Mutex
	lines []string
}

func (l *logs) Logf(f string, a ...any) {
	l.mu.Lock()
	l.lines = append(l.lines, fmt.Sprintf(f, a...))
	l.mu.Unlock()
}
func (l *logs) has(sub string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, s := range l.lines {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

type fixture struct {
	t     *testing.T
	d     *db.DB
	ctx   context.Context
	stub  *stubOllama
	clock *clock
	logs  *logs
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	d, err := db.Open(ctx, db.DefaultDSN())
	if err != nil {
		t.Fatalf("fixture database: %v", err)
	}
	t.Cleanup(d.Close)
	// The queue is shared across the fixture database; start each test from a clean one.
	if _, err := d.Pool.Exec(ctx, `DELETE FROM finding_check_queue`); err != nil {
		t.Fatal(err)
	}
	return &fixture{t: t, d: d, ctx: ctx, stub: newStub(t), clock: newTestClock(t, ctx, d), logs: &logs{}}
}

func (f *fixture) consumer(mod func(*Config)) *Consumer {
	cfg := DefaultConfig()
	cfg.Now, cfg.Logf = f.clock.Now, f.logs.Logf
	cfg.RatePerMinute = 1000
	cfg.BatchSize = 100
	if mod != nil {
		mod(&cfg)
	}
	return NewConsumer(f.d, NewOllama(f.stub.srv.URL, cfg.OllamaModel()), cfg)
}

var suffixN int

func suffix() string {
	suffixN++
	return strconv.FormatInt(time.Now().UnixNano()%1e9, 10) + "-" + strconv.Itoa(suffixN)
}

type task struct {
	taskID, expID, companyID, programID int64
}

// program creates an intake linked to a new verified program.
func (f *fixture) program() task {
	s := suffix()
	return f.intake(&db.ProgramChoice{Name: "Dedup fixture " + s, Platform: "private",
		Reference: "fixture/dedup-" + s, VerifiedBy: "fixture"})
}

// sameProgram creates a second intake linked to an existing program.
func (f *fixture) sameProgram(programID int64) task {
	return f.intake(&db.ProgramChoice{ID: programID, VerifiedBy: "fixture"})
}

func (f *fixture) intake(choice *db.ProgramChoice) task {
	f.t.Helper()
	res, err := intake.CreateTask(f.ctx, f.d, intake.Program{Name: "dedup-fixture-" + suffix(),
		InScope: []string{"app.example.com"}, Identity: choice})
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = f.d.DeleteCompany(context.Background(), res.CompanyID) })
	var program int64
	if err := f.d.Pool.QueryRow(f.ctx, `SELECT program_id FROM companies WHERE id=$1`, res.CompanyID).Scan(&program); err != nil {
		f.t.Fatal(err)
	}
	return task{taskID: res.TaskID, expID: res.ExplorationID, companyID: res.CompanyID, programID: program}
}

// finding writes a finding through the production writer hook. The payload carries
// raw evidence that must never reach the fingerprint.
func (f *fixture) finding(tk task, title, rationale, endpoint string) int64 {
	f.t.Helper()
	id, err := f.d.AddPendingFinding(f.ctx, tk.expID, map[string]any{
		"summary": title, "severity": "high", "endpoint": endpoint, "rationale": rationale,
		"excerpt":  "RAW-EXCERPT session=SECRETCOOKIE",
		"evidence": "GET returned RAW-BODY with Authorization: Bearer RAWTOKEN",
		"receipt":  "Status: 200\nSet-Cookie: sid=RAWCOOKIE\nBody: RAW-RESPONSE-BODY",
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return id
}

// simple adds a finding whose redacted title is "<word> access control bypass" and sets
// its vector.
func (f *fixture) simple(tk task, word string, vec []float32) (int64, string) {
	title := word + " access control bypass"
	id := f.finding(tk, title, "any user can read another organization record without an ownership check",
		"https://app.example.com/api/v2/invoices/4411/download")
	if vec != nil {
		f.stub.set(func(s *stubOllama) { s.vectors[title] = vec })
	}
	return id, title
}

func (f *fixture) count(q string, args ...any) int {
	f.t.Helper()
	var n int
	if err := f.d.Pool.QueryRow(f.ctx, q, args...).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

func (f *fixture) run(c *Consumer) Pass {
	f.t.Helper()
	p, err := c.RunOnce(f.ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	return p
}

func (f *fixture) queueState(id int64) (state string, attempts int) {
	f.t.Helper()
	if err := f.d.Pool.QueryRow(f.ctx, `SELECT state, attempts FROM finding_check_queue WHERE finding_id=$1`, id).
		Scan(&state, &attempts); err != nil {
		return "absent", 0
	}
	return
}
