package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"ghost/db"
	"ghost/intake"
)

// harness: a real exploration in Postgres, a running intent, and stubbed engine + fetch.
type harness struct {
	t        *testing.T
	d        *db.DB
	expID    int64
	intentID int64
	sc       Scope
	fetched  []string // URLs GHOST actually sent
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	d, err := db.Open(context.Background(), db.DefaultDSN())
	if err != nil {
		t.Skipf("no Postgres reachable, skipping: %v", err)
	}
	ctx := context.Background()
	res, err := intake.CreateTask(ctx, d, intake.Program{
		Name:     "ghost-agent-test-" + strconv.FormatInt(time.Now().UnixNano()%1e9, 10),
		InScope:  []string{"*.example.com", "app.example.com"},
		OutScope: []string{"blog.example.com"},
	})
	if err != nil {
		d.Close()
		t.Fatalf("CreateTask: %v", err)
	}
	iid, err := d.AddNode(ctx, res.ExplorationID, "intent", "running", map[string]any{"summary": "test intent"})
	if err != nil {
		t.Fatal(err)
	}
	targets, err := d.TaskTargets(ctx, res.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, d: d, expID: res.ExplorationID, intentID: iid,
		sc: Scope{In: []string{"*.example.com"}, Out: []string{"blog.example.com"}, TaskTargets: targets}}
	// Cleanup uses its own connection: one test deliberately closes h.d mid-run.
	cleanDB, err := db.Open(ctx, db.DefaultDSN())
	if err != nil {
		t.Fatalf("cleanup connection: %v", err)
	}
	origRun, origGet := runEngine, gatedGet
	t.Cleanup(func() {
		runEngine, gatedGet = origRun, origGet
		_ = cleanDB.DeleteCompany(context.Background(), res.CompanyID)
		cleanDB.Close()
		d.Close()
	})
	gatedGet = func(_ context.Context, raw string, _ Scope) FetchResult {
		h.fetched = append(h.fetched, raw)
		return FetchResult{URL: raw, Status: 200, Headers: http.Header{"Server": {"nginx/1.18"}},
			Body: "Traceback: java.lang.NullPointerException at com.acme.Foo"}
	}
	return h
}

// engine stubs: probes is the JSON for the probe-planning call; analyze produces the
// analyzer's reply (and may fail). Any other role is a test bug.
func (h *harness) stubEngine(probes []string, analyze func() (string, error)) {
	runEngine = func(_ context.Context, _ Engine, system, _ string, _ time.Duration) (string, error) {
		switch system {
		case probeSystem:
			var ps []map[string]string
			for _, u := range probes {
				ps = append(ps, map[string]string{"url": u, "check": "x"})
			}
			b, _ := json.Marshal(map[string]any{"probes": ps})
			return string(b), nil
		case analyzeSystem:
			return analyze()
		}
		h.t.Fatalf("unexpected engine role: %.40q", system)
		return "", nil
	}
}

func (h *harness) work() error {
	return workLive(context.Background(), h.d, Claude, h.expID, h.intentID, "test intent", "test goal", h.sc, nil)
}

func (h *harness) nodes(kind string) []db.NodeRow {
	all, err := h.d.Nodes(context.Background(), h.expID)
	if err != nil {
		h.t.Fatal(err)
	}
	var out []db.NodeRow
	for _, n := range all {
		if n.Kind == kind {
			out = append(out, n)
		}
	}
	return out
}

func (h *harness) intentState() string {
	for _, n := range h.nodes("intent") {
		if n.ID == h.intentID {
			return n.State
		}
	}
	return ""
}

func (h *harness) hasErrorActivity() bool {
	acts, _ := h.d.RecentActivity(context.Background(), h.expID, 0, 500)
	for _, a := range acts {
		if a.IsError && a.Worker == "worker" {
			return true
		}
	}
	return false
}

func (h *harness) activityContains(sub string) bool {
	acts, _ := h.d.RecentActivity(context.Background(), h.expID, 0, 500)
	for _, a := range acts {
		if strings.Contains(a.Summary, sub) {
			return true
		}
	}
	return false
}

const okProbe = "https://app.example.com/debug"

// #3: when every probe fails there is no evidence — never record a "clean" observed fact.
func TestWorkLiveAllProbesFailIsBlockedNotClean(t *testing.T) {
	h := newHarness(t)
	gatedGet = func(_ context.Context, raw string, _ Scope) FetchResult {
		return FetchResult{URL: raw, Err: "dial tcp: lookup app.example.com: no such host"}
	}
	h.stubEngine([]string{okProbe, "https://app.example.com/b"}, func() (string, error) {
		t.Error("analyzer must not run when no probe produced a response")
		return "", nil
	})
	if err := h.work(); err == nil {
		t.Fatal("expected an error")
	}
	if st := h.intentState(); st != "blocked" {
		t.Errorf("intent state = %q, want blocked", st)
	}
	if n := len(h.nodes("fact")) + len(h.nodes("finding")); n != 0 {
		t.Errorf("recorded %d fact/finding nodes from zero evidence", n)
	}
	if !h.hasErrorActivity() {
		t.Error("no error activity logged")
	}
}

// #2: a failed/garbled analysis must not turn into an "observed, no signal" result.
func TestWorkLiveAnalysisFailureIsBlockedNotClean(t *testing.T) {
	for name, analyze := range map[string]func() (string, error){
		"engine error": func() (string, error) { return "", errors.New("claude reported a usage/rate limit") },
		"prose reply":  func() (string, error) { return "Looks fine to me, nothing to report.", nil },
		"broken json":  func() (string, error) { return `{"facts": [ {"summary": `, nil },
		"wrong shape":  func() (string, error) { return `{"facts": "none", "findings": 3}`, nil },
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.stubEngine([]string{okProbe}, analyze)
			if err := h.work(); err == nil {
				t.Fatal("expected an error")
			}
			if st := h.intentState(); st != "blocked" {
				t.Errorf("intent state = %q, want blocked", st)
			}
			if n := len(h.nodes("fact")); n != 0 {
				t.Errorf("recorded %d fact nodes after a failed analysis", n)
			}
			if !h.hasErrorActivity() {
				t.Error("no error activity logged")
			}
		})
	}
}

// #4: even when the run's context is cancelled mid-analysis, the end state must still be
// persisted (via the detached context) rather than leaving the intent 'running'.
func TestWorkLiveCancelledRunStillPersistsBlocked(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	h.stubEngine([]string{okProbe}, func() (string, error) {
		cancel() // the run's deadline fires during analysis
		return "", ctx.Err()
	})
	if err := workLive(ctx, h.d, Claude, h.expID, h.intentID, "test intent", "test goal", h.sc, nil); err == nil {
		t.Fatal("expected an error")
	}
	if st := h.intentState(); st != "blocked" {
		t.Errorf("intent left %q after cancellation, want blocked (not stuck running)", st)
	}
	if !h.hasErrorActivity() {
		t.Error("error activity was not persisted after cancellation")
	}
}

// #6: a finding whose endpoint/evidence GHOST cannot verify against the stored response
// is kept only as an UNVERIFIED claim (an inferred fact) — never a confirmed finding.
func TestWorkLiveUnverifiableFindingIsDemoted(t *testing.T) {
	h := newHarness(t)
	h.stubEngine([]string{okProbe}, func() (string, error) {
		return `{"facts":[],"findings":[
		  {"title":"Admin takeover","severity":"critical","endpoint":"https://admin.other-company.com/","excerpt":"java.lang.NullPointerException","evidence":"e","rationale":"r"},
		  {"title":"Paraphrased","severity":"high","endpoint":"` + okProbe + `","excerpt":"the server leaks a java exception","evidence":"e","rationale":"r"}]}`, nil
	})
	if err := h.work(); err != nil {
		t.Fatalf("work: %v", err)
	}
	if n := len(h.nodes("finding")); n != 0 {
		t.Fatalf("%d unverifiable findings were stored as findings", n)
	}
	facts := h.nodes("fact")
	if len(facts) != 2 {
		t.Fatalf("want 2 unverified-claim facts, got %d", len(facts))
	}
	for _, f := range facts {
		if !strings.Contains(f.Summary, "UNVERIFIED claim") {
			t.Errorf("fact not marked unverified: %q", f.Summary)
		}
	}
	if st := h.intentState(); st != "done" {
		t.Errorf("intent state = %q, want done", st)
	}
}

// A verifiable finding is stored with its receipt, linked to the intent via "proves".
func TestWorkLiveVerifiedFindingKeepsReceipt(t *testing.T) {
	h := newHarness(t)
	h.stubEngine([]string{okProbe}, func() (string, error) {
		return `{"facts":[],"findings":[{"title":"Java stack trace exposed","severity":"Medium ","endpoint":"` + okProbe +
			`","excerpt":"java.lang.NullPointerException at com.acme.Foo","evidence":"GET /debug returned a stack trace","rationale":"leaks internals"}]}`, nil
	})
	if err := h.work(); err != nil {
		t.Fatalf("work: %v", err)
	}
	finds := h.nodes("finding")
	if len(finds) != 1 {
		t.Fatalf("want 1 finding, got %d", len(finds))
	}
	if finds[0].State != "pending_review" {
		t.Fatalf("evidence-matched finding state = %q, want pending_review", finds[0].State)
	}
	var awaitingReview bool
	err := h.d.Pool.QueryRow(context.Background(), `SELECT
		accepted_at IS NULL AND reviewer IS NULL AND reproduction_attested IS NULL AND NOT submission_ready
		FROM finding_reviews WHERE finding_id=$1`, finds[0].ID).Scan(&awaitingReview)
	if err != nil || !awaitingReview {
		t.Fatalf("finding should have no acceptance and be ineligible for submission: %v, %v", awaitingReview, err)
	}
	var receipt, sev, review string
	err = h.d.Pool.QueryRow(context.Background(),
		`SELECT payload->>'receipt', payload->>'severity', payload->>'review' FROM exploration_nodes WHERE id=$1`,
		finds[0].ID).Scan(&receipt, &sev, &review)
	if err != nil {
		t.Fatal(err)
	}
	if sev != "medium" {
		t.Errorf("severity = %q, want normalized %q", sev, "medium")
	}
	if !strings.Contains(receipt, "Status: 200") || !strings.Contains(receipt, "NullPointerException") {
		t.Errorf("receipt does not hold the stored response: %q", receipt)
	}
	if !strings.Contains(review, "UNREVIEWED") {
		t.Errorf("finding must be flagged for operator review: %q", review)
	}
	var edges int
	_ = h.d.Pool.QueryRow(context.Background(),
		`SELECT count(*) FROM exploration_edges WHERE exploration_id=$1 AND src_id=$2 AND dst_id=$3 AND rel='proves'`,
		h.expID, h.intentID, finds[0].ID).Scan(&edges)
	if edges != 1 {
		t.Errorf("missing intent -proves-> finding edge")
	}
}

// #1/#11/#15: excluded, foreign, credentialed and malformed probes are never sent, and a
// malformed probe is reported as invalid, not as a scope violation.
func TestWorkLiveNeverSendsDisallowedProbes(t *testing.T) {
	h := newHarness(t)
	identity, err := h.d.TaskIdentity(context.Background(), h.expID)
	if err != nil || identity.ProgramID != 0 {
		t.Fatalf("expected an unlinked intake: %+v, %v", identity, err)
	}
	h.stubEngine([]string{
		"https://blog.example.com/wp-json/", // explicitly excluded (matches the wildcard!)
		"https://crt.sh/?q=example.com",     // foreign host
		"https://admin:pw@app.example.com/", // credentials
		"api.example.com/users",             // no scheme
		"https://sibling.example.com/",      // program inclusion only
		okProbe,                             // the only legitimate one
	}, func() (string, error) { return `{"facts":[],"findings":[]}`, nil })
	oldLive := LiveFetch
	LiveFetch = true
	defer func() { LiveFetch = oldLive }()
	if err := Work(context.Background(), h.d, Claude, h.expID, h.intentID, "test intent", "test goal", h.sc, nil); err != nil {
		t.Fatalf("work: %v", err)
	}
	if len(h.fetched) != 1 || h.fetched[0] != okProbe {
		t.Fatalf("GHOST sent %v, want only [%s]", h.fetched, okProbe)
	}
	if !h.activityContains("skipped invalid probe URL") {
		t.Error("malformed probe should be logged as invalid, not out-of-scope")
	}
	if !h.activityContains("skipped out-of-scope probe: https://blog.example.com") {
		t.Error("excluded host skip not logged")
	}
	// empty-but-valid analysis => an honest, hedged inferred fact (not an "observed" clean bill)
	facts := h.nodes("fact")
	if len(facts) != 1 || !strings.Contains(facts[0].Summary, "not proof") {
		t.Errorf("expected one hedged no-signal fact, got %+v", facts)
	}
	var conf string
	_ = h.d.Pool.QueryRow(context.Background(), `SELECT payload->>'confidence' FROM exploration_nodes WHERE id=$1`, facts[0].ID).Scan(&conf)
	if conf != "inferred" {
		t.Errorf("no-signal fact confidence = %q, want inferred", conf)
	}
}

// #9: if results cannot be persisted, the failure surfaces — it must not be reported as a
// clean iteration. (A fact with an oversized/invalid payload cannot be forced here, so this
// asserts the contract on the error path via a closed pool.)
func TestWorkLivePersistFailureSurfaces(t *testing.T) {
	h := newHarness(t)
	h.stubEngine([]string{okProbe}, func() (string, error) {
		h.d.Close() // the database goes away between analysis and persistence
		return `{"facts":[{"summary":"a real fact","confidence":"observed","source":"target_response"}],"findings":[]}`, nil
	})
	if err := h.work(); err == nil {
		t.Fatal("a persistence failure must return an error, not nil")
	}
}

// Writer hook: a finding saved by workLive on a verified-program task is queued for
// a duplicate check in the same transaction (closes the Phase A post-link gap).
func TestWorkLiveFindingQueuedForLinkedProgram(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	var taskID int64
	if err := h.d.Pool.QueryRow(ctx, `SELECT task_id FROM explorations WHERE id=$1`, h.expID).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	s := strconv.FormatInt(time.Now().UnixNano()%1e9, 10)
	if err := pgx.BeginFunc(ctx, h.d.Pool, func(tx pgx.Tx) error {
		return db.LinkProgram(ctx, tx, taskID, db.ProgramChoice{Name: "Hook " + s, Platform: "private",
			Reference: "fixture/worklive-" + s, VerifiedBy: "fixture"})
	}); err != nil {
		t.Fatal(err)
	}
	h.stubEngine([]string{okProbe}, func() (string, error) {
		return `{"facts":[],"findings":[{"title":"Java stack trace exposed","severity":"medium","endpoint":"` + okProbe +
			`","excerpt":"java.lang.NullPointerException at com.acme.Foo","evidence":"GET /debug returned a stack trace","rationale":"leaks internals"}]}`, nil
	})
	if err := h.work(); err != nil {
		t.Fatal(err)
	}
	finds := h.nodes("finding")
	if len(finds) != 1 {
		t.Fatalf("want 1 finding, got %d", len(finds))
	}
	var n int
	if err := h.d.Pool.QueryRow(ctx, `SELECT count(*) FROM finding_check_queue q JOIN companies c ON c.program_id=q.program_id
		JOIN tasks t ON t.company_id=c.id WHERE q.finding_id=$1 AND t.id=$2`, finds[0].ID, taskID).Scan(&n); err != nil || n != 1 {
		t.Fatalf("finding written after the link has %d queue rows (err %v), want 1", n, err)
	}
}
