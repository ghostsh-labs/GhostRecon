package dedup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ghost/server"
)

// --- Redaction discipline -------------------------------------------------------------

func TestRedactionExcludesEvidenceAndIdentifiers(t *testing.T) {
	secrets := []string{"SECRETCOOKIE", "RAWTOKEN", "eyJhbGciOiJIUzI1NiJ9", "RAW-EXCERPT", "RAW-BODY",
		"RAW-RESPONSE-BODY", "RAWCOOKIE", "alice", "victim", "98765", "4815162342", "jonathan",
		"abc123", "quoted-evidence", "example", "acme"}
	payload := map[string]any{
		"summary": "IDOR on invoice download for alice@victim.example via https://api.example.com/invoices/98765?token=abc123",
		"rationale": `Jonathan's account 4815162342 can read another organization invoice; the response contained ` +
			`"quoted-evidence SECRETCOOKIE" and the attacker reused the token eyJhbGciOiJIUzI1NiJ9 without an ownership check.`,
		"endpoint": "https://acme.example.com/api/v2/invoices/98765/download?session=SECRETCOOKIE#frag",
		"excerpt":  "RAW-EXCERPT",
		"evidence": "RAW-BODY Authorization: Bearer RAWTOKEN",
		"receipt":  "Set-Cookie: sid=RAWCOOKIE\n\nRAW-RESPONSE-BODY",
		"headers":  map[string]any{"Cookie": "SECRETCOOKIE"},
	}
	f, missing := Build(payload)
	if len(missing) != 0 {
		t.Fatalf("unexpected missing fields %v for %+v", missing, f)
	}
	text := f.Text()
	for _, s := range secrets {
		if strings.Contains(strings.ToLower(text), strings.ToLower(s)) {
			t.Errorf("fingerprint text contains %q:\n%s", s, text)
		}
	}
	// Every word after the fixed labels is an approved term.
	body := strings.NewReplacer(TaskPrefix, " ", "title:", " ", "summary:", " ", "component:", " ").Replace(text)
	for _, w := range strings.Fields(body) {
		if !isApproved(w) {
			t.Errorf("unapproved word %q reached the fingerprint text", w)
		}
	}
	if f.Component != "api invoices download" {
		t.Errorf("component = %q, want path words only", f.Component)
	}
	sum := sha256.Sum256([]byte(text))
	if f.InputDigest() != hex.EncodeToString(sum[:]) || !strings.HasPrefix(text, "clustering: title: ") {
		t.Errorf("input digest must be sha256 of the exact prefixed text")
	}
	t.Logf("fingerprint text:\n%s", text)
}

// The text the service receives is exactly Fields.Text(), and input_digest hashes it.
func TestServiceReceivesOnlyRedactedText(t *testing.T) {
	fx := newFixture(t)
	tk := fx.program()
	id := fx.finding(tk, "IDOR on invoice download", "any user can read another organization invoice without an ownership check",
		"https://app.example.com/api/v2/invoices/77/download")
	fx.run(fx.consumer(nil))
	if len(fx.stub.inputs) != 1 {
		t.Fatalf("embed calls = %d, want 1", len(fx.stub.inputs))
	}
	got := fx.stub.inputs[0]
	for _, raw := range []string{"RAW", "SECRETCOOKIE", "Bearer", "Status: 200", "77", "app.example.com"} {
		if strings.Contains(got, raw) {
			t.Errorf("service received %q in %q", raw, got)
		}
	}
	var digest string
	if err := fx.d.Pool.QueryRow(fx.ctx, `SELECT input_digest FROM finding_fingerprints WHERE finding_id=$1`, id).Scan(&digest); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(got))
	if digest != hex.EncodeToString(sum[:]) {
		t.Errorf("input_digest %s does not hash the text that was sent", digest)
	}
}

// --- Missing fields ---------------------------------------------------------------------

func TestMissingFieldBlocksComputation(t *testing.T) {
	fx := newFixture(t)
	tk := fx.program()
	other, _ := fx.simple(tk, "invoice", basis(0))
	noTitle := fx.finding(tk, "Acme widget gizmo frobnicated", "any user can read another organization invoice without an ownership check",
		"https://app.example.com/api/invoices")
	noComponent := fx.finding(tk, "IDOR on invoice download", "any user can read another organization invoice without an ownership check",
		"https://app.example.com/9f8e7d6c/4411")
	c := fx.consumer(nil)
	p := fx.run(c)
	if p.SanitizedNeeded != 2 || p.Stored != 1 {
		t.Fatalf("pass = %+v, want 2 sanitized-needed and 1 stored", p)
	}
	for id, want := range map[int64]string{noTitle: FieldTitle, noComponent: FieldComponent} {
		var state string
		var fields []string
		if err := fx.d.Pool.QueryRow(fx.ctx, `SELECT state, missing_fields FROM finding_check_queue WHERE finding_id=$1`, id).
			Scan(&state, &fields); err != nil {
			t.Fatal(err)
		}
		if state != "sanitized_needed" || !slices.Equal(fields, []string{want}) {
			t.Errorf("finding %d: state=%s missing=%v, want sanitized_needed [%s]", id, state, fields, want)
		}
		if n := fx.count(`SELECT count(*) FROM finding_fingerprints WHERE finding_id=$1`, id) +
			fx.count(`SELECT count(*) FROM finding_comparisons WHERE $1 IN (subject_finding_id, candidate_finding_id)`, id) +
			fx.count(`SELECT count(*) FROM finding_check_results WHERE finding_id=$1`, id); n != 0 {
			t.Errorf("finding %d needing a sanitized description has %d fingerprint/comparison/result rows", id, n)
		}
	}
	if fx.stub.embedCalls != 1 {
		t.Errorf("embed calls = %d; only %d should have been sent", fx.stub.embedCalls, other)
	}
	// Not retried automatically.
	fx.clock.Add(2 * time.Hour)
	if p := fx.run(c); p.SanitizedNeeded != 0 || p.Stored != 0 {
		t.Errorf("sanitized-needed rows were picked up again: %+v", p)
	}
}

// --- Isolation and self-exclusion ---------------------------------------------------------

func TestCrossProgramIsolation(t *testing.T) {
	fx := newFixture(t)
	p1, p2 := fx.program(), fx.program()
	a, _ := fx.simple(p1, "invoice", basis(0))
	b, _ := fx.simple(p2, "invoice", nil) // identical text, so the identical vector
	fx.run(fx.consumer(nil))
	if n := fx.count(`SELECT count(*) FROM finding_comparisons WHERE subject_finding_id IN ($1,$2)`, a, b); n != 0 {
		t.Fatalf("identical findings in different programs produced %d comparisons", n)
	}
	if n := fx.count(`SELECT count(*) FROM finding_check_results WHERE finding_id IN ($1,$2) AND candidates_compared=0`, a, b); n != 2 {
		t.Fatalf("both checks should complete with zero candidates, got %d", n)
	}
}

func TestSelfExclusion(t *testing.T) {
	fx := newFixture(t)
	tk := fx.program()
	a, _ := fx.simple(tk, "invoice", basis(0))
	c := fx.consumer(nil)
	fx.run(c)
	// Re-check the same finding: its own stored fingerprint must not become a candidate.
	if _, err := fx.d.Pool.Exec(fx.ctx, `INSERT INTO finding_check_queue(finding_id, program_id) VALUES($1,$2)`, a, tk.programID); err != nil {
		t.Fatal(err)
	}
	fx.run(c)
	if n := fx.count(`SELECT count(*) FROM finding_comparisons WHERE subject_finding_id=$1 OR candidate_finding_id=$1`, a); n != 0 {
		t.Fatalf("finding compared to itself: %d rows", n)
	}
	if _, err := fx.d.Pool.Exec(fx.ctx, `INSERT INTO finding_comparisons VALUES($1,$1,$2,1,'v','r',0,now())`, a, tk.programID); err == nil {
		t.Fatal("the table accepted a self-comparison")
	}
}

// --- Version stamping ---------------------------------------------------------------------

func TestVersionChangeDoesNotReuseComparisons(t *testing.T) {
	fx := newFixture(t)
	tk := fx.program()
	a, _ := fx.simple(tk, "invoice", basis(0))
	b, _ := fx.simple(tk, "order", mix(0.95, 1))
	fx.run(fx.consumer(nil))
	if n := fx.count(`SELECT count(*) FROM finding_comparisons WHERE redaction_version=$3 AND subject_finding_id IN ($1,$2)`, a, b, RedactionVersion); n != 2 {
		t.Fatalf("base-version pair rows = %d, want 2", n)
	}
	for _, tc := range []struct{ name, mv, rv string }{{"redaction", "v1.5", RedactionVersion + "-next"}, {"model", "v1.5-next", RedactionVersion}} {
		t.Run(tc.name, func(t *testing.T) {
			c := fx.consumer(func(cfg *Config) { cfg.ModelVersion, cfg.RedactionVersion = tc.mv, tc.rv })
			// Only A is re-fingerprinted: B still has an old-version fingerprint, so A has no
			// compatible candidate and no old comparison is reused.
			if _, err := fx.d.Pool.Exec(fx.ctx, `INSERT INTO finding_check_queue(finding_id, program_id) VALUES($1,$2)`, a, tk.programID); err != nil {
				t.Fatal(err)
			}
			fx.run(c)
			if n := fx.count(`SELECT count(*) FROM finding_comparisons WHERE model_version=$1 AND redaction_version=$2`, tc.mv, tc.rv); n != 0 {
				t.Fatalf("new-version check reused or compared against an old-version fingerprint: %d rows", n)
			}
			var cands int
			if err := fx.d.Pool.QueryRow(fx.ctx, `SELECT candidates_compared FROM finding_check_results
				WHERE finding_id=$1 AND model_version=$2 AND redaction_version=$3`, a, tc.mv, tc.rv).Scan(&cands); err != nil || cands != 0 {
				t.Fatalf("new-version result for A: candidates=%d err=%v, want 0", cands, err)
			}
			if _, err := fx.d.Pool.Exec(fx.ctx, `INSERT INTO finding_check_queue(finding_id, program_id) VALUES($1,$2)`, b, tk.programID); err != nil {
				t.Fatal(err)
			}
			fx.run(c)
			if n := fx.count(`SELECT count(*) FROM finding_comparisons WHERE model_version=$1 AND redaction_version=$2`, tc.mv, tc.rv); n != 2 {
				t.Fatalf("after both are re-fingerprinted the new-version pair should exist: %d rows", n)
			}
			// Put both back on the base versions for the next subtest.
			for _, id := range []int64{a, b} {
				_, _ = fx.d.Pool.Exec(fx.ctx, `INSERT INTO finding_check_queue(finding_id, program_id) VALUES($1,$2)`, id, tk.programID)
			}
			fx.run(fx.consumer(nil))
		})
	}
	if n := fx.count(`SELECT count(DISTINCT (model_version, redaction_version)) FROM finding_check_results WHERE finding_id=$1`, a); n != 3 {
		t.Errorf("results per version for A = %d, want 3 kept as history", n)
	}
}

// --- Threshold boundaries, and no enforcement -----------------------------------------------

func TestThresholdBoundariesAreRecordedNotEnforced(t *testing.T) {
	fx := newFixture(t)
	tk := fx.program()
	subject, _ := fx.simple(tk, "invoice", basis(0))
	type cand struct {
		word  string
		score float64
		vec   []float32
	}
	exact80 := make([]float32, Dimensions) // (4,3): cosine exactly 4/5
	exact80[0], exact80[1] = 4, 3
	cands := []cand{
		{"order", 0.60, mix(0.60, 7)}, {"profile", 0.79, mix(0.79, 2)}, {"avatar", 0.80, exact80},
		{"export", 0.91, mix(0.91, 4)}, {"report", 0.92, mix(0.92, 5)}, {"comment", 0.99, mix(0.99, 6)},
	}
	ids := map[string]int64{}
	for _, c := range cands {
		ids[c.word], _ = fx.simple(tk, c.word, c.vec)
	}
	fx.run(fx.consumer(nil))

	for _, c := range cands {
		var score float64
		err := fx.d.Pool.QueryRow(fx.ctx, `SELECT cosine_score FROM finding_comparisons
			WHERE subject_finding_id=$1 AND candidate_finding_id=$2`, subject, ids[c.word]).Scan(&score)
		if c.score < StoreFloor {
			if err == nil {
				t.Errorf("%.2f is below the %.2f storage floor but was stored", c.score, StoreFloor)
			}
			continue
		}
		if err != nil || math.Abs(score-c.score) > 1e-5 {
			t.Errorf("pair at %.2f: stored %.7f, err %v", c.score, score, err)
			continue
		}
		var advise, hold bool
		if err := fx.d.Pool.QueryRow(fx.ctx, `SELECT would_advise, would_hold FROM finding_check_results WHERE finding_id=$1`,
			ids[c.word]).Scan(&advise, &hold); err != nil {
			t.Fatal(err)
		}
		// Bands apply to the stored score; float32 vectors land within ~1e-7 of the target.
		if advise != (float32(score) >= AdvisoryThreshold) || hold != (float32(score) >= StrongThreshold) {
			t.Errorf("pair at %.7f: advise=%v hold=%v disagree with the provisional bands", score, advise, hold)
		}
		t.Logf("target %.2f stored %.7f advise=%v hold=%v", c.score, score, advise, hold)
	}
	var advise, hold bool
	if err := fx.d.Pool.QueryRow(fx.ctx, `SELECT would_advise, would_hold FROM finding_check_results WHERE finding_id=$1`, subject).
		Scan(&advise, &hold); err != nil || !advise || !hold {
		t.Fatalf("subject with a 0.99 pair: advise=%v hold=%v err=%v, want both recorded", advise, hold, err)
	}
	var exact float64
	_ = fx.d.Pool.QueryRow(fx.ctx, `SELECT cosine_score FROM finding_comparisons WHERE subject_finding_id=$1 AND candidate_finding_id=$2`,
		subject, ids["avatar"]).Scan(&exact)
	if float32(exact) < AdvisoryThreshold {
		t.Errorf("an exact 0.80 pair stored %.9f, below the advisory threshold", exact)
	}

	// Phase B changes nothing for the operator: a would-hold finding is still accepted
	// and becomes submission-ready exactly as in Phase 3.
	acceptAndExpectReady(t, fx, tk, subject)
}

func acceptAndExpectReady(t *testing.T, fx *fixture, tk task, finding int64) {
	t.Helper()
	h := server.New(fx.d).Handler()
	r := httptest.NewRequest("POST", fmt.Sprintf("/api/tasks/%d/findings/%d/accept", tk.taskID, finding),
		strings.NewReader(`{"reviewer":"Fixture Reviewer","reproduction_attested":true}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusNoContent { // Phase 3 acceptance answers 204
		t.Fatalf("acceptance changed in Phase B: got %d %s, want 204", w.Code, w.Body)
	}
	var ready bool
	if err := fx.d.Pool.QueryRow(fx.ctx, `SELECT submission_ready FROM finding_reviews WHERE finding_id=$1`, finding).Scan(&ready); err != nil || !ready {
		t.Fatalf("submission readiness changed in Phase B: ready=%v err=%v", ready, err)
	}
}

// --- Stale detection ------------------------------------------------------------------------

func TestMembershipRevisionMarksStaleWithoutEnforcement(t *testing.T) {
	fx := newFixture(t)
	tk := fx.program()
	a, _ := fx.simple(tk, "invoice", basis(0))
	b, _ := fx.simple(tk, "order", mix(0.97, 1))
	fx.run(fx.consumer(nil))
	if n := fx.count(`SELECT count(*) FROM finding_comparison_status WHERE subject_finding_id IN ($1,$2) AND NOT stale`, a, b); n != 2 {
		t.Fatalf("fresh comparisons not current: %d", n)
	}
	if _, err := fx.d.Pool.Exec(fx.ctx, `UPDATE program_registry SET membership_revision=membership_revision+1 WHERE id=$1`, tk.programID); err != nil {
		t.Fatal(err)
	}
	if n := fx.count(`SELECT count(*) FROM finding_comparison_status WHERE subject_finding_id IN ($1,$2) AND stale`, a, b); n != 2 {
		t.Fatalf("comparisons not reported stale after a membership change: %d", n)
	}
	if n := fx.count(`SELECT count(*) FROM finding_check_status WHERE finding_id IN ($1,$2) AND stale`, a, b); n != 2 {
		t.Fatalf("check results not reported stale: %d", n)
	}
	acceptAndExpectReady(t, fx, tk, a)
}

// --- Concurrency ----------------------------------------------------------------------------

func TestConcurrentWritersSameProgram(t *testing.T) {
	fx := newFixture(t)
	t1 := fx.program()
	t2 := fx.sameProgram(t1.programID)
	fx.stub.set(func(s *stubOllama) {
		s.delay = 150 * time.Millisecond // both embeddings are in flight at once
		s.vectors["invoice access control bypass"] = basis(0)
		s.vectors["order access control bypass"] = mix(0.9, 1)
	})
	ids := make([]int64, 2)
	var wg sync.WaitGroup
	for i, w := range []struct {
		tk   task
		word string
	}{{t1, "invoice"}, {t2, "order"}} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id, err := fx.d.AddPendingFinding(fx.ctx, w.tk.expID, map[string]any{"summary": w.word + " access control bypass",
				"rationale": "any user can read another organization record without an ownership check",
				"endpoint":  "https://app.example.com/api/invoices"})
			if err != nil {
				t.Error(err)
			}
			ids[i] = id
		}()
	}
	wg.Wait()
	if n := fx.count(`SELECT count(*) FROM finding_check_queue WHERE finding_id = ANY($1)`, ids); n != 2 {
		t.Fatalf("both concurrent writes must be queued, got %d", n)
	}
	ctx, cancel := context.WithTimeout(fx.ctx, 20*time.Second)
	defer cancel()
	errs := make(chan error, 2)
	for range 2 {
		c := fx.consumer(func(cfg *Config) { cfg.BatchSize = 1 })
		go func() { _, err := c.RunOnce(ctx); errs <- err }()
	}
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatalf("consumer: %v (deadlock or timeout?)", err)
		}
	}
	if n := fx.count(`SELECT count(*) FROM finding_fingerprints WHERE finding_id = ANY($1)`, ids); n != 2 {
		t.Fatalf("fingerprints = %d, want 2", n)
	}
	if n := fx.count(`SELECT count(*) FROM finding_comparisons WHERE subject_finding_id = ANY($1) AND candidate_finding_id = ANY($1)`, ids); n != 2 {
		t.Fatalf("pair rows = %d, want both directions", n)
	}
	if fx.stub.embedCalls != 2 {
		t.Fatalf("embed calls = %d, want one per finding", fx.stub.embedCalls)
	}
}

// --- Service outage, retries and the resume rate limit -----------------------------------------

func TestOllamaDownStaysQueuedThenDrainsAtRateLimit(t *testing.T) {
	fx := newFixture(t)
	tk := fx.program()
	fx.stub.set(func(s *stubOllama) { s.down = true })
	var ids []int64
	for _, w := range []string{"invoice", "order", "profile", "avatar", "export"} {
		id, _ := fx.simple(tk, w, nil)
		ids = append(ids, id)
	}
	c := fx.consumer(func(cfg *Config) { cfg.RatePerMinute = 2 })

	// A week of outage, stepping through the whole health backoff schedule.
	for step := 0; step < 20; step++ {
		if p := fx.run(c); !p.ServiceDown {
			t.Fatalf("step %d: outage not reported", step)
		}
		for _, id := range ids {
			if st, att := fx.queueState(id); st != "waiting_service" || att != 0 {
				t.Fatalf("step %d: finding %d state=%s attempts=%d; an outage must not charge or fail a check", step, id, st, att)
			}
		}
		fx.clock.Add(9 * time.Hour)
	}
	if !fx.logs.has("WARN") {
		t.Error("outage was not logged as a warning")
	}
	// Health checks follow the backoff: none before the next scheduled time.
	before := fx.stub.tagCalls
	fx.run(c)
	fx.clock.Add(time.Minute)
	fx.run(c)
	if fx.stub.tagCalls > before+1 {
		t.Errorf("health checked %d times within a minute while backing off", fx.stub.tagCalls-before)
	}

	fx.stub.set(func(s *stubOllama) { s.down = false })
	fx.clock.Add(2 * time.Hour)
	if p := fx.run(c); p.Stored != 2 {
		t.Fatalf("first pass after recovery stored %d, want the rate limit of 2", p.Stored)
	}
	if p := fx.run(c); p.Stored != 0 {
		t.Fatalf("no tokens left, but stored %d more", p.Stored)
	}
	fx.clock.Add(30 * time.Second)
	if p := fx.run(c); p.Stored != 1 {
		t.Fatalf("30 s later stored %d, want 1", p.Stored)
	}
	fx.clock.Add(time.Minute)
	if p := fx.run(c); p.Stored != 2 {
		t.Fatalf("a minute later stored %d, want 2", p.Stored)
	}
	if n := fx.count(`SELECT count(*) FROM finding_check_queue WHERE finding_id = ANY($1)`, ids); n != 0 {
		t.Fatalf("%d checks still queued after draining", n)
	}
	if !fx.logs.has("available again") {
		t.Error("recovery was not logged")
	}
}

func TestEmptyEmbeddingCountsAndFailsAfterFive(t *testing.T) {
	fx := newFixture(t)
	tk := fx.program()
	id, title := fx.simple(tk, "invoice", nil)
	fx.stub.set(func(s *stubOllama) { s.empty[title] = true })
	c := fx.consumer(nil)
	for attempt := 1; attempt <= MaxAttempts; attempt++ {
		start := fx.clock.Now()
		fx.run(c)
		st, att := fx.queueState(id)
		if att != attempt {
			t.Fatalf("attempt %d recorded as %d", attempt, att)
		}
		if attempt < MaxAttempts {
			var next time.Time
			_ = fx.d.Pool.QueryRow(fx.ctx, `SELECT next_attempt_at FROM finding_check_queue WHERE finding_id=$1`, id).Scan(&next)
			if st != "queued" || !next.Equal(start.Add(Backoff[attempt-1])) {
				t.Fatalf("attempt %d: state=%s next=%v, want queued at +%v", attempt, st, next.Sub(start), Backoff[attempt-1])
			}
			fx.run(c) // not due yet
			if _, again := fx.queueState(id); again != attempt {
				t.Fatalf("retried before its backoff elapsed")
			}
			fx.clock.Add(Backoff[attempt-1])
		} else if st != "failed" {
			t.Fatalf("after %d check errors state=%s, want failed", attempt, st)
		}
	}
	var lastErr string
	_ = fx.d.Pool.QueryRow(fx.ctx, `SELECT last_error FROM finding_check_queue WHERE finding_id=$1`, id).Scan(&lastErr)
	if !strings.Contains(lastErr, "empty embedding") {
		t.Errorf("last_error = %q", lastErr)
	}
	fx.clock.Add(24 * time.Hour)
	if p := fx.run(c); p.Stored+p.CheckErrors != 0 {
		t.Errorf("a failed check was retried automatically: %+v", p)
	}
	if n := fx.count(`SELECT count(*) FROM finding_fingerprints WHERE finding_id=$1`, id); n != 0 {
		t.Errorf("failed check stored a fingerprint")
	}
}

// --- Digest verification, startup, backlog ------------------------------------------------------

func TestDigestMismatchWarns(t *testing.T) {
	fx := newFixture(t)
	tk := fx.program()
	fx.simple(tk, "invoice", basis(0))
	fx.run(fx.consumer(nil))
	if !fx.logs.has("digest stubdigest01 verified") {
		t.Fatalf("first digest check not logged: %v", fx.logs.lines)
	}
	fx.stub.set(func(s *stubOllama) { s.digest = "stubdigest02" })
	fx.run(fx.consumer(nil))
	if !fx.logs.has("WARN Ollama reports digest stubdigest02") {
		t.Fatalf("digest change not warned: %v", fx.logs.lines)
	}
}

func TestStartDoesNotBlockWhenOllamaIsDown(t *testing.T) {
	fx := newFixture(t)
	fx.stub.set(func(s *stubOllama) { s.down = true })
	ctx, cancel := context.WithCancel(fx.ctx)
	defer cancel()
	cfg := DefaultConfig()
	cfg.Logf = fx.logs.Logf
	done := make(chan struct{})
	go func() { Start(ctx, fx.d, NewOllama(fx.stub.srv.URL, cfg.OllamaModel()), cfg, time.Hour); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Start blocked on an unavailable Ollama")
	}
	if !fx.logs.has("WARN") || !fx.logs.has("server continues") {
		t.Fatalf("startup did not warn: %v", fx.logs.lines)
	}
}

func TestBacklogEnumeratesWithoutExecuting(t *testing.T) {
	fx := newFixture(t)
	tk := fx.program()
	ours := func() []int64 {
		all, err := Backlog(fx.ctx, fx.d, "v1.5", RedactionVersion)
		if err != nil {
			t.Fatal(err)
		}
		var out []int64
		for _, id := range all {
			if fx.count(`SELECT count(*) FROM verified_program_findings WHERE finding_id=$1 AND program_id=$2`, id, tk.programID) == 1 {
				out = append(out, id)
			}
		}
		return out
	}
	if got := ours(); len(got) != 0 {
		t.Fatalf("empty program backlog = %v", got)
	}
	var ids []int64
	for _, w := range []string{"invoice", "order", "profile"} {
		id, _ := fx.simple(tk, w, nil)
		ids = append(ids, id)
	}
	queued := fx.count(`SELECT count(*) FROM finding_check_queue`)
	if got := ours(); !slices.Equal(got, ids) {
		t.Fatalf("backlog = %v, want %v", got, ids)
	}
	if fx.count(`SELECT count(*) FROM finding_check_queue`) != queued || fx.stub.embedCalls != 0 ||
		fx.count(`SELECT count(*) FROM finding_fingerprints WHERE finding_id = ANY($1)`, ids) != 0 {
		t.Fatal("enumerating the backlog changed state or called the model")
	}
	fx.run(fx.consumer(nil))
	if got := ours(); len(got) != 0 {
		t.Fatalf("backlog after processing = %v", got)
	}
}

// r2 construction changes: possessives fold to the noun, CWE ids survive whole, and
// punctuation does not count against the approved share.
func TestRedactionR2Normalization(t *testing.T) {
	got := approvedText("Another organization's invoice and the users' profile (CWE-639).", 3, 0)
	want := "another organization invoice and the users profile cwe-639"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if got := approvedText("Billing / invoice download", 1, 0); got != "billing invoice download" {
		t.Fatalf("component label: got %q", got)
	}
	// Digit tokens other than CWE ids are still dropped whole.
	if got := approvedText("invoice 4411 download page for cwe639x", 1, 0); got != "invoice download page for" {
		t.Fatalf("digit tokens leaked: %q", got)
	}
}
