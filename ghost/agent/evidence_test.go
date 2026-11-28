package agent

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"ghost/db"
)

// Task 2 (fact evidence): an observed fact is stored confirmed only when it cites a probe
// that returned a response and quotes it; otherwise it is downgraded to inferred with a
// warning in activity. Every probe is stored in http_exchanges, and confirmed facts and
// findings carry the exchange reference the 007 trigger checks.
func TestLiveFactsAreGroundedInStoredResponses(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.stubEngine([]string{okProbe}, func() (string, error) {
		return `{"facts":[
		  {"summary":"grounded","detail":"d","confidence":"observed","source":"target_response","endpoint":"https://app.example.com/debug","excerpt":"java.lang.NullPointerException"},
		  {"summary":"no citation","detail":"d","confidence":"observed","source":"target_response"},
		  {"summary":"wrong excerpt","detail":"d","confidence":"observed","source":"tool_output","endpoint":"https://app.example.com/debug","excerpt":"this text is not in the response"},
		  {"summary":"other endpoint","detail":"d","confidence":"observed","source":"target_response","endpoint":"https://app.example.com/elsewhere","excerpt":"java.lang.NullPointerException"}],
		 "findings":[{"title":"Stack trace disclosure","severity":"low","endpoint":"https://app.example.com/debug","excerpt":"Traceback: java.lang","evidence":"e","rationale":"r"}]}`, nil
	})
	if err := h.work(); err != nil {
		t.Fatalf("work: %v", err)
	}
	var xid, xn int64
	var xsha, xurl string
	var xstatus int
	if err := h.d.Pool.QueryRow(ctx, `SELECT count(*), max(id) FROM http_exchanges WHERE exploration_id=$1`, h.expID).Scan(&xn, &xid); err != nil || xn != 1 {
		t.Fatalf("exchanges stored = %d (%v), want 1", xn, err)
	}
	_ = h.d.Pool.QueryRow(ctx, `SELECT response_sha256, url, status FROM http_exchanges WHERE id=$1`, xid).Scan(&xsha, &xurl, &xstatus)
	if len(xsha) != 64 || xurl != okProbe || xstatus != 200 {
		t.Errorf("exchange row: sha %q url %q status %d", xsha, xurl, xstatus)
	}
	var actLinked bool
	_ = h.d.Pool.QueryRow(ctx, `SELECT activity_id IS NOT NULL FROM http_exchanges WHERE id=$1`, xid).Scan(&actLinked)
	if !actLinked {
		t.Error("exchange not linked to its activity row")
	}

	type row struct {
		state                 string
		exchange, sha, reason string
	}
	got := map[string]row{}
	rows, err := h.d.Pool.Query(ctx, `SELECT payload->>'summary', state, COALESCE(payload->>'evidence_exchange_id',''),
		COALESCE(payload->>'evidence_sha256',''), COALESCE(payload->>'downgraded','') FROM exploration_nodes WHERE exploration_id=$1 AND kind IN ('fact','finding')`, h.expID)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var sum string
		var r row
		if err := rows.Scan(&sum, &r.state, &r.exchange, &r.sha, &r.reason); err != nil {
			t.Fatal(err)
		}
		got[sum] = r
	}
	if g := got["grounded"]; g.state != "confirmed" || g.exchange == "" || g.sha != xsha {
		t.Errorf("grounded fact = %+v, want confirmed with exchange evidence", g)
	}
	for sum, why := range map[string]string{
		"no citation":    "endpoint does not match",
		"wrong excerpt":  "excerpt does not appear",
		"other endpoint": "endpoint does not match",
	} {
		if g := got[sum]; g.state != "inferred" || !strings.Contains(g.reason, why) || g.exchange != "" {
			t.Errorf("%s = %+v, want inferred, downgraded because %q", sum, g, why)
		}
		if !h.activityContains("fact downgraded to inferred") || !h.activityContains(sum) {
			t.Errorf("no downgrade warning for %q", sum)
		}
	}
	if f := got["Stack trace disclosure"]; f.state != "pending_review" || f.sha != xsha {
		t.Errorf("finding = %+v, want pending_review citing the exchange", f)
	}
}

// A failed request is stored too (status 0, error, no hash) and can never back a fact.
func TestFailedProbeIsStoredWithoutEvidence(t *testing.T) {
	h := newHarness(t)
	gatedGet = func(_ context.Context, raw string, _ Scope) FetchResult {
		return FetchResult{URL: raw, SentURL: raw, Err: "dial tcp: timeout"}
	}
	h.stubEngine([]string{okProbe}, func() (string, error) { return `{"facts":[],"findings":[]}`, nil })
	gatedGet = func(_ context.Context, raw string, _ Scope) FetchResult {
		return FetchResult{URL: raw, SentURL: raw, Err: "dial tcp: timeout"}
	}
	_ = h.work() // every probe failed: the step is blocked, by design
	var status int
	var errText, sha string
	if err := h.d.Pool.QueryRow(context.Background(), `SELECT status, error_text, response_sha256 FROM http_exchanges WHERE exploration_id=$1`, h.expID).Scan(&status, &errText, &sha); err != nil {
		t.Fatalf("failed probe not stored: %v", err)
	}
	if status != 0 || errText == "" || sha != "" {
		t.Errorf("failed exchange = %d %q %q", status, errText, sha)
	}
}

// Task 4: live-traffic limits refuse anything outside hard ceilings; the defaults are
// conservative; jitter only ever adds delay.
func TestFetchLimits(t *testing.T) {
	orig := CurrentFetchLimits()
	defer func() { _ = SetFetchLimits(orig) }()
	if d := DefaultFetchLimits; d.HostRPS > 0.5 || d.GlobalRPS > 2 || d.MaxBody > 256<<10 || d.Jitter <= 0 {
		t.Errorf("defaults not conservative: %+v", d)
	}
	for _, bad := range []FetchLimits{
		{HostRPS: 0, GlobalRPS: 1, MaxBody: 1 << 16},
		{HostRPS: 3, GlobalRPS: 5, MaxBody: 1 << 16},
		{HostRPS: 1, GlobalRPS: 6, MaxBody: 1 << 16},
		{HostRPS: 2, GlobalRPS: 1, MaxBody: 1 << 16},
		{HostRPS: 1, GlobalRPS: 2, Jitter: -time.Second, MaxBody: 1 << 16},
		{HostRPS: 1, GlobalRPS: 2, Jitter: 6 * time.Second, MaxBody: 1 << 16},
		{HostRPS: 1, GlobalRPS: 2, MaxBody: 100},
		{HostRPS: 1, GlobalRPS: 2, MaxBody: 3 << 20},
	} {
		if SetFetchLimits(bad) == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	if CurrentFetchLimits() != orig {
		t.Fatal("a refused setting changed the limits")
	}
	if err := SetFetchLimits(FetchLimits{HostRPS: 2, GlobalRPS: 5, Jitter: 200 * time.Millisecond, MaxBody: 8 << 10}); err != nil {
		t.Fatal(err)
	}
	host := "jitter-" + strings.ReplaceAll(time.Now().Format("150405.000000"), ".", "") + ".example"
	start := time.Now()
	for i := 0; i < 3; i++ {
		if err := rateLimit(context.Background(), host); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(start); d < 2*interval(2)-50*time.Millisecond || d > 2*(interval(2)+200*time.Millisecond)+400*time.Millisecond {
		t.Errorf("3 requests to one host took %s, want 1s..1.8s at 2 rps + ≤200ms jitter", d)
	}
}

// The body cap is enforced while reading, the hash covers exactly the bytes kept.
func TestReadCappedBody(t *testing.T) {
	body, truncated, rerr := readCapped(io.NopCloser(strings.NewReader(strings.Repeat("x", 5000))), 4096)
	if len(body) != 4096 || !truncated || rerr != nil {
		t.Fatalf("capped read: %d %v %v", len(body), truncated, rerr)
	}
	body, truncated, _ = readCapped(io.NopCloser(strings.NewReader("short")), 4096)
	if string(body) != "short" || truncated {
		t.Fatalf("short read: %q %v", body, truncated)
	}
}

// Researcher header values never appear in stored request headers or transcripts.
func TestResearcherHeadersMasked(t *testing.T) {
	hdr := http.Header{}
	hdr.Set("User-Agent", "GHOST")
	hdr.Set("X-HackerOne-Researcher", "secret-handle-123")
	out := maskedRequestHeaders(hdr, []db.Header{{Name: "x-hackerone-researcher", Value: "secret-handle-123"}})
	if strings.Contains(out, "secret-handle-123") || !strings.Contains(out, "X-Hackerone-Researcher: "+ResearcherMask) || !strings.Contains(out, "User-Agent: GHOST") {
		t.Fatalf("masked headers: %q", out)
	}

	useFakeClaude(t, "ok")
	rec := &headerRecorder{headers: []db.Header{{Name: "X-HackerOne-Researcher", Value: "secret-handle-123"}}}
	ctx := withRole(WithIteration(context.Background(), rec, scope), RoleAnalyzer)
	if _, err := Run(ctx, Claude, "S", "a response echoed X-HackerOne-Researcher: secret-handle-123 back", 30*time.Second); err != nil {
		t.Fatal(err)
	}
	if len(rec.rows) != 1 || strings.Contains(rec.rows[0].PromptText, "secret-handle-123") || !strings.Contains(rec.rows[0].PromptText, ResearcherMask) {
		t.Fatalf("transcript not masked: %+v", rec.rows)
	}
}

type headerRecorder struct {
	memRecorder
	headers []db.Header
}

func (h *headerRecorder) ExplorationHeaders(context.Context, int64) ([]db.Header, error) {
	return h.headers, nil
}
