package dedup

import (
	"fmt"
	"os"
	"testing"
)

// Opt-in: runs the production path (redact -> embed -> store -> compare) against the
// local Ollama with the real nomic-embed-text:v1.5. Set GHOST_OLLAMA_TESTS=1.
// Texts are calibration pair cal-01 (proposed duplicate) and an unrelated finding.
func TestRealOllamaFullPath(t *testing.T) {
	if os.Getenv("GHOST_OLLAMA_TESTS") != "1" {
		t.Skip("set GHOST_OLLAMA_TESTS=1 to use the local Ollama model")
	}
	fx := newFixture(t)
	tk := fx.program()
	add := func(title, summary, component string) int64 {
		id, err := fx.d.AddPendingFinding(fx.ctx, tk.expID, map[string]any{
			"summary": title, "rationale": summary, "dedup_component": component,
			"endpoint": "https://app.example.com/api/v2/invoices/4411/download",
			"receipt":  "Set-Cookie: sid=RAWCOOKIE", "excerpt": "RAW-EXCERPT"})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	a := add("IDOR on invoice PDF download",
		"An authenticated user can download another organization's invoice PDF by changing the numeric invoice identifier in the download path.",
		"Billing / invoice download")
	b := add("Other organizations' invoices readable by ID enumeration",
		"Incrementing the invoice ID on the invoice export endpoint returns PDFs that belong to other organizations; no ownership check is applied.",
		"Billing / invoice export")
	c := add("Reflected XSS in search query",
		"The search term is echoed into the results page without encoding, so a crafted link runs script for whoever opens it.",
		"Search results")

	cfg := DefaultConfig()
	cfg.Logf = func(f string, args ...any) { fx.logs.Logf(f, args...); t.Logf(f, args...) }
	cfg.Now = fx.clock.Now
	cons := NewConsumer(fx.d, NewOllama(DefaultOllamaURL, cfg.OllamaModel()), cfg)
	p := fx.run(cons)
	if p.Stored != 3 || p.ServiceDown {
		t.Fatalf("pass = %+v, want 3 stored with the real model", p)
	}
	rows, err := fx.d.Pool.Query(fx.ctx, `SELECT finding_id, vector_dims(embedding), model_name, model_version, model_digest,
		redaction_version, input_digest FROM finding_fingerprints WHERE finding_id IN ($1,$2,$3) ORDER BY finding_id`, a, b, c)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id int64
		var dims int
		var name, ver, digest, rv, input string
		if err := rows.Scan(&id, &dims, &name, &ver, &digest, &rv, &input); err != nil {
			t.Fatal(err)
		}
		if dims != Dimensions {
			t.Errorf("finding %d: %d dimensions", id, dims)
		}
		t.Logf("fingerprint finding=%d dims=%d model=%s:%s digest=%s redaction=%s input_digest=%s", id, dims, name, ver, digest, rv, input)
	}
	rows.Close()
	score := func(x, y int64) float64 {
		var s float64
		if err := fx.d.Pool.QueryRow(fx.ctx, `SELECT 1 - (f1.embedding <=> f2.embedding) FROM finding_fingerprints f1, finding_fingerprints f2
			WHERE f1.finding_id=$1 AND f2.finding_id=$2`, x, y).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	t.Logf("cosine cal-01 pair (proposed duplicate): %.4f", score(a, b))
	t.Logf("cosine invoice IDOR vs reflected XSS (unrelated): %.4f", score(a, c))
	t.Logf("cosine invoice enumeration vs reflected XSS (unrelated): %.4f", score(b, c))
	var stored int
	_ = fx.d.Pool.QueryRow(fx.ctx, `SELECT count(*) FROM finding_comparisons WHERE subject_finding_id IN ($1,$2,$3)`, a, b, c).Scan(&stored)
	t.Logf("comparison rows cached at >= %.2f: %d", StoreFloor, stored)
	for _, id := range []int64{a, b, c} {
		var cands int
		var advise, hold bool
		var max *float64
		_ = fx.d.Pool.QueryRow(fx.ctx, `SELECT candidates_compared, max_score, would_advise, would_hold FROM finding_check_results WHERE finding_id=$1`, id).
			Scan(&cands, &max, &advise, &hold)
		m := "none"
		if max != nil {
			m = fmt.Sprintf("%.4f", *max)
		}
		t.Logf("result finding=%d candidates=%d max_cached=%s would_advise=%v would_hold=%v", id, cands, m, advise, hold)
	}
	if score(a, b) <= score(a, c) {
		t.Errorf("the proposed duplicate pair scored no higher than an unrelated pair")
	}
}
