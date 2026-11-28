package agent

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"
)

func TestURLSeenDedup(t *testing.T) {
	s := NewURLSeen([]string{"https://App.Example.com/debug/", "https://x.example.com/a"})
	// Seeded keys are normalized (urlKey), so scheme/host-case/trailing slash don't matter.
	if s.Add(urlKey("http://app.example.com/debug")) {
		t.Error("a URL already fetched (seeded) was treated as new")
	}
	if !s.Add(urlKey("https://app.example.com/new")) {
		t.Error("a genuinely new URL was treated as already seen")
	}
	if s.Add(urlKey("https://app.example.com/new")) {
		t.Error("the same URL was fetched twice within a sweep")
	}
	// nil set and empty key never dedup (nothing to compare against).
	var nilSet *URLSeen
	if !nilSet.Add("anything") {
		t.Error("nil URLSeen must allow every fetch")
	}
	if !s.Add("") {
		t.Error("empty key must never be treated as seen")
	}
	if s.Len() != 3 { // 2 seeded + 1 added ("/new")
		t.Errorf("Len = %d, want 3", s.Len())
	}
}

// A recon sweep never re-fetches a URL the task already fetched: with one probe URL
// pre-seeded into the dedup set, only the genuinely new probe is sent.
func TestWorkLiveSkipsAlreadyFetchedURL(t *testing.T) {
	h := newHarness(t)
	const seeded = "https://app.example.com/already"
	const fresh = "https://app.example.com/fresh"
	h.stubEngine([]string{seeded, fresh}, func() (string, error) {
		b, _ := json.Marshal(map[string]any{"facts": []any{}, "findings": []any{}})
		return string(b), nil
	})
	seen := NewURLSeen([]string{seeded})
	ctx := WithDedup(context.Background(), seen)
	if err := workLive(ctx, h.d, Claude, h.expID, h.intentID, "test intent", "test goal", h.sc, nil); err != nil {
		t.Fatalf("workLive: %v", err)
	}
	if len(h.fetched) != 1 || h.fetched[0] != fresh {
		t.Fatalf("fetched = %v, want only the fresh URL %q", h.fetched, fresh)
	}
	if !h.activityContains("skipped already-fetched URL (dedup)") {
		t.Error("the skipped URL was not reported in activity")
	}
}

// Parallel workers share the package-global rate limiter: concurrent rateLimit calls to
// distinct hosts are serialized to the global spacing, never issued all at once.
func TestRateLimitSerializesConcurrentCallers(t *testing.T) {
	orig := CurrentFetchLimits()
	t.Cleanup(func() { _ = SetFetchLimits(orig) })
	// Fastest the ceilings allow: global 5 rps = 200 ms spacing, per-host high so distinct
	// hosts don't add their own gap, no jitter for a deterministic lower bound.
	if err := SetFetchLimits(FetchLimits{HostRPS: MaxHostRPS, GlobalRPS: MaxGlobalRPS, Jitter: 0, MaxBody: 256 << 10}); err != nil {
		t.Fatal(err)
	}
	const n = 4
	gap := interval(MaxGlobalRPS)
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_ = rateLimit(context.Background(), "host-"+string(rune('a'+i))+".example.com")
		}(i)
	}
	wg.Wait()
	elapsed := time.Since(start)
	// n calls reserve slots at ~0, gap, 2·gap, 3·gap: the last finishes at ~(n-1)·gap.
	if min := time.Duration(float64(n-1) * float64(gap) * 0.9); elapsed < min {
		t.Errorf("elapsed %v < %v — concurrent callers were not serialized on the global limiter", elapsed, min)
	}
}
