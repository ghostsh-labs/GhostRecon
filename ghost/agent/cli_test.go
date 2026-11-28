package agent

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"
)

func TestExtractJSON(t *testing.T) {
	cases := map[string]string{
		`here you go: {"a":1} done`:          `{"a":1}`,
		"```json\n{\"x\": [1,2,3]}\n```":     `{"x": [1,2,3]}`,
		`prefix [ {"i":1}, {"i":2} ] suffix`: `[ {"i":1}, {"i":2} ]`,
		`nested {"a":{"b":"}"},"c":1} tail`:  `{"a":{"b":"}"},"c":1}`,
		`no json here`:                       ``,
		`escaped {"s":"a\"b}","n":2}x`:       `{"s":"a\"b}","n":2}`,
	}
	for in, want := range cases {
		if got := ExtractJSON(in); got != want {
			t.Errorf("ExtractJSON(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestClaudeLive makes ONE real claude -p call. Gated so `go test ./...` never
// spends quota; run it with GHOST_LIVE_CLI=1 to verify the adapter drives the CLI.
func TestClaudeLive(t *testing.T) {
	if os.Getenv("GHOST_LIVE_CLI") == "" {
		t.Skip("set GHOST_LIVE_CLI=1 to run the live claude adapter test")
	}
	ctx := context.Background()
	out, err := Run(ctx, Claude,
		"You are a test harness. Reply with ONLY a JSON object and nothing else.",
		`Reply with exactly this JSON object: {"ok": true, "engine": "claude"}`,
		90*time.Second)
	if err != nil {
		t.Fatalf("Run(claude): %v", err)
	}
	t.Logf("claude result: %s", out)
	js := ExtractJSON(out)
	if js == "" {
		t.Fatalf("no JSON object in reply: %q", out)
	}
	var got struct {
		OK     bool   `json:"ok"`
		Engine string `json:"engine"`
	}
	if err := json.Unmarshal([]byte(js), &got); err != nil {
		t.Fatalf("parse %q: %v", js, err)
	}
	if !got.OK {
		t.Errorf("expected ok=true, got %+v", got)
	}
}
