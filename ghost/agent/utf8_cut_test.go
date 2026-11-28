package agent

import (
	"context"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"ghost/db"
)

// A byte cut (s[:n]) inside a multi-byte character produced invalid UTF-8 in the
// planner prompt; Postgres then rejected the transcript row (seen live on the GCash
// task: "invalid byte sequence for encoding UTF8: 0xe2 0xe2 0x80").
func TestCutUTF8(t *testing.T) {
	for _, c := range []struct {
		in   string
		n    int
		want string
	}{
		{"abc", 5, "abc"},
		{"abc", 3, "abc"},
		{"ab—c", 3, "ab"}, // em-dash is 3 bytes at offsets 2..4: never split it
		{"ab—c", 4, "ab"},
		{"ab—c", 5, "ab—"},
		{"—", 1, ""},
		{"", 0, ""},
	} {
		if got := cutUTF8(c.in, c.n); got != c.want || !utf8.ValidString(got) {
			t.Errorf("cutUTF8(%q, %d) = %q, want %q", c.in, c.n, got, c.want)
		}
	}
}

func TestSituationBlockKeepsUTF8(t *testing.T) {
	for pad := 155; pad <= 160; pad++ {
		summary := strings.Repeat("a", pad) + "GCash Program — find bugs — more text past the cap"
		out := situationBlock([]db.NodeRow{{ID: 1, Kind: "intent", State: "open", Summary: summary}})
		if !utf8.ValidString(out) {
			t.Fatalf("pad %d: situation block is not valid UTF-8: %q", pad, out)
		}
		if !strings.Contains(out, "…") {
			t.Fatalf("pad %d: long summary was not shortened: %q", pad, out)
		}
	}
	if got := trim(strings.Repeat("x", 9)+"—tail", 10); !utf8.ValidString(got) || got != strings.Repeat("x", 9)+"…" {
		t.Errorf("trim split a character: %q", got)
	}
}

// A call whose text Postgres cannot store is still recorded: the field is repaired,
// labelled, and valid. Clean text is stored byte-for-byte (TestRunRecordsSuccessfulCall).
func TestRecorderKeepsUnstorableCall(t *testing.T) {
	useFakeClaude(t, "ok")
	rec := &memRecorder{}
	ctx := withRole(WithIteration(context.Background(), rec, scope), RolePlanner)
	bad := "planner input ab\xe2\xe2\x80 cd \x00 end"
	if _, err := Run(ctx, Claude, "S", bad, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	if len(rec.rows) != 1 {
		t.Fatalf("%d rows, want 1", len(rec.rows))
	}
	p := rec.rows[0].PromptText
	if !utf8.ValidString(p) || strings.ContainsRune(p, 0) {
		t.Fatalf("stored prompt still unstorable: %q", p)
	}
	if !strings.HasPrefix(p, storableNote) || !strings.Contains(p, "[stdin]\nplanner input ab") || !strings.Contains(p, " end") {
		t.Fatalf("stored prompt not labelled or lost content: %q", p)
	}
	if storable("clean — text") != "clean — text" {
		t.Fatal("valid text was altered")
	}
}
