package agent

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ghost/db"
)

// The test binary doubles as a fake claude CLI: with GHOST_FAKE_CLAUDE set it reads
// stdin, logs its argv and stdin, and answers like `claude --print --output-format json`.
func TestMain(m *testing.M) {
	if mode := os.Getenv("GHOST_FAKE_CLAUDE"); mode != "" {
		fakeClaude(mode)
		return
	}
	os.Exit(m.Run())
}

const fakeEnvelope = `{"type":"result","subtype":"success","is_error":false,"result":"FAKE REPLY {\"ok\":true}","modelUsage":{"claude-fixture-1":{"inputTokens":1}}}`

func fakeClaude(mode string) {
	in, _ := io.ReadAll(os.Stdin)
	if p := os.Getenv("GHOST_FAKE_CLAUDE_LOG"); p != "" {
		b, _ := json.Marshal(map[string]any{"args": os.Args[1:], "stdin": string(in)})
		f, _ := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		_, _ = f.Write(append(b, '\n'))
		f.Close()
	}
	switch mode {
	case "fail":
		os.Stderr.WriteString("fixture failure on stderr")
		os.Exit(3)
	default:
		os.Stdout.WriteString(fakeEnvelope)
	}
	os.Exit(0)
}

type memRecorder struct{ rows []db.Invocation }

func (m *memRecorder) RecordInvocation(_ context.Context, v db.Invocation) (int64, error) {
	m.rows = append(m.rows, v)
	return int64(len(m.rows)), nil
}

func useFakeClaude(t *testing.T, mode string) string {
	t.Helper()
	log := filepath.Join(t.TempDir(), "calls.jsonl")
	t.Setenv("GHOST_CLAUDE_BIN", os.Args[0])
	t.Setenv("GHOST_FAKE_CLAUDE", mode)
	t.Setenv("GHOST_FAKE_CLAUDE_LOG", log)
	return log
}

type fakeCall struct {
	Args  []string `json:"args"`
	Stdin string   `json:"stdin"`
}

func readCalls(t *testing.T, path string) []fakeCall {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []fakeCall
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var c fakeCall
		if err := json.Unmarshal([]byte(line), &c); err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
	return out
}

var scope = db.IterationScope{TaskID: 7, ExplorationID: 8, IterationID: 1795644929121001}

// One successful CLI call writes exactly one row holding the exact text the CLI
// received (system-prompt argument + stdin) and the exact stdout it printed.
func TestRunRecordsSuccessfulCall(t *testing.T) {
	log := useFakeClaude(t, "ok")
	rec := &memRecorder{}
	ctx := withRole(WithIteration(context.Background(), rec, scope), RolePlanner)
	out, err := Run(ctx, Claude, "SYSTEM RULES", "USER CONTENT\nline two", 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if out != `FAKE REPLY {"ok":true}` {
		t.Fatalf("Run result changed by recording: %q", out)
	}
	if len(rec.rows) != 1 {
		t.Fatalf("%d rows, want exactly 1", len(rec.rows))
	}
	calls := readCalls(t, log)
	if len(calls) != 1 {
		t.Fatalf("%d CLI calls", len(calls))
	}
	r, c := rec.rows[0], calls[0]
	sys := ""
	for i, a := range c.Args {
		if a == "--system-prompt" && i+1 < len(c.Args) {
			sys = c.Args[i+1]
		}
	}
	if want := "[--system-prompt]\n" + sys + "\n\n[stdin]\n" + c.Stdin; r.PromptText != want || sys != "SYSTEM RULES" || c.Stdin != "USER CONTENT\nline two" {
		t.Errorf("prompt_text %q does not match what the CLI received (system %q, stdin %q)", r.PromptText, sys, c.Stdin)
	}
	if r.ResponseText != fakeEnvelope {
		t.Errorf("response_text %q, want the raw stdout", r.ResponseText)
	}
	if ReplyText(r.ResponseText) != out {
		t.Errorf("ReplyText %q", ReplyText(r.ResponseText))
	}
	if r.ErrorText != "" || r.Role != RolePlanner || r.ModelName != "claude-fixture-1" ||
		r.TaskID != scope.TaskID || r.ExplorationID != scope.ExplorationID || r.IterationID != scope.IterationID {
		t.Errorf("row fields: %+v", r)
	}
	if r.StartedAt.IsZero() || r.FinishedAt.Before(r.StartedAt) {
		t.Errorf("times: %v → %v", r.StartedAt, r.FinishedAt)
	}
}

// A failing CLI call still writes one row: error_text populated, response_text empty,
// and Run's error is unchanged.
func TestRunRecordsFailedCall(t *testing.T) {
	useFakeClaude(t, "fail")
	rec := &memRecorder{}
	ctx := withRole(WithIteration(context.Background(), rec, scope), RoleAnalyzer)
	_, err := Run(ctx, Claude, "S", "P", 30*time.Second)
	if err == nil || !strings.Contains(err.Error(), "claude exited") {
		t.Fatalf("err = %v", err)
	}
	if len(rec.rows) != 1 {
		t.Fatalf("%d rows, want exactly 1", len(rec.rows))
	}
	r := rec.rows[0]
	if r.ResponseText != "" || !strings.HasPrefix(r.ErrorText, err.Error()) || !strings.Contains(r.ErrorText, "fixture failure on stderr") {
		t.Errorf("error row: response %q error %q", r.ResponseText, r.ErrorText)
	}
	if r.PromptText != "[--system-prompt]\nS\n\n[stdin]\nP" || r.Role != RoleAnalyzer {
		t.Errorf("row: %+v", r)
	}
	if r.ModelName != "claude CLI default (model not reported)" {
		t.Errorf("model %q", r.ModelName)
	}
}

// Without an iteration scope (the Ask endpoint, tests, any other caller) or without a
// role, nothing is recorded.
func TestRunWithoutScopeRecordsNothing(t *testing.T) {
	useFakeClaude(t, "ok")
	rec := &memRecorder{}
	if _, err := Run(withRole(context.Background(), RoleWorker), Claude, "S", "P", 30*time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(WithIteration(context.Background(), rec, scope), Claude, "S", "P", 30*time.Second); err != nil {
		t.Fatal(err)
	}
	if len(rec.rows) != 0 {
		t.Fatalf("recorded %d rows without scope+role", len(rec.rows))
	}
}

// Each role function tags its engine call with the right role.
func TestRolesTagEngineCalls(t *testing.T) {
	orig := runEngine
	t.Cleanup(func() { runEngine = orig })
	var roles []string
	runEngine = func(ctx context.Context, _ Engine, system, _ string, _ time.Duration) (string, error) {
		r, _ := ctx.Value(roleKey{}).(string)
		roles = append(roles, r)
		if system == analyzeSystem {
			return `{"facts":[],"findings":[]}`, nil
		}
		return `{"probes":[]}`, nil
	}
	ctx := context.Background()
	planProbes(ctx, Claude, "i", "g", Scope{}, nil)
	_, _ = analyzeProbes(ctx, Claude, "i", "g", nil)
	if strings.Join(roles, ",") != "worker,analyzer" {
		t.Errorf("roles %v", roles)
	}
}
