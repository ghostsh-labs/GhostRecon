// Package agent runs the GHOST agent roles by driving local CLI engines
// (claude -p / codex exec) as subprocesses — no API keys, the operator's existing
// subscription quota. This is GHOST's one deliberate divergence from ARTEX/AntiFox,
// which call provider APIs. See knowledge/artex-review/04-ghost-go-design.md §5.
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Engine names a local CLI reasoning engine.
type Engine string

const (
	Claude Engine = "claude"
	Codex  Engine = "codex"
)

// DefaultTimeout bounds one engine turn.
const DefaultTimeout = 5 * time.Minute

// claudeEnvelope is the JSON that `claude --print --output-format json` emits.
type claudeEnvelope struct {
	Result     string                     `json:"result"`
	IsError    bool                       `json:"is_error"`
	Subtype    string                     `json:"subtype"`
	ModelUsage map[string]json.RawMessage `json:"modelUsage"`
}

// envelopeModel names the model(s) the CLI reported in its usage block, or "".
func envelopeModel(env claudeEnvelope) string {
	names := make([]string, 0, len(env.ModelUsage))
	for name := range env.ModelUsage {
		names = append(names, name)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

// ReplyText is the model's reply inside a recorded claude response: the envelope's
// "result" field when the stored text is a claude JSON envelope, otherwise the stored
// text unchanged (plain-text builds, codex). For display and inquiry context only;
// the stored response stays the raw CLI output.
func ReplyText(response string) string {
	var env claudeEnvelope
	if json.Unmarshal([]byte(response), &env) == nil && strings.TrimSpace(env.Result) != "" {
		return env.Result
	}
	return response
}

// Run sends prompt (with an optional system prompt) to the engine and returns the
// model's text result. Tools are disabled: the roles reason and emit structured
// text, they do not act on the host here.
//
// When ctx carries an iteration scope, a recorder (WithIteration) and a role, Run
// also stores one invocation row for the call, on success and on error: the exact
// text handed to the CLI and the exact text it printed (see invocation.go).
// Recording never changes the result or the error Run returns.
func Run(ctx context.Context, eng Engine, system, prompt string, timeout time.Duration) (string, error) {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	started := time.Now()
	var (
		out  string
		call cliCall
		err  error
	)
	if eng == Codex {
		out, call, err = runCodex(cctx, system, prompt)
	} else {
		out, call, err = runClaude(cctx, system, prompt)
	}
	recordInvocation(ctx, eng, call, err, started, time.Now())
	return out, err
}

// cliCall is what actually crossed the process boundary for one engine call.
type cliCall struct {
	sent   string // exactly what the CLI was given: system-prompt argument and stdin
	stdout string // exactly what the CLI printed (for codex: its -o output file)
	stderr string
	model  string // model the CLI reported using, or "" when it did not say
}

// claudeSent renders the two inputs `claude --print` receives, verbatim, under
// labels naming where each went.
func claudeSent(system, prompt string) string {
	if system == "" {
		return "[stdin]\n" + prompt
	}
	return "[--system-prompt]\n" + system + "\n\n[stdin]\n" + prompt
}

func claudeBin() string {
	if v := os.Getenv("GHOST_CLAUDE_BIN"); v != "" {
		return v
	}
	if p, err := exec.LookPath("claude"); err == nil {
		return p
	}
	return "claude"
}

func runClaude(ctx context.Context, system, prompt string) (string, cliCall, error) {
	call := cliCall{sent: claudeSent(system, prompt)}
	args := []string{"--print", "--output-format", "json",
		"--tools", "", "--permission-mode", "dontAsk", "--no-session-persistence"}
	if system != "" {
		args = append(args, "--system-prompt", system)
	}
	cmd := exec.CommandContext(ctx, claudeBin(), args...)
	cmd.Stdin = strings.NewReader(prompt)
	out, err := cmd.Output()
	call.stdout = string(out)
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		call.stderr = string(ee.Stderr)
	}
	if ctx.Err() == context.DeadlineExceeded {
		return "", call, errors.New("claude timed out")
	}
	if err != nil {
		if ee != nil {
			low := strings.ToLower(string(ee.Stderr) + string(out))
			switch {
			case strings.Contains(low, "authenticat") || strings.Contains(low, "log in") || strings.Contains(low, "api key"):
				return "", call, errors.New("claude sign-in failed; check the CLI account")
			case strings.Contains(low, "usage limit") || strings.Contains(low, "rate limit"):
				return "", call, errors.New("claude reported a usage/rate limit")
			}
			return "", call, fmt.Errorf("claude exited: %s", trim(string(ee.Stderr), 300))
		}
		return "", call, fmt.Errorf("claude: %w", err)
	}
	var env claudeEnvelope
	if jerr := json.Unmarshal(out, &env); jerr != nil {
		if s := strings.TrimSpace(string(out)); s != "" {
			return s, call, nil // some builds print plain text
		}
		return "", call, errors.New("claude produced no parseable output")
	}
	call.model = envelopeModel(env)
	if env.IsError || strings.TrimSpace(env.Result) == "" {
		return "", call, fmt.Errorf("claude returned an error envelope (subtype=%s)", env.Subtype)
	}
	return env.Result, call, nil
}

func codexBin() string {
	if v := os.Getenv("GHOST_CODEX_BIN"); v != "" {
		return v
	}
	if p, err := exec.LookPath("codex"); err == nil {
		return p
	}
	return "codex"
}

const codexRefusal = "flagged for possible cybersecurity"

func runCodex(ctx context.Context, system, prompt string) (string, cliCall, error) {
	full := prompt
	if system != "" {
		full = system + "\n\n" + prompt
	}
	call := cliCall{sent: "[stdin]\n" + full}
	out, err := os.CreateTemp("", "ghost-codex-*.out")
	if err != nil {
		return "", call, err
	}
	outPath := out.Name()
	out.Close()
	defer os.Remove(outPath)

	cmd := exec.CommandContext(ctx, codexBin(), "exec", "-s", "read-only",
		"--skip-git-repo-check", "-c", `approval_policy="never"`, "-o", outPath)
	cmd.Stdin = strings.NewReader(full)
	combined, runErr := cmd.CombinedOutput()
	body, _ := os.ReadFile(outPath)
	call.stdout, call.stderr = string(body), string(combined)
	if ctx.Err() == context.DeadlineExceeded {
		return "", call, errors.New("codex timed out")
	}
	if strings.Contains(string(combined), codexRefusal) {
		return "", call, errors.New("codex refused (content filter); rephrase or use --engine claude")
	}
	text := strings.TrimSpace(string(body))
	if text == "" {
		text = strings.TrimSpace(string(combined))
		call.stdout, call.stderr = string(combined), ""
	}
	if text == "" {
		if runErr != nil {
			return "", call, fmt.Errorf("codex: %w", runErr)
		}
		return "", call, errors.New("codex produced no output")
	}
	return text, call, nil
}

// ExtractJSON pulls the first balanced JSON object or array out of a model reply
// (models often wrap JSON in prose or a ```json fence). Returns "" if none.
func ExtractJSON(s string) string {
	start := strings.IndexAny(s, "{[")
	if start < 0 {
		return ""
	}
	open := s[start]
	close := byte('}')
	if open == '[' {
		close = ']'
	}
	depth, inStr, esc := 0, false, false
	for i := start; i < len(s); i++ {
		c := s[i]
		switch {
		case esc:
			esc = false
		case c == '\\' && inStr:
			esc = true
		case c == '"':
			inStr = !inStr
		case inStr:
		case c == open:
			depth++
		case c == close:
			depth--
			if depth == 0 {
				return s[start : i+1]
			}
		}
	}
	return ""
}

func trim(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return cutUTF8(s, n) + "…"
}

// cutUTF8 returns the longest prefix of s that is at most n bytes and does not end
// inside a multi-byte character. A plain s[:n] can split one (e.g. an em-dash), and the
// half character then reaches the CLI and cannot be stored by Postgres.
func cutUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
