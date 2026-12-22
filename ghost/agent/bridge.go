package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"ghostrecon/db"
	"ghostrecon/intake"
)

type Bridge struct {
	Python string
	Root   string
	State  string
	Scope  string
	Cases  string
}

var artifactID = regexp.MustCompile("^[a-f0-9]{64}$")

const (
	// CommandTimeout bounds quick state operations. RunTimeout leaves room for slow
	// providers (Wayback, crt.sh) plus the collector's retry backoff.
	CommandTimeout = 75 * time.Second
	RunTimeout     = 150 * time.Second
	AskTimeout     = 200 * time.Second
	maxDiagnostic  = 400
)

// diagnostic returns the reason ghostrecon.py printed on its "GhostRecon: " stderr line.
// Python scrubs credentials before printing; this strips control characters and bounds the length.
func diagnostic(stderr []byte) (intake.Message, bool) {
	lines := strings.Split(strings.TrimSpace(string(stderr)), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		reason, found := strings.CutPrefix(strings.TrimSpace(lines[i]), "GhostRecon: ")
		if !found || reason == "" {
			continue
		}
		reason = strings.Map(func(r rune) rune {
			if unicode.IsPrint(r) {
				return r
			}
			return -1
		}, reason)
		if runes := []rune(reason); len(runes) > maxDiagnostic {
			reason = string(runes[:maxDiagnostic])
		}
		return intake.Message(reason), true
	}
	return "", false
}

func (b Bridge) Snapshot(ctx context.Context) (json.RawMessage, error) {
	return b.call(ctx, "status")
}

func (b Bridge) Run(ctx context.Context, request intake.Run) (json.RawMessage, error) {
	return b.RunCase(ctx, "", request)
}

func (b Bridge) RunCase(ctx context.Context, slug string, request intake.Run) (json.RawMessage, error) {
	args, err := request.Args()
	if err != nil {
		return nil, err
	}
	return b.caseCall(ctx, slug, nil, args...)
}

func (b Bridge) Triage(ctx context.Context, id, status string, escalate bool) (json.RawMessage, error) {
	return b.TriageCase(ctx, "", id, status, escalate)
}

func (b Bridge) TriageCase(ctx context.Context, slug, id, status string, escalate bool) (json.RawMessage, error) {
	if !artifactID.MatchString(id) || !slices.Contains([]string{
		"unverified", "confirmed_exposure", "remediated", "false_positive",
	}, status) || (escalate && status != "confirmed_exposure") {
		return nil, intake.ErrInvalid
	}
	args := []string{"triage", id, status}
	if escalate {
		args = append(args, "--escalate")
	}
	return b.caseCall(ctx, slug, nil, args...)
}

// RevealCase returns one retained credential value from the case's local vault, keyed by the finding's
// secret_value_hash. The value is plaintext; the endpoint that calls this is same-origin and loopback-only.
func (b Bridge) RevealCase(ctx context.Context, slug, hash string) (json.RawMessage, error) {
	if !artifactID.MatchString(hash) {
		return nil, intake.ErrInvalid
	}
	b.Scope = ""
	return b.caseCall(ctx, slug, nil, "reveal", "--hash", hash)
}

func (b Bridge) CaseIndex(ctx context.Context) (json.RawMessage, error) {
	return b.call(ctx, "case-index")
}

func (b Bridge) CreateCase(ctx context.Context, item db.Case) (json.RawMessage, error) {
	if !db.ValidSlug(item.Slug) {
		return nil, intake.ErrInvalid
	}
	args := []string{"case", "create", item.Slug, "--type=" + item.CaseType,
		"--title=" + item.Title, "--description=" + item.Description}
	for _, tag := range item.Tags {
		args = append(args, "--tag="+tag)
	}
	return b.call(ctx, args...)
}

func (b Bridge) SnapshotCase(ctx context.Context, slug string) (json.RawMessage, error) {
	b.Scope = ""
	return b.caseCall(ctx, slug, nil, "workspace")
}

func (b Bridge) SaveLayout(ctx context.Context, slug string, payload []byte) (json.RawMessage, error) {
	b.Scope = ""
	return b.caseCall(ctx, slug, payload, "layout")
}

func (b Bridge) call(ctx context.Context, args ...string) (json.RawMessage, error) {
	return b.caseCall(ctx, "", nil, args...)
}

// ShowScope returns a case's authorization scope.
func (b Bridge) ShowScope(ctx context.Context, slug string) (json.RawMessage, error) {
	return b.caseCall(ctx, slug, nil, "scope", "show")
}

// EditScope adds or removes scope rules for a case.
func (b Bridge) EditScope(ctx context.Context, slug string, edit intake.ScopeEdit) (json.RawMessage, error) {
	args, err := edit.Args()
	if err != nil {
		return nil, err
	}
	return b.caseCall(ctx, slug, nil, args...)
}

// Ask sends a read-only question about a case's recorded sweep transcripts to the engine.
// invocation > 0 limits the context to that one transcript. engine selects a reasoning engine when non-empty.
func (b Bridge) Ask(ctx context.Context, slug, question string, invocation int64, engine string) (json.RawMessage, error) {
	question = strings.TrimSpace(question)
	if question == "" || len([]rune(question)) > intake.MaxAskQuestion || invocation < 0 {
		return nil, intake.ErrInvalid
	}
	args := []string{"ask", "--question=" + question}
	if invocation > 0 {
		args = append(args, fmt.Sprintf("--invocation=%d", invocation))
	}
	if engine != "" {
		if !intake.ValidEngine(engine) {
			return nil, intake.ErrInvalid
		}
		args = append(args, "--engine="+engine)
	}
	// The engine CLI/API authenticates from the operator's profile or API env keys, so it inherits the environment.
	return b.execute(ctx, slug, nil, AskTimeout, true, args...)
}

// Capabilities reports installed CLIs, configured API engines, available sweep tools, presets, and masked settings.
func (b Bridge) Capabilities(ctx context.Context) (json.RawMessage, error) {
	return b.execute(ctx, "", nil, CommandTimeout, true, "capabilities")
}

// Configure updates local engine/model/API settings (never echoes API keys back) and returns refreshed capabilities.
func (b Bridge) Configure(ctx context.Context, payload []byte) (json.RawMessage, error) {
	return b.execute(ctx, "", payload, CommandTimeout, true, "configure")
}

// TestEngine sends a tiny readiness ping to the selected CLI or API engine.
func (b Bridge) TestEngine(ctx context.Context, engine, model string) (json.RawMessage, error) {
	if !intake.ValidEngine(engine) {
		return nil, intake.ErrInvalid
	}
	args := []string{"test-engine", "--engine=" + engine}
	if m := strings.TrimSpace(model); m != "" {
		if !intake.ValidModel(m) {
			return nil, intake.ErrInvalid
		}
		args = append(args, "--model="+m)
	}
	return b.execute(ctx, "", nil, AskTimeout, true, args...)
}

// Correlate synthesizes deterministic multi-hop exposure chains and blast-radius scores for slug.
func (b Bridge) Correlate(ctx context.Context, slug string) (json.RawMessage, error) {
	return b.caseCall(ctx, slug, nil, "correlate")
}

// Audit runs a deterministic coverage audit, or an LLM-assisted defensive audit when llm is true.
func (b Bridge) Audit(ctx context.Context, slug string, llm bool, engine, model string) (json.RawMessage, error) {
	if engine != "" && !intake.ValidEngine(engine) {
		return nil, intake.ErrInvalid
	}
	m := strings.TrimSpace(model)
	if m != "" && !intake.ValidModel(m) {
		return nil, intake.ErrInvalid
	}
	args := []string{"audit"}
	if llm {
		args = append(args, "--llm")
		if engine != "" {
			args = append(args, "--engine="+engine)
		}
		if m != "" {
			args = append(args, "--model="+m)
		}
		return b.execute(ctx, slug, nil, AskTimeout, true, args...)
	}
	return b.execute(ctx, slug, nil, CommandTimeout, false, args...)
}

// Brief renders the case's executive Markdown brief.
func (b Bridge) Brief(ctx context.Context, slug string) ([]byte, error) {
	return b.executeRaw(ctx, slug, nil, CommandTimeout, false, "report")
}

// FindingReport renders one standalone proof-first Markdown report for a finding in slug.
func (b Bridge) FindingReport(ctx context.Context, slug, findingID string) (json.RawMessage, error) {
	if !artifactID.MatchString(findingID) {
		return nil, intake.ErrInvalid
	}
	return b.caseCall(ctx, slug, nil, "finding-report", findingID)
}

// Exchanges returns recent masked HTTP receipts recorded for slug.
func (b Bridge) Exchanges(ctx context.Context, slug string, limit int) (json.RawMessage, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	return b.caseCall(ctx, slug, nil, "exchanges", fmt.Sprintf("--limit=%d", limit))
}

// Command returns the interpreter and arguments that run ghostrecon.py for a case. The
// launcher wraps the script with -I so a planted module in the working directory never loads.
func (b Bridge) Command(slug string, args ...string) (string, []string) {
	command := []string{"-I", "-B", "-c",
		"import runpy,sys; from pathlib import Path; path=sys.argv.pop(1); sys.path.insert(0,str(Path(path).parent)); runpy.run_path(path,run_name='__main__')",
		filepath.Join(b.Root, "ghostrecon.py")}
	if b.State != "" {
		command = append(command, "--state-dir="+b.State)
	}
	if b.Cases != "" {
		command = append(command, "--cases-dir="+b.Cases)
	}
	if slug != "" {
		command = append(command, "--case="+slug)
	}
	if b.Scope != "" && (slug == "" || slug == "legacy") {
		command = append(command, "--scope="+b.Scope)
	}
	return b.Python, append(command, args...)
}

// restrictedEnv is the environment for state and collection commands: system configuration
// only, never inherited service credentials.
func restrictedEnv() []string {
	var env []string
	for _, entry := range os.Environ() {
		name := strings.ToUpper(strings.SplitN(entry, "=", 2)[0])
		if slices.Contains([]string{"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "SYSTEMDRIVE", "LANG",
			"HOME", "USERPROFILE", "XDG_CONFIG_HOME", "SSL_CERT_FILE", "SSL_CERT_DIR",
			"GHOSTRECON_VAULT_KEY", "GITHUB_TOKEN", "URLSCAN_API_KEY", "NVD_API_KEY",
			"OTX_API_KEY", "CERTSPOTTER_API_KEY", "CENSYS_API_ID", "CENSYS_API_SECRET"}, name) {
			env = append(env, entry)
		}
	}
	return env
}

func (b Bridge) caseCall(ctx context.Context, slug string, payload []byte, args ...string) (json.RawMessage, error) {
	timeout := CommandTimeout
	if len(args) > 0 && slices.Contains([]string{
		"run", "probe", "exposures", "urlscan", "dns-records", "takeover", "cloud-recon",
		"github-events", "github-actions", "github-search", "huggingface", "packages", "vulns",
	}, args[0]) {
		timeout = RunTimeout
	}
	return b.execute(ctx, slug, payload, timeout, false, args...)
}

func (b Bridge) executeRaw(ctx context.Context, slug string, payload []byte, timeout time.Duration, inheritEnv bool, args ...string) ([]byte, error) {
	if slug != "" && slug != "legacy" && !db.ValidSlug(slug) {
		return nil, intake.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	python, command := b.Command(slug, args...)
	cmd := exec.CommandContext(ctx, python, command...)
	cmd.Dir = b.Root
	if payload != nil {
		cmd.Stdin = bytes.NewReader(payload)
	}
	if inheritEnv {
		cmd.Env = os.Environ()
	} else {
		cmd.Env = restrictedEnv()
	}
	data, err := cmd.Output()
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return nil, intake.Message(fmt.Sprintf("GhostRecon did not finish within %s. The provider may be slow; retry later.", timeout))
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			if message, ok := diagnostic(exit.Stderr); ok {
				return nil, message
			}
			return nil, intake.Message(fmt.Sprintf("ghostrecon.py exited with status %d without a diagnostic.", exit.ExitCode()))
		}
		// Typically the interpreter is missing: exec: "python": executable file not found in $PATH.
		return nil, intake.Message(fmt.Sprintf("Cannot run %s (%v). Start the dashboard with -python set to your Python 3 interpreter.", b.Python, err))
	}
	return data, nil
}

func (b Bridge) execute(ctx context.Context, slug string, payload []byte, timeout time.Duration, inheritEnv bool, args ...string) (json.RawMessage, error) {
	data, err := b.executeRaw(ctx, slug, payload, timeout, inheritEnv, args...)
	if err != nil {
		return nil, err
	}
	if !json.Valid(data) {
		return nil, intake.Message("ghostrecon.py returned output that is not JSON.")
	}
	return data, nil
}
