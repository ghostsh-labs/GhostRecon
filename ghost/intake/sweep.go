package intake

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
)

var (
	modelPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{1,79}$`)
	toolPattern  = regexp.MustCompile(`^[a-z0-9_-]{2,32}$`)
)

// ErrSweepRunning reports a second start for a case whose sweep is still running.
var ErrSweepRunning = errors.New("a recon sweep is already running in this case")

// Sweep limits mirror harness/sweep_engine.py: the dashboard cannot ask for more.
const (
	MaxSweepRounds    = 40
	MaxSweepToolCalls = 500
	MaxSweepGoal      = 500
	MaxAskQuestion    = 2000
)

// ValidEngine reports whether engine is one of the supported reasoning engines.
func ValidEngine(engine string) bool {
	switch engine {
	case "agy", "claude", "codex", "anthropic-api", "gemini-api", "openai-api", "ollama":
		return true
	default:
		return false
	}
}

// ValidModel reports whether model matches the allowed model identifier pattern.
func ValidModel(model string) bool {
	return modelPattern.MatchString(model) &&
		!strings.Contains(model, "..") &&
		!strings.Contains(model, "//") &&
		!strings.HasSuffix(model, "/")
}

// Sweep is a dashboard request to start an autonomous recon sweep in one case.
type Sweep struct {
	Seed        string   `json:"seed"`
	Kind        string   `json:"kind"`
	Mode        string   `json:"mode"`
	Goal        string   `json:"goal"`
	Engine      string   `json:"engine"`
	Model       string   `json:"model"`
	Tools       []string `json:"tools"`
	Rounds      int      `json:"rounds"`
	ToolCalls   int      `json:"tool_calls"`
	Analyze     bool     `json:"analyze"`
	UntilStop   bool     `json:"until_stop"`
	ResumeRunID int64    `json:"resume_run_id"`
}

// Args returns the ghostrecon.py "auto" arguments for a valid request. Values are checked
// for shape here and fully validated again by Python before anything runs.
func (s Sweep) Args() ([]string, error) {
	seed := strings.TrimSpace(s.Seed)
	if seed == "" || len(seed) > 253 || strings.HasPrefix(seed, "-") || strings.ContainsAny(seed, " \t\r\n/\\") {
		return nil, ErrInvalid
	}
	if strings.ContainsAny(s.Goal, "\r\n\x00") {
		return nil, ErrInvalid
	}
	goal := strings.TrimSpace(s.Goal)
	if len([]rune(goal)) > MaxSweepGoal {
		return nil, ErrInvalid
	}
	if s.ResumeRunID < 0 {
		return nil, ErrInvalid
	}
	kind := s.Kind
	if kind == "" {
		kind = "domain"
	}
	if kind != "domain" && kind != "ip" && kind != "github_org" {
		return nil, ErrInvalid
	}
	mode := s.Mode
	if mode == "" {
		mode = "passive"
	}
	if mode != "passive" && mode != "active" {
		return nil, ErrInvalid
	}
	rounds, calls := s.Rounds, s.ToolCalls
	if s.UntilStop {
		rounds, calls = MaxSweepRounds, MaxSweepToolCalls
	}
	if rounds == 0 {
		rounds = 10
	}
	if calls == 0 {
		calls = 50
	}
	if rounds < 1 || rounds > MaxSweepRounds || calls < 1 || calls > MaxSweepToolCalls {
		return nil, ErrInvalid
	}
	args := []string{"auto", "--seed=" + seed, "--kind=" + kind, "--mode=" + mode,
		"--max-rounds=" + strconv.Itoa(rounds), "--max-tool-calls=" + strconv.Itoa(calls), "--quiet"}
	if goal != "" {
		args = append(args, "--goal="+goal)
	}
	if s.ResumeRunID > 0 {
		args = append(args, "--resume", "--run-id="+strconv.FormatInt(s.ResumeRunID, 10))
	}
	if s.Engine != "" {
		if !ValidEngine(s.Engine) {
			return nil, ErrInvalid
		}
		args = append(args, "--engine="+s.Engine)
	}
	if model := strings.TrimSpace(s.Model); model != "" {
		if !ValidModel(model) {
			return nil, ErrInvalid
		}
		args = append(args, "--model="+model)
	}
	if len(s.Tools) > 0 {
		if len(s.Tools) > 64 {
			return nil, ErrInvalid
		}
		clean := make([]string, 0, len(s.Tools))
		seen := map[string]bool{}
		for _, item := range s.Tools {
			name := strings.TrimSpace(item)
			if !toolPattern.MatchString(name) {
				return nil, ErrInvalid
			}
			if !seen[name] {
				seen[name] = true
				clean = append(clean, name)
			}
		}
		if len(clean) > 0 {
			args = append(args, "--tools="+strings.Join(clean, ","))
		}
	}
	if !s.Analyze {
		args = append(args, "--no-analyze")
	}
	return args, nil
}

// SweepResume is a dashboard request to resume the latest (or a specific) sweep run in one case.
type SweepResume struct {
	RunID     int64  `json:"run_id"`
	Rounds    int    `json:"rounds"`
	ToolCalls int    `json:"tool_calls"`
	Engine    string `json:"engine"`
	Model     string `json:"model"`
	UntilStop bool   `json:"until_stop"`
}

// Args returns the ghostrecon.py "auto --resume" arguments for a valid resume request.
func (s SweepResume) Args() ([]string, error) {
	if s.RunID < 0 {
		return nil, ErrInvalid
	}
	args := []string{"auto", "--resume", "--quiet"}
	if s.RunID > 0 {
		args = append(args, "--run-id="+strconv.FormatInt(s.RunID, 10))
	}
	if s.UntilStop {
		args = append(args, "--max-rounds="+strconv.Itoa(MaxSweepRounds),
			"--max-tool-calls="+strconv.Itoa(MaxSweepToolCalls))
	} else {
		if s.Rounds < 0 || s.Rounds > MaxSweepRounds || s.ToolCalls < 0 || s.ToolCalls > MaxSweepToolCalls {
			return nil, ErrInvalid
		}
		if s.Rounds > 0 {
			args = append(args, "--max-rounds="+strconv.Itoa(s.Rounds))
		}
		if s.ToolCalls > 0 {
			args = append(args, "--max-tool-calls="+strconv.Itoa(s.ToolCalls))
		}
	}
	if s.Engine != "" {
		if !ValidEngine(s.Engine) {
			return nil, ErrInvalid
		}
		args = append(args, "--engine="+s.Engine)
	}
	if model := strings.TrimSpace(s.Model); model != "" {
		if !ValidModel(model) {
			return nil, ErrInvalid
		}
		args = append(args, "--model="+model)
	}
	return args, nil
}

// ScopeEdit adds or removes authorization rules in one case's scope file. Python normalizes and
// validates every rule again; this only bounds the shape of the request.
type ScopeEdit struct {
	Action  string   `json:"action"`
	Rules   []string `json:"rules"`
	Exclude bool     `json:"exclude"`
}

func (s ScopeEdit) Args() ([]string, error) {
	if (s.Action != "add" && s.Action != "remove") || len(s.Rules) == 0 || len(s.Rules) > 20 {
		return nil, ErrInvalid
	}
	args := []string{"scope", s.Action}
	for _, rule := range s.Rules {
		rule = strings.TrimSpace(rule)
		if rule == "" || len(rule) > 253 || strings.HasPrefix(rule, "-") || strings.ContainsAny(rule, " \t\r\n\\") {
			return nil, ErrInvalid
		}
		args = append(args, rule)
	}
	if s.Exclude {
		args = append(args, "--exclude")
	}
	return args, nil
}
