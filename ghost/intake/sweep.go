package intake

import (
	"errors"
	"strconv"
	"strings"
)

// ErrSweepRunning reports a second start for a case whose sweep is still running.
var ErrSweepRunning = errors.New("a recon sweep is already running in this case")

// Sweep limits mirror harness/sweep_engine.py: the dashboard cannot ask for more.
const (
	MaxSweepRounds    = 40
	MaxSweepToolCalls = 500
	MaxAskQuestion    = 2000
)

// Sweep is a dashboard request to start an autonomous recon sweep in one case.
type Sweep struct {
	Seed      string `json:"seed"`
	Kind      string `json:"kind"`
	Mode      string `json:"mode"`
	Engine    string `json:"engine"`
	Rounds    int    `json:"rounds"`
	ToolCalls int    `json:"tool_calls"`
	Analyze   bool   `json:"analyze"`
	UntilStop bool   `json:"until_stop"`
}

// Args returns the ghostrecon.py "auto" arguments for a valid request. Values are checked
// for shape here and fully validated again by Python before anything runs.
func (s Sweep) Args() ([]string, error) {
	seed := strings.TrimSpace(s.Seed)
	if seed == "" || len(seed) > 253 || strings.HasPrefix(seed, "-") || strings.ContainsAny(seed, " \t\r\n/\\") {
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
	if s.Engine != "" {
		switch s.Engine {
		case "claude", "codex", "anthropic-api", "gemini-api", "openai-api", "ollama":
			args = append(args, "--engine="+s.Engine)
		default:
			return nil, ErrInvalid
		}
	}
	if !s.Analyze {
		args = append(args, "--no-analyze")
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
