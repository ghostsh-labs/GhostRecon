package intake

import (
	"context"
	"fmt"
	"net/netip"
	"strings"

	"ghost/db"
)

// Program is the operator's intake of an authorized bounty program.
type Program struct {
	Identity *db.ProgramChoice `json:"identity,omitempty"`
	Name     string            `json:"name"`      // program name/handle, e.g. "acme"
	Platform string            `json:"platform"`  // e.g. "hackerone"
	URL      string            `json:"url"`       // program link, e.g. https://hackerone.com/acme
	Policy   string            `json:"policy"`    // raw pasted policy text, kept verbatim as the authorization record
	InScope  []string          `json:"in_scope"`  // in-scope assets (domains / wildcards / IPs)
	OutScope []string          `json:"out_scope"` // explicitly out-of-scope
	Rules    []string          `json:"rules"`     // operation constraints, one per line; prefix allow:/deny: (default deny)
	Goal     string            `json:"goal"`      // optional; a default is built from the scope when empty
	Headers  []string          `json:"headers"`   // per-program request headers, "Name: value" per line (researcher identification only)
}

// Result is what a successful intake produced.
type Result struct {
	CompanyID     int64
	TaskID        int64
	ExplorationID int64
	Goal          string
	MatchedHost   string
}

// CreateTask confirms the program is legit + in-scope (the goal-gate), then persists
// the company, its scope, and a task with its exploration graph. Deterministic and
// pre-LLM: a program with no in-scope asset, or a goal that names nothing in scope,
// is rejected before anything is written.
func CreateTask(ctx context.Context, d *db.DB, p Program) (*Result, error) {
	name := strings.TrimSpace(p.Name)
	if name == "" {
		return nil, fmt.Errorf("program name is required")
	}
	inScope := cleanList(p.InScope)
	if len(inScope) == 0 {
		return nil, fmt.Errorf("at least one in-scope asset is required (nothing to authorize testing against)")
	}

	exclusions := cleanList(p.OutScope)
	goal := strings.TrimSpace(p.Goal)
	if goal == "" {
		host, ok := primaryHost(inScope, exclusions)
		if !ok {
			return nil, fmt.Errorf("goal-gate: no goal was given, and GHOST cannot derive a default target: "+
				"every in-scope entry reduces to a host the program excludes (for example %q from %q). "+
				"Add a goal to name a specific in-scope host (for a wildcard, name a subdomain)",
				strings.TrimPrefix(inScope[0], "*."), inScope[0])
		}
		goal = defaultGoal(name, host)
	}
	// Two gates, pre-write: a concrete target is named, and it is in the program's scope.
	if err := CheckGoalTarget(goal); err != nil {
		return nil, fmt.Errorf("goal-gate: %w", err)
	}
	matched, err := CheckInScopeExcluding(goal, inScope, exclusions)
	if err != nil {
		return nil, fmt.Errorf("goal-gate: %w", err)
	}
	if err := CheckGoalPaths(goal, inScope, exclusions); err != nil {
		return nil, fmt.Errorf("goal-gate: %w", err)
	}
	hostExclusions, _ := SplitScope(exclusions)
	if matched != "" && HostInScope(matched, hostExclusions) { // defense in depth; CheckInScopeExcluding skips these
		return nil, fmt.Errorf("goal-gate: primary target %q is explicitly excluded by this program", matched)
	}

	headers, err := ParseHeaderLines(p.Headers)
	if err != nil {
		return nil, fmt.Errorf("program headers: %w", err)
	}

	tx, err := d.BeginIntake(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin intake: %w", err)
	}
	defer tx.Rollback(ctx)
	companyID, err := tx.CreateCompany(ctx, name, p.Platform, name,
		strings.TrimSpace(p.URL), strings.TrimSpace(p.Policy))
	if err != nil {
		return nil, fmt.Errorf("create company: %w", err)
	}
	for _, v := range inScope {
		if err := tx.AddCompanyScope(ctx, companyID, scopeKind(v), v, true, ""); err != nil {
			return nil, fmt.Errorf("add in-scope %q: %w", v, err)
		}
	}
	for _, v := range exclusions {
		if err := tx.AddCompanyScope(ctx, companyID, scopeKind(v), v, false, ""); err != nil {
			return nil, fmt.Errorf("add out-of-scope %q: %w", v, err)
		}
	}
	if err := tx.AddCompanyHeaders(ctx, companyID, headers); err != nil {
		return nil, fmt.Errorf("save program headers: %w", err)
	}
	title := name + " — find bugs"
	taskID, expID, err := tx.CreateTask(ctx, companyID, title, goal)
	if err != nil {
		return nil, fmt.Errorf("create task: %w", err)
	}
	if matched != "" {
		if err := tx.AddTaskScope(ctx, taskID, taskScopeKind(matched), matched, "primary target named in the goal"); err != nil {
			return nil, fmt.Errorf("save task scope: %w", err)
		}
	}
	// Operation constraints: each rule line becomes an allow/deny constraint that the
	// planner/worker prompts must obey. Default deny (conservative, per ARTEX).
	for _, raw := range p.Rules {
		kind, text := parseRule(raw)
		if text == "" {
			continue
		}
		if err := tx.AddConstraint(ctx, expID, kind, text, "operator"); err != nil {
			return nil, fmt.Errorf("save operation rule: %w", err)
		}
	}
	if p.Identity != nil {
		if err := db.LinkProgram(ctx, tx.Tx, taskID, *p.Identity); err != nil {
			return nil, fmt.Errorf("link verified program: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit intake: %w", err)
	}
	return &Result{CompanyID: companyID, TaskID: taskID, ExplorationID: expID, Goal: goal, MatchedHost: matched}, nil
}

// parseRule classifies one rule line: an "allow:" prefix makes it an allow constraint,
// "deny:" (or no prefix) a deny. The prefix is stripped from the stored text.
func parseRule(raw string) (kind, text string) {
	text = strings.TrimSpace(raw)
	low := strings.ToLower(text)
	switch {
	case strings.HasPrefix(low, "allow:"):
		return "allow", strings.TrimSpace(text[6:])
	case strings.HasPrefix(low, "deny:"):
		return "deny", strings.TrimSpace(text[5:])
	default:
		return "deny", text
	}
}

func defaultGoal(program, host string) string {
	return fmt.Sprintf("Find reproducible web vulnerabilities (broken access control / IDOR, injection, authentication and business-logic flaws) in the authorized scope of the %s bug bounty program, primary target %s, and report each finding with reproducible evidence.", program, host)
}

// primaryHost picks a concrete host for the default goal: the first non-wildcard,
// non-URL in-scope entry, else an entry with any "*." stripped. A candidate the
// program excludes is skipped; ok is false when no candidate survives, so intake
// never builds a default goal around an excluded host.
func primaryHost(inScope, exclusions []string) (host string, ok bool) {
	hostExclusions, _ := SplitScope(exclusions) // a path-scoped exclusion does not exclude the host
	allowed := func(v string) bool { return !HostInScope(normalizeHost(v), hostExclusions) }
	for _, v := range inScope {
		if !strings.HasPrefix(v, "*.") && !strings.Contains(v, "/") && !strings.Contains(v, "://") && allowed(v) {
			return v, true
		}
	}
	for _, v := range inScope {
		if c := strings.TrimPrefix(v, "*."); allowed(c) {
			return c, true
		}
	}
	return "", false
}

func cleanList(in []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[strings.ToLower(s)] {
			continue
		}
		seen[strings.ToLower(s)] = true
		out = append(out, s)
	}
	return out
}

// scopeKind classifies a scope value for company_scope.kind.
func scopeKind(v string) string {
	switch {
	case strings.HasPrefix(v, "*."):
		return "wildcard"
	case strings.Contains(v, "://"):
		return "url"
	case isCIDR(v):
		return "cidr"
	case isIP(v):
		return "ip"
	default:
		return "domain"
	}
}

// taskScopeKind classifies a matched host for task_scope.kind.
func taskScopeKind(host string) string {
	if isIP(host) {
		return "ip"
	}
	if strings.Count(host, ".") >= 2 {
		return "subdomain"
	}
	return "root_domain"
}

// isIP and isCIDR parse the whole value. An unanchored regex treated hostnames that
// embed an address (10.20.30.40.nip.io) as IPs, which the fetch gate can never match.
func isIP(v string) bool {
	if _, err := netip.ParseAddr(v); err == nil {
		return true
	}
	_, err := netip.ParseAddrPort(v)
	return err == nil
}

func isCIDR(v string) bool {
	_, err := netip.ParsePrefix(v)
	return err == nil
}
