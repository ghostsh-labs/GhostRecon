// Package intake confirms a bounty task is legit and in-scope BEFORE any LLM token
// is spent, and parses the program's scope. The goal-gate is deterministic Go that
// runs pre-LLM, so it cannot be prompt-engineered around — ported and hardened from
// ARTEX server/goal_gate.go (see knowledge/artex-review/01-agent-roles-and-loop.md)
// and the Python prototype's scope matcher (ghostbounty.py).
package intake

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// goalMinLen is the floor below which a goal can't carry a testable objective.
const goalMinLen = 80

var (
	reTargetless = regexp.MustCompile(`\[targetless\]`)
	reURL        = regexp.MustCompile(`(?i)\bhttps?://\S+`)
	reDomain     = regexp.MustCompile(`(?i)\b[a-z0-9][a-z0-9-]{1,61}\.[a-z]{2,}(:[0-9]+)?(/\S*)?\b`)
	reIPv4       = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(:\d+)?\b`)
	reLocalhost  = regexp.MustCompile(`(?i)\blocalhost:[0-9]+\b`)
	rePath       = regexp.MustCompile(`(?i)(^|\s)/[a-z0-9_-]+(/[a-z0-9_.-]+)+`)
	// reHost extracts a FULL multi-label hostname (api.example.com, not just
	// api.example) — used for the in-scope check; reDomain above is only a
	// presence test and deliberately matches a 2-label prefix.
	reHost = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b`)
)

// CheckGoalTarget rejects a goal too ambiguous to dispatch workers against: it must
// be at least goalMinLen bytes and name a concrete target (URL / domain / IPv4 /
// localhost:port / absolute path), unless it carries the literal [targetless] marker
// (for genuinely target-less analysis such as pure code review). Deterministic and
// pre-LLM, so a model can't talk its way past it.
func CheckGoalTarget(goal string) error {
	g := strings.TrimSpace(goal)
	if reTargetless.MatchString(g) {
		return nil
	}
	if len(g) < goalMinLen {
		return errors.New("goal is too short to carry a testable objective (min 80 chars): name the target and what counts as success; add the literal marker [targetless] only for genuinely target-less analysis tasks")
	}
	if reURL.MatchString(g) || reDomain.MatchString(g) || reIPv4.MatchString(g) ||
		reLocalhost.MatchString(g) || rePath.MatchString(g) {
		return nil
	}
	return errors.New("goal names no target: include the URL/host/IP/path under test (or the literal marker [targetless] for target-less analysis tasks) so workers cannot be dispatched against an unrelated asset")
}

// CheckInScope is the hardening over ARTEX's gate: the goal must also name at least
// one host that matches the program's authorized scope. patterns are the in-scope
// entries (bare host, or a "*.example.com" wildcard). Returns the matched host, or an
// error naming why nothing in the goal is in scope. [targetless] goals skip this.
func CheckInScope(goal string, patterns []string) (string, error) {
	return CheckInScopeExcluding(goal, patterns, nil)
}

// CheckInScopeExcluding is CheckInScope that skips hosts matching an exclusion, so
// a goal naming an excluded host before an allowed one resolves to the allowed one.
// When every in-scope host the goal names is excluded, it names the first of them.
func CheckInScopeExcluding(goal string, patterns, exclusions []string) (string, error) {
	g := strings.TrimSpace(goal)
	if reTargetless.MatchString(g) {
		return "", nil
	}
	if len(patterns) == 0 {
		return "", errors.New("no in-scope assets registered for this program: parse the program scope before creating a task")
	}
	// Only host-level exclusions exclude a whole host. A path-scoped exclusion
	// ("https://app.example.com/admin") leaves the rest of the host eligible; CheckGoalPaths
	// refuses a goal that names the excluded path itself.
	exclusions, _ = SplitScope(exclusions)
	excluded := ""
	for _, h := range goalHosts(g) {
		if !HostInScope(h, patterns) {
			continue
		}
		if HostInScope(h, exclusions) {
			if excluded == "" {
				excluded = h
			}
			continue
		}
		return h, nil
	}
	if excluded != "" {
		return "", fmt.Errorf("primary target %q is explicitly excluded by this program, and the goal names no other in-scope host", excluded)
	}
	return "", errors.New("the goal names no host inside the program's authorized scope: a task may only target an in-scope asset")
}

// CheckGoalPaths refuses a goal that names a URL (or host/path) under an excluded path,
// outside a host's included-only paths, or on an excluded host.
func CheckGoalPaths(goal string, in, out []string) error {
	for _, u := range GoalURLs(goal) {
		if err := CheckURLScope(u, in, out); err != nil {
			return fmt.Errorf("the goal names %s: %w", u, err)
		}
	}
	return nil
}

// GoalURLs extracts URLs and host/path tokens ("app.example.com/admin") from free text.
func GoalURLs(text string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range reURLOrHostPath.FindAllString(text, -1) {
		m = strings.TrimRight(m, ".,;:)]}'\"")
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	return out
}

var reURLOrHostPath = regexp.MustCompile(`(?i)\bhttps?://[^\s<>"'` + "`" + `]+|\b(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?/[^\s<>"'` + "`" + `]*`)

// goalHosts extracts candidate hosts from a goal: the hosts of any URLs, plus bare
// domain and IPv4 tokens. Best-effort, for the in-scope check.
func goalHosts(g string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(h string) {
		h = normalizeHost(h)
		if h != "" && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	for _, u := range reURL.FindAllString(g, -1) {
		add(u)
	}
	for _, h := range reHost.FindAllString(g, -1) {
		add(h)
	}
	for _, ip := range reIPv4.FindAllString(g, -1) {
		add(ip)
	}
	return out
}

// HostInScope reports whether host matches any in-scope pattern (exact host, or a
// "*.example.com" wildcard covering the base and any subdomain).
func HostInScope(host string, patterns []string) bool {
	h := normalizeHost(host)
	for _, p := range patterns {
		if domainMatches(h, cleanPattern(p)) || cidrContains(h, p) {
			return true
		}
	}
	return false
}

// cleanPattern reduces a scope entry to a matchable host pattern: a "*." wildcard is
// kept, a URL ("https://blog.example.com/path") is reduced to its host. Without this an
// out-of-scope entry saved as a URL would silently never match.
func cleanPattern(p string) string {
	p = strings.TrimSpace(p)
	if strings.HasPrefix(p, "*.") {
		return p
	}
	return normalizeHost(p)
}

// cidrContains reports whether host is an IP inside a CIDR scope entry ("198.51.100.0/24").
func cidrContains(host, pattern string) bool {
	pattern = strings.TrimSpace(pattern)
	if !strings.Contains(pattern, "/") || strings.Contains(pattern, "://") {
		return false
	}
	pfx, err := netip.ParsePrefix(pattern)
	if err != nil {
		return false
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && pfx.Contains(addr.Unmap())
}

// normalizeHost reduces a domain or URL to a bare lowercased host, port and trailing
// dot stripped. Mirrors the Python prototype's host_of.
func normalizeHost(s string) string {
	t := strings.TrimSpace(s)
	if i := strings.Index(t, "://"); i >= 0 {
		t = t[i+3:]
	}
	if i := strings.IndexByte(t, '/'); i >= 0 {
		t = t[:i]
	}
	if i := strings.LastIndexByte(t, '@'); i >= 0 {
		t = t[i+1:]
	}
	if i := strings.IndexByte(t, ':'); i >= 0 {
		t = t[:i]
	}
	return strings.ToLower(strings.TrimRight(t, "."))
}

func domainMatches(host, pattern string) bool {
	pat := strings.ToLower(strings.TrimRight(strings.TrimSpace(pattern), "."))
	if host == "" || pat == "" {
		return false
	}
	if base, ok := strings.CutPrefix(pat, "*."); ok {
		return host == base || strings.HasSuffix(host, "."+base)
	}
	return host == pat
}
