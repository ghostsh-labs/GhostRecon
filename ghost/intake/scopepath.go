package intake

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"path"
	"strings"
)

// URL-path scope, shared by intake (goal gate), the planner (prompt rules and intent
// filter) and the fetch gate (agent.CheckURL), so all three apply one rule.
//
// Program scope values are stored exactly as written; a value may carry a path
// ("https://app.example.com/admin", "*.example.com/api/*"). Each value splits into a
// host pattern and an optional path prefix:
//   - no path, or "/" or "/*": a HOST rule (unchanged host-only behaviour);
//   - an exclusion with a path excludes that prefix on matching hosts only;
//   - an inclusion with a path admits only that prefix on matching hosts, unless a
//     host-level inclusion covers the host;
//   - exclusions win over inclusions, at host and at path level.
// Matching is an exact segment prefix ("/admin" matches "/admin" and "/admin/…", never
// "/administrator"); a trailing "/" or "*" is ignored, as are query and fragment.
// Exclusions compare case-insensitively, inclusions case-sensitively.

// ScopeRule is one scope value split into a host pattern and an optional path prefix.
type ScopeRule struct {
	Host string // host pattern for HostInScope (may keep a scheme, a "*." or be a CIDR)
	Path string // "" = whole host; otherwise a prefix such as "/admin"
}

// ErrPathOutOfScope classifies a refusal made by a path rule.
var ErrPathOutOfScope = errors.New("path out of scope")

// ParseScopeRule splits one scope value.
func ParseScopeRule(v string) ScopeRule {
	raw := strings.TrimSpace(v)
	r := ScopeRule{Host: raw}
	if _, err := netip.ParsePrefix(raw); err == nil {
		return r // CIDR literal: its "/" is a prefix length, not a path
	}
	scheme, rest := "", raw
	if i := strings.Index(rest, "://"); i >= 0 {
		scheme, rest = rest[:i+3], rest[i+3:]
	}
	slash := strings.IndexByte(rest, '/')
	if slash < 0 {
		return r
	}
	p := rest[slash:]
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	r.Host = scheme + rest[:slash]
	r.Path = strings.TrimRight(strings.TrimRight(p, "*"), "/")
	return r
}

// SplitScope separates host-level values (returned as the original strings, so host
// matching is exactly as before) from path rules.
func SplitScope(values []string) (hosts []string, paths []ScopeRule) {
	for _, v := range values {
		if r := ParseScopeRule(v); r.Path == "" {
			hosts = append(hosts, v)
		} else {
			paths = append(paths, r)
		}
	}
	return hosts, paths
}

// RuleHosts returns the host patterns of path rules.
func RuleHosts(rules []ScopeRule) []string {
	out := make([]string, 0, len(rules))
	for _, r := range rules {
		out = append(out, r.Host)
	}
	return out
}

// PathUnder reports whether p is rule itself or below it on a segment boundary.
func PathUnder(p, rule string) bool { return p == rule || strings.HasPrefix(p, rule+"/") }

// CheckPathRules decides a request path against the rules that apply to its host:
// outs and ins are the path exclusions and path inclusions whose host matches, and
// wholeHost reports whether a host-level inclusion covers the host. The path must be
// decoded and free of dot segments.
func CheckPathRules(host, p string, wholeHost bool, outs, ins []ScopeRule) error {
	if len(outs) == 0 && (wholeHost || len(ins) == 0) {
		return nil
	}
	if p == "" {
		p = "/"
	}
	lp := strings.ToLower(p)
	for _, r := range outs {
		if PathUnder(lp, strings.ToLower(r.Path)) {
			return fmt.Errorf("%w: %s is explicitly out of scope on %s", ErrPathOutOfScope, r.Path, host)
		}
	}
	if wholeHost {
		return nil
	}
	for _, r := range ins {
		if PathUnder(p, r.Path) {
			return nil
		}
	}
	return fmt.Errorf("%w: %s is outside the authorized paths for %s", ErrPathOutOfScope, p, host)
}

// CheckURLScope applies host exclusions and path rules to a URL named in a goal or an
// intent (nothing is sent). Hosts outside the inclusions are not judged here; the goal
// gate and the fetch gate handle those. The path is decoded and dot segments resolved.
func CheckURLScope(raw string, in, out []string) error {
	s := strings.TrimSpace(raw)
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" {
		return nil
	}
	host := normalizeHost(u.Hostname())
	hostOut, pathOut := SplitScope(out)
	if HostInScope(host, hostOut) {
		return fmt.Errorf("%w: host %s is explicitly out of scope", ErrPathOutOfScope, host)
	}
	hostIn, pathIn := SplitScope(in)
	var outs, ins []ScopeRule
	for _, r := range pathOut {
		if HostInScope(host, []string{r.Host}) {
			outs = append(outs, r)
		}
	}
	for _, r := range pathIn {
		if HostInScope(host, []string{r.Host}) {
			ins = append(ins, r)
		}
	}
	p := u.Path
	if p != "" {
		p = path.Clean(strings.ReplaceAll(p, `\`, "/"))
	}
	return CheckPathRules(host, p, HostInScope(host, hostIn), outs, ins)
}

// PathRulesText renders the path rules for a prompt, or "" when there are none.
func PathRulesText(in, out []string) string {
	_, pathOut := SplitScope(out)
	hostIn, pathIn := SplitScope(in)
	if len(pathOut) == 0 && len(pathIn) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("PATH RULES (a rule covers that exact path and everything below it, e.g. /admin covers /admin/users but not /administrator):\n")
	for _, r := range pathOut {
		fmt.Fprintf(&b, "- NEVER test or propose anything under %s on %s\n", r.Path, r.Host)
	}
	for _, r := range pathIn {
		if HostInScope(normalizeHost(r.Host), hostIn) {
			continue // a host-level inclusion already admits the whole host
		}
		fmt.Fprintf(&b, "- On %s, ONLY paths under %s are in scope\n", r.Host, r.Path)
	}
	return b.String()
}
