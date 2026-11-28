package agent

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"

	"ghost/intake"
)

// URL-path scope at the fetch gate. The rule itself (how scope values split into host
// and path, segment-prefix matching, exclusions winning) lives in intake/scopepath.go
// and is shared with the goal gate and the planner. The fetch gate adds one thing:
// when a path rule applies to the host, a request path with an ambiguous encoding (dot
// segments, "//", backslashes, ";" parameters, or percent-encoded "/", "\", ".", ";" or
// "%") is refused, because servers may normalize it into an excluded path.

// splitScope and entryHosts are the shared helpers, kept under their old names.
func splitScope(values []string) ([]string, []intake.ScopeRule) { return intake.SplitScope(values) }
func entryHosts(rs []intake.ScopeRule) []string                 { return intake.RuleHosts(rs) }

// parseScopeEntry is kept for tests; see intake.ParseScopeRule.
func parseScopeEntry(v string) intake.ScopeRule { return intake.ParseScopeRule(v) }

func hostMatches(host string, addr netip.Addr, patterns []string) bool {
	if addr.Is6() {
		return matchesProgramIPv6(addr, patterns)
	}
	return intake.HostInScope(host, patterns)
}

var ambiguousEscapes = []string{"%2f", "%5c", "%2e", "%3b", "%25"}

// requestPath returns the decoded request path for matching, or an error when its
// encoding is ambiguous.
func requestPath(u *url.URL) (string, error) {
	raw := strings.ToLower(u.EscapedPath())
	for _, bad := range ambiguousEscapes {
		if strings.Contains(raw, bad) {
			return "", fmt.Errorf("%w: ambiguous path encoding %q on a host with path rules", ErrOutOfScope, bad)
		}
	}
	p := u.Path
	if p == "" {
		p = "/"
	}
	if strings.ContainsAny(p, `\;`) || strings.Contains(p, "//") {
		return "", fmt.Errorf("%w: ambiguous path on a host with path rules", ErrOutOfScope)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return "", fmt.Errorf("%w: dot segment in path on a host with path rules", ErrOutOfScope)
		}
	}
	return p, nil
}

// checkPath applies path rules for host to u. Called by CheckURL after checkHost passed.
func (s Scope) checkPath(host string, u *url.URL) error {
	addr, _ := netip.ParseAddr(host)
	hostIn, pathIn := splitScope(s.In)
	_, pathOut := splitScope(s.Out)
	var outs, ins []intake.ScopeRule
	for _, r := range pathOut {
		if hostMatches(host, addr, []string{r.Host}) {
			outs = append(outs, r)
		}
	}
	for _, r := range pathIn {
		if hostMatches(host, addr, []string{r.Host}) {
			ins = append(ins, r)
		}
	}
	wholeHost := hostMatches(host, addr, hostIn)
	if len(outs) == 0 && (wholeHost || len(ins) == 0) {
		return nil // no path rule applies: host-only enforcement, as before
	}
	p, err := requestPath(u)
	if err != nil {
		return err
	}
	if err := intake.CheckPathRules(host, p, wholeHost, outs, ins); err != nil {
		return fmt.Errorf("%w: %v", ErrOutOfScope, err)
	}
	return nil
}
