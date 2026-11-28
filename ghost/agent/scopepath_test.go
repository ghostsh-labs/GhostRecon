package agent

import (
	"context"
	"errors"
	"strings"
	"testing"

	"ghost/db"
)

func pathScope(in, out []string, targets ...string) Scope {
	sc := Scope{In: in, Out: out}
	for _, t := range targets {
		kind := "subdomain"
		if strings.HasPrefix(t, "*.") || strings.Count(t, ".") == 1 {
			kind = "root_domain"
		}
		sc.TaskTargets = append(sc.TaskTargets, db.TaskTarget{Kind: kind, Value: t})
	}
	return sc
}

func allowed(t *testing.T, sc Scope, raw string) bool {
	t.Helper()
	_, err := CheckURL(raw, sc)
	if err != nil && !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("%s: unexpected error class: %v", raw, err)
	}
	return err == nil
}

func TestParseScopeEntry(t *testing.T) {
	for _, c := range []struct{ in, host, path string }{
		{"example.com", "example.com", ""},
		{"*.example.com", "*.example.com", ""},
		{"https://staging.example.com/", "https://staging.example.com", ""},
		{"https://app.example.com/admin", "https://app.example.com", "/admin"},
		{"https://app.example.com/admin/*", "https://app.example.com", "/admin"},
		{"app.example.com/api/v2/", "app.example.com", "/api/v2"},
		{"*.example.com/internal*", "*.example.com", "/internal"},
		{"https://app.example.com/x?y=1#z", "https://app.example.com", "/x"},
		{"203.0.113.0/24", "203.0.113.0/24", ""},
		{"2001:db8::/32", "2001:db8::/32", ""},
	} {
		e := parseScopeEntry(c.in)
		if e.Host != c.host || e.Path != c.path {
			t.Errorf("parseScopeEntry(%q) = %+v, want host %q path %q", c.in, e, c.host, c.path)
		}
	}
}

// Exclusion with a path: blocks that prefix (segment boundary, case-insensitive),
// leaves the rest of the host to the inclusions.
func TestPathExclusion(t *testing.T) {
	sc := pathScope([]string{"*.example.com"}, []string{"https://app.example.com/admin", "*.example.com/internal/*"}, "*.example.com")
	for raw, want := range map[string]bool{
		"https://app.example.com/":                false || true,
		"https://app.example.com/products":        true,
		"https://app.example.com/administrator":   true, // segment boundary, not a string prefix
		"https://app.example.com/admin":           false,
		"https://app.example.com/admin/":          false,
		"https://app.example.com/admin/users?x=1": false,
		"https://app.example.com/ADMIN/users":     false, // exclusions are case-insensitive
		"https://other.example.com/admin":         true,  // the /admin rule is for app. only
		"https://other.example.com/internal/x":    false, // wildcard-host path rule
		"https://app.example.com/internal":        false,
	} {
		if got := allowed(t, sc, raw); got != want {
			t.Errorf("%s allowed=%v, want %v", raw, got, want)
		}
	}
}

// When a path rule applies, ambiguous encodings that a server could normalize into
// the excluded path are refused outright.
func TestPathRulesRefuseAmbiguousPaths(t *testing.T) {
	sc := pathScope([]string{"*.example.com"}, []string{"https://app.example.com/admin"}, "*.example.com")
	for _, raw := range []string{
		"https://app.example.com/public/../admin",
		"https://app.example.com/./admin",
		"https://app.example.com/%61dmin%2fusers",
		"https://app.example.com/admin%2F",
		"https://app.example.com//admin",
		"https://app.example.com/admin;jsessionid=1",
		"https://app.example.com/public/%2e%2e/admin",
		"https://app.example.com/%2561dmin",
	} {
		if allowed(t, sc, raw) {
			t.Errorf("ambiguous %s was allowed", raw)
		}
	}
	// a plain percent-encoded letter decodes to the real path and is judged on it
	if allowed(t, sc, "https://app.example.com/%61dmin") {
		t.Error("/%61dmin (= /admin) was allowed")
	}
	// hosts without path rules keep host-only behaviour, ambiguity included
	if !allowed(t, sc, "https://other.example.com/a/../b") {
		t.Error("host without path rules changed behaviour")
	}
}

// Inclusion with a path admits only that prefix, unless a host-level inclusion admits
// the whole host; exclusion beats inclusion at path level.
func TestPathInclusionAndPrecedence(t *testing.T) {
	sc := pathScope([]string{"https://app.example.com/api", "www.example.com"},
		[]string{"https://app.example.com/api/internal"}, "app.example.com", "www.example.com")
	for raw, want := range map[string]bool{
		"https://app.example.com/api":            true,
		"https://app.example.com/api/v1/users":   true,
		"https://app.example.com/":               false, // outside the included path
		"https://app.example.com/apix":           false,
		"https://app.example.com/API/v1":         false, // inclusions are case-sensitive
		"https://app.example.com/api/internal/x": false, // exclusion beats inclusion
		"https://www.example.com/anything":       true,  // host-level inclusion, no path rules
	} {
		if got := allowed(t, sc, raw); got != want {
			t.Errorf("%s allowed=%v, want %v", raw, got, want)
		}
	}
	// a host-level inclusion for the same host lifts the path restriction
	sc2 := pathScope([]string{"https://app.example.com/api", "app.example.com"}, nil, "app.example.com")
	if !allowed(t, sc2, "https://app.example.com/other") {
		t.Error("host-level inclusion should admit the whole host")
	}
}

// Programs with no path rules: exactly the previous host-only behaviour.
func TestHostOnlyScopeUnchanged(t *testing.T) {
	sc := pathScope([]string{"*.example.com", "app.example.com"}, []string{"blog.example.com", "https://staging.example.com/", "203.0.113.0/24"}, "*.example.com")
	for raw, want := range map[string]bool{
		"https://app.example.com/admin/../x": true,
		"https://api.example.com/v1":         true,
		"https://blog.example.com/":          false,
		"https://staging.example.com/any":    false, // URL exclusion with "/" path = whole host
		"https://evil.com/":                  false,
	} {
		if got := allowed(t, sc, raw); got != want {
			t.Errorf("%s allowed=%v, want %v", raw, got, want)
		}
	}
	if !sc.Allows("app.example.com") || sc.Allows("blog.example.com") {
		t.Error("host membership changed")
	}
}

// A path-scoped exclusion no longer blacklists the whole host at the host check...
func TestPathExclusionIsNotHostExclusion(t *testing.T) {
	sc := pathScope([]string{"*.example.com"}, []string{"https://app.example.com/admin"}, "*.example.com")
	if !sc.Allows("app.example.com") {
		t.Error("a path exclusion excluded the whole host")
	}
}

// ...and GatedGet itself refuses path-excluded URLs before any network activity.
func TestGatedGetRefusesExcludedPath(t *testing.T) {
	sc := pathScope([]string{"*.example.com"}, []string{"https://app.example.com/admin"}, "*.example.com")
	r := GatedGet(context.Background(), "https://app.example.com/admin/users", sc)
	if r.Err == "" || !strings.Contains(r.Err, "out of scope") || r.Status != 0 {
		t.Fatalf("excluded path was not refused before sending: %+v", r)
	}
}
