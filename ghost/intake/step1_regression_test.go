package intake

import (
	"context"
	"strings"
	"testing"
)

// Code-review finding: with no goal, a wildcard-only program whose apex is excluded
// gets a default goal naming the excluded apex. The rejection itself is correct (no
// concrete, non-excluded host can be derived), but the error blamed a "primary target"
// the operator never wrote. The operator must be told to name a specific host.
func TestDefaultGoalExcludedApexExplainsWhatToDo(t *testing.T) {
	p := Program{Name: "apex-excluded", InScope: []string{"*.example.com"}, OutScope: []string{"example.com"}}
	_, err := CreateTask(context.Background(), nil, p)
	if err == nil {
		t.Fatal("expected rejection: no concrete non-excluded host can be derived without a goal")
	}
	msg := err.Error()
	if !strings.Contains(msg, "no goal was given") || !strings.Contains(msg, "name a specific in-scope host") {
		t.Fatalf("rejection does not explain that GHOST derived the target or what to do: %q", msg)
	}
}

// Variant where the old rejection was simply wrong: a later in-scope entry yields a
// usable, non-excluded default target, but only the first entry was considered.
func TestDefaultGoalSkipsExcludedCandidates(t *testing.T) {
	ctx := context.Background()
	d := testDB(t)
	defer d.Close()
	p := Program{Name: "apex-fallback-" + randSuffix(),
		InScope: []string{"*.example.com", "*.example.org"}, OutScope: []string{"example.com"}}
	res, err := CreateTask(ctx, d, p)
	if err != nil {
		t.Fatalf("intake wrongly rejected: a later in-scope entry gives a usable default target: %v", err)
	}
	defer d.DeleteCompany(ctx, res.CompanyID)
	if res.MatchedHost != "example.org" {
		t.Fatalf("default target = %q, want example.org", res.MatchedHost)
	}
}

// Code-review finding: a hostname that embeds an IPv4 address was classified as an IP
// task target, which the fetch gate can never match.
func TestScopeKindsDoNotTreatEmbeddedIPv4AsIP(t *testing.T) {
	for host, want := range map[string]string{
		"10.20.30.40.nip.io": "subdomain",
		"10.20.30.40":        "ip",
		"example.com":        "root_domain",
		"api.example.com":    "subdomain",
	} {
		if got := taskScopeKind(host); got != want {
			t.Errorf("taskScopeKind(%q) = %q, want %q", host, got, want)
		}
	}
	for value, want := range map[string]string{
		"10.20.30.40.nip.io": "domain",
		"*.nip.io":           "wildcard",
		"10.20.30.40":        "ip",
		"10.20.30.40:8443":   "ip",
		"10.20.30.0/24":      "cidr",
		"https://a.example/": "url",
	} {
		if got := scopeKind(value); got != want {
			t.Errorf("scopeKind(%q) = %q, want %q", value, got, want)
		}
	}
}

// Same shape on the goal path: a goal that names an excluded host before an allowed
// one was rejected, because only the first in-scope host was considered.
func TestGoalSkipsExcludedHostBeforeAllowedOne(t *testing.T) {
	ctx := context.Background()
	d := testDB(t)
	defer d.Close()
	p := Program{Name: "goal-excluded-first-" + randSuffix(),
		InScope: []string{"*.example.com"}, OutScope: []string{"blog.example.com"},
		Goal: "Compare blog.example.com with app.example.com for IDOR between two accounts and record reproducible evidence."}
	res, err := CreateTask(ctx, d, p)
	if err != nil {
		t.Fatalf("intake wrongly rejected: the goal also names an allowed host: %v", err)
	}
	defer d.DeleteCompany(ctx, res.CompanyID)
	if res.MatchedHost != "app.example.com" {
		t.Fatalf("matched host = %q, want app.example.com", res.MatchedHost)
	}
	// Still rejected when every in-scope host the goal names is excluded.
	only := Program{Name: "goal-excluded-only", InScope: []string{"*.example.com"}, OutScope: []string{"blog.example.com"},
		Goal: "Test blog.example.com for stored XSS in the comment form and record reproducible evidence for the operator."}
	if _, err := CreateTask(ctx, nil, only); err == nil || !strings.Contains(err.Error(), "explicitly excluded") {
		t.Fatalf("goal naming only an excluded host: got %v", err)
	}
}
