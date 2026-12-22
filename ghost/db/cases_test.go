package db

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestCaseMigrationAndCrossCaseQuery(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "index.sqlite")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	index := Index{
		Cases: []Case{{Slug: "campaign", CaseType: "cti-campaign", Title: "Campaign"},
			{Slug: "client", CaseType: "client-surface", Title: "Client"}},
		Indicators: []Indicator{
			{CaseSlug: "campaign", Type: "domain", Value: "CDN.Example.test.", Evidence: a, Artifact: a},
			{CaseSlug: "client", Type: "domain", Value: "cdn.example.test", Evidence: b, Artifact: b},
			{CaseSlug: "client", Type: "domain", Value: "cdn.example.test", Evidence: b, Artifact: a},
			{CaseSlug: "campaign", Type: "repository", Value: "github:owner/ghp_123456789012345678", Evidence: a, Artifact: a},
			{CaseSlug: "client", Type: "repository", Value: "github:owner/ghp_123456789012345678", Evidence: b, Artifact: b},
		},
	}
	if err := store.Replace(ctx, index); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var version int
	if err := store.conn.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != 1 {
		t.Fatalf("migration version %d: %v", version, err)
	}
	overlaps, err := store.Overlaps(ctx, "client")
	if err != nil || len(overlaps) != 1 {
		t.Fatalf("unexpected overlaps %+v: %v", overlaps, err)
	}
	alert := overlaps[0]
	if alert.Type != "domain" || alert.Value != "cdn.example.test" || alert.LeftEvidence != a ||
		alert.RightEvidence != b || alert.RightArtifact != a || len(alert.ID) != 64 {
		t.Fatalf("unexpected alert %+v", alert)
	}
}

func TestNormalizeIndicators(t *testing.T) {
	for _, c := range []struct{ kind, input, want string }{
		{"domain", "CDN.Example.test.", "cdn.example.test"}, {"ip", "::ffff:1.1.1.1", "1.1.1.1"},
		{"cidr", "1.1.1.9/24", "1.1.1.0/24"}, {"asn", "AS00042", "AS42"},
		{"repository", "github:OWNER/Repo", "github:owner/repo"},
		{"favicon_mmh3", "-00042", "-42"},
		{"tenant_id", "11111111-2222-4333-8444-ABCDEF012345", "11111111-2222-4333-8444-abcdef012345"},
		{"tls_spki_sha256", strings.Repeat("A", 64), strings.Repeat("a", 64)},
	} {
		if result, ok := Normalize(c.kind, c.input); !ok || result != c.want {
			t.Errorf("%s %s = %s (%v), wanted %s", c.kind, c.input, result, ok, c.want)
		}
	}
}
