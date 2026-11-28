package intake

import (
	"strings"
	"testing"
)

// gcashCSV is the real GCash VDP scope export (verified against the live HackerOne
// page on 2026-11-23), used as the fixture because it exercises every shape this
// parser has to handle: wildcard domains, bare domains, and app-store listings.
const gcashCSV = `identifier,asset_type,instruction,eligible_for_bounty,eligible_for_submission,availability_requirement,confidentiality_requirement,integrity_requirement,max_severity,system_tags,created_at,updated_at
GCash,GOOGLE_PLAY_APP_ID,Play Store ID: com.globe.gcash.android,false,true,high,high,high,critical,,2026-09-04 07:45:42 UTC,2026-09-11 06:16:10 UTC
GCash,APPLE_STORE_APP_ID,App Store ID: id520020791,false,true,high,high,high,critical,,2026-09-04 07:49:53 UTC,2026-09-11 06:15:12 UTC
GCash PocketPay,GOOGLE_PLAY_APP_ID,Play Store ID: com.gcash.business.pocketpay,false,true,high,high,high,critical,,2026-09-04 07:52:36 UTC,2026-09-11 06:16:42 UTC
GCash Pera Outlet Plus,GOOGLE_PLAY_APP_ID,Play Store ID: com.vj.gcashperaoutlet,false,true,high,high,high,critical,,2026-09-04 07:53:23 UTC,2026-09-11 06:17:35 UTC
gcash.com,URL,Wildcard domain. All subdomains of gcash.com (*.gcash.com) are in scope.,false,true,high,high,high,critical,,2026-09-08 07:55:19 UTC,2026-09-10 09:48:12 UTC
mynt.xyz,URL,Wildcard domain. All subdomains of mynt.xyz (*.mynt.xyz) are in scope.,false,true,high,high,high,critical,,2026-09-08 07:55:19 UTC,2026-09-10 09:47:51 UTC
fuselending.com,URL,"Public-facing website of FUSE Financing, Inc., Mynt's financing subsidiary, covering its digital lending and credit-related products and customer-facing web functionality. This scope covers the web application hosted at fuselending.com.
",false,true,high,high,high,high,,2026-09-10 05:46:53 UTC,2026-09-11 06:32:56 UTC
mynt.com.ph,URL,"Corporate website of Mynt, the parent company of GCash and operator of a broader fintech ecosystem. This scope covers the web application hosted at mynt.com.ph.",false,true,high,high,high,high,,2026-09-10 05:47:21 UTC,2026-09-11 06:32:49 UTC
`

func TestParseScopeCSVGCashFixture(t *testing.T) {
	got, err := ParseScopeCSV(strings.NewReader(gcashCSV))
	if err != nil {
		t.Fatalf("ParseScopeCSV: %v", err)
	}
	wantIn := []string{"*.gcash.com", "*.mynt.xyz", "fuselending.com", "mynt.com.ph"}
	if len(got.InScope) != len(wantIn) {
		t.Fatalf("in_scope = %v, want %v", got.InScope, wantIn)
	}
	for i, w := range wantIn {
		if got.InScope[i] != w {
			t.Errorf("in_scope[%d] = %q, want %q", i, got.InScope[i], w)
		}
	}
	// Bare-domain rows (no "wildcard" in their own instruction) must NOT be widened to
	// a wildcard — that would test subdomains the program never declared in scope.
	for _, bad := range []string{"*.fuselending.com", "*.mynt.com.ph"} {
		for _, v := range got.InScope {
			if v == bad {
				t.Errorf("scope was widened to %q, which the policy never declared", bad)
			}
		}
	}
	if len(got.Unsupported) != 4 {
		t.Fatalf("unsupported = %d, want 4 (the app-store listings), got %+v", len(got.Unsupported), got.Unsupported)
	}
	for _, u := range got.Unsupported {
		if u.AssetType != "GOOGLE_PLAY_APP_ID" && u.AssetType != "APPLE_STORE_APP_ID" {
			t.Errorf("unexpected unsupported asset type %q", u.AssetType)
		}
		if u.Reason == "" {
			t.Error("unsupported asset missing a reason")
		}
	}
	if got.Skipped != 0 {
		t.Errorf("skipped = %d, want 0", got.Skipped)
	}
}

func TestParseScopeCSVHonorsEligibility(t *testing.T) {
	csv := "identifier,asset_type,instruction,eligible_for_submission\n" +
		"inscope.example.com,URL,,true\n" +
		"notinscope.example.com,URL,,false\n"
	got, err := ParseScopeCSV(strings.NewReader(csv))
	if err != nil {
		t.Fatal(err)
	}
	if len(got.InScope) != 1 || got.InScope[0] != "inscope.example.com" {
		t.Errorf("in_scope = %v, want only inscope.example.com", got.InScope)
	}
	if got.Skipped != 1 {
		t.Errorf("skipped = %d, want 1", got.Skipped)
	}
}

func TestParseScopeCSVDedupesAndHandlesCIDR(t *testing.T) {
	csv := "identifier,asset_type,instruction\n" +
		"*.dup.example.com,WILDCARD,\n" +
		"dup.example.com,DOMAIN,This is a wildcard: all subdomains included\n" + // same effective pattern
		"203.0.113.0/24,CIDR,\n" +
		"198.51.100.7,IP_ADDRESS,\n"
	got, err := ParseScopeCSV(strings.NewReader(csv))
	if err != nil {
		t.Fatal(err)
	}
	if len(got.InScope) != 3 {
		t.Fatalf("in_scope = %v, want 3 entries (dup collapsed)", got.InScope)
	}
	joined := strings.Join(got.InScope, ",")
	for _, want := range []string{"*.dup.example.com", "203.0.113.0/24", "198.51.100.7"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in %v", want, got.InScope)
		}
	}
}

func TestParseScopeCSVRejectsMissingColumns(t *testing.T) {
	if _, err := ParseScopeCSV(strings.NewReader("foo,bar\n1,2\n")); err == nil {
		t.Error("expected an error for a CSV missing identifier/asset_type columns")
	}
}

func TestSuggestRulesOnGCashPolicy(t *testing.T) {
	policy := `Avoid automated scanning tools that generate large volumes of traffic.
Do not intentionally access, copy, alter, or exfiltrate personal data.
Testing must be performed only using accounts and funds that you own or are explicitly authorized to use.
Do not attempt phishing, pretexting, impersonation, or other social engineering attacks.
Do not manipulate system configurations, accounts, or services.
Do not intentionally modify, delete, destroy, or corrupt data.
Do not attempt to profit from, demand compensation for (extortion), weaponize, resell vulnerabilities.
Do not disclose or publicly discuss any vulnerabilities until GCash confirms they are remediated.`
	got := SuggestRules(policy)
	if len(got) < 7 {
		t.Fatalf("expected at least 7 rule suggestions from the GCash policy text, got %d: %+v", len(got), got)
	}
	for _, s := range got {
		if s.Reason == "" {
			t.Errorf("suggestion %q has no traced reason", s.Rule)
		}
		if !strings.Contains(strings.ToLower(policy), strings.ToLower(s.Reason)) {
			t.Errorf("suggestion reason %q does not actually appear in the policy text", s.Reason)
		}
	}
}

func TestSuggestRulesEmptyOnUnrelatedText(t *testing.T) {
	if got := SuggestRules("Thank you for your interest in our product. Have a nice day."); len(got) != 0 {
		t.Errorf("expected no suggestions, got %+v", got)
	}
}

func TestSuggestRulesNeverRemovesDuplicates(t *testing.T) {
	policy := "Avoid automated scanning. Also, please avoid automated scanning tools that generate large volumes of traffic again."
	got := SuggestRules(policy)
	seen := map[string]int{}
	for _, s := range got {
		seen[s.Rule]++
	}
	for rule, n := range seen {
		if n > 1 {
			t.Errorf("rule %q suggested %d times, want at most once", rule, n)
		}
	}
}
