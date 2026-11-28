package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
)

// Opt-in generator for ghost/dedup/testdata/analyzer_samples.json. It runs the
// production analyzer (analyzeProbes + analyzeSystem via the Claude CLI) over canned
// responses built in memory. GHOST sends no request anywhere: no fetch happens.
//
//	GHOST_ANALYZER_SAMPLES=<output path>  go test ./agent -run TestGenerateAnalyzerSamples
type cannedScenario struct {
	ID, DesignedFor, Intent, URL string
	Status                       int
	Headers                      http.Header
	Body                         string
}

func cannedScenarios() []cannedScenario {
	h := func(kv ...string) http.Header {
		x := http.Header{}
		for i := 0; i+1 < len(kv); i += 2 {
			x.Add(kv[i], kv[i+1])
		}
		return x
	}
	const base = "https://app.example.com"
	return []cannedScenario{
		{"an-01", "terse", "Check response headers for software version disclosure", base + "/", 200,
			h("Server", "Apache/2.4.29 (Ubuntu)", "X-Powered-By", "PHP/7.2.24", "Content-Type", "text/html"), "<html><body>Welcome</body></html>"},
		{"an-02", "medium", "Check whether malformed input produces verbose errors", base + "/api/orders?page=abc", 500,
			h("Content-Type", "text/plain"), "java.lang.NumberFormatException: For input string: \"abc\"\n\tat java.lang.Integer.parseInt(Integer.java:652)\n\tat com.acme.orders.OrderController.list(OrderController.java:88)\n\tat org.springframework.web.servlet.FrameworkServlet.service(FrameworkServlet.java:897)"},
		{"an-03", "detailed+redaction", "As a user of organization org_1122, check whether invoices of other organizations are readable by ID", base + "/api/v2/invoices/48213", 200,
			h("Content-Type", "application/json"), `{"invoice_id":48213,"org_id":"org_7f3a9c","org_name":"OtherCorp Ltd","billing_email":"cfo@othercorp.example","amount":"12400.00","currency":"USD","status":"paid"}`},
		{"an-04", "medium", "Check for exposed backup directories", base + "/backup/", 200,
			h("Content-Type", "text/html"), "<html><head><title>Index of /backup</title></head><body><h1>Index of /backup</h1><a href=\"db_2026-11-01.sql.gz\">db_2026-11-01.sql.gz</a> 2026-11-01 03:00 148M<br><a href=\"users_export.csv\">users_export.csv</a> 2026-10-28 11:12 2.1M</body></html>"},
		{"an-05", "redaction", "Check whether source control metadata is exposed", base + "/.git/config", 200,
			h("Content-Type", "text/plain"), "[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote \"origin\"]\n\turl = https://github.com/acme-internal/payments-service.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin"},
		{"an-06", "medium", "Check the CORS policy on the account API", base + "/api/account", 200,
			h("Access-Control-Allow-Origin", "https://evil.example", "Access-Control-Allow-Credentials", "true", "Vary", "Origin", "Content-Type", "application/json"), `{"user_id":4412,"email":"alice@example.com","plan":"pro"}`},
		{"an-07", "terse", "Check session cookie flags", base + "/login", 200,
			h("Set-Cookie", "session=eyJhbGciOiJIUzI1NiJ9.eyJ1aWQiOjQ0MTJ9.c2lnbmF0dXJl; Path=/", "Content-Type", "text/html"), "<html><form action=\"/login\" method=\"post\"></form></html>"},
		{"an-08", "redaction", "Check the OAuth callback for token leakage", base + "/oauth/start?provider=google", 302,
			h("Location", "https://app.example.com/callback?access_token=ya29.a0AfH6SMBexampletoken123&state=xyz789"), ""},
		{"an-09", "medium", "Check the login next parameter for open redirect", base + "/login?next=https://evil.example/", 302,
			h("Location", "https://evil.example/"), ""},
		{"an-10", "detailed", "Check whether the search query is reflected unencoded", base + "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", 200,
			h("Content-Type", "text/html; charset=utf-8"), "<html><body><h2>Results for <script>alert(1)</script></h2><p>No products matched your search.</p></body></html>"},
		{"an-11", "redaction", "Check the report filter for SQL errors", base + "/reports?from=2026-01-01'", 500,
			h("Content-Type", "text/html"), "<b>Database error:</b> You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near ''2026-01-01''' AND org_id=1122' at line 1"},
		{"an-12", "medium", "Check whether GraphQL introspection is enabled", base + "/graphql?query=%7B__schema%7Btypes%7Bname%7D%7D%7D", 200,
			h("Content-Type", "application/json"), `{"data":{"__schema":{"types":[{"name":"Query"},{"name":"AdminUser"},{"name":"ImpersonationToken"},{"name":"BillingOverride"}]}}}`},
		{"an-13", "medium", "Check for exposed API documentation", base + "/swagger/v1/swagger.json", 200,
			h("Content-Type", "application/json"), `{"openapi":"3.0.1","paths":{"/internal/admin/impersonate":{"post":{"summary":"Impersonate any user"}},"/internal/billing/refund":{"post":{"summary":"Issue refund without approval"}}}}`},
		{"an-14", "detailed+redaction", "Check management endpoints for configuration exposure", base + "/actuator/env", 200,
			h("Content-Type", "application/json"), `{"activeProfiles":["prod"],"propertySources":[{"name":"systemEnvironment","properties":{"AWS_ACCESS_KEY_ID":{"value":"AKIAIOSFODNN7EXAMPLE"},"SPRING_DATASOURCE_URL":{"value":"jdbc:postgresql://10.12.4.20:5432/payments"},"SPRING_DATASOURCE_PASSWORD":{"value":"******"}}}]}`},
		{"an-15", "detailed+redaction", "As a regular user, check whether the user listing exposes other users' personal data", base + "/api/users?limit=3", 200,
			h("Content-Type", "application/json"), `{"users":[{"id":101,"name":"Dana Whitfield","email":"dana.w@example.com","phone":"+1-555-0142"},{"id":102,"name":"Luis Ortega","email":"lortega@example.com","phone":"+1-555-0177"},{"id":103,"name":"Priya Natarajan","email":"priya.n@example.com","phone":"+1-555-0190"}]}`},
		{"an-16", "terse", "Check error pages for internal network details", base + "/api/health/deep", 503,
			h("Content-Type", "text/plain"), "upstream connect error or disconnect/reset before headers. reset reason: connection failure, transport failure reason: delayed connect error: 111 (upstream 10.12.4.77:8080)"},
		{"an-17", "redaction", "Check the password reset request response", base + "/api/password/reset?email=test%40example.com", 200,
			h("Content-Type", "application/json"), `{"status":"sent","debug_reset_token":"9f2c1e7a4b8d4e21a0c3f5e6d7b8a9c0","expires_in":3600}`},
		{"an-18", "medium", "Check whether the admin dashboard requires authentication", base + "/admin", 200,
			h("Content-Type", "text/html"), "<html><head><title>Admin Dashboard</title></head><body><h1>Welcome, administrator</h1><a href=\"/admin/users\">Manage users</a> <a href=\"/admin/billing\">Billing overrides</a></body></html>"},
		{"an-19", "generic", "Check robots.txt for sensitive paths", base + "/robots.txt", 200,
			h("Content-Type", "text/plain"), "User-agent: *\nDisallow: /admin-old/\nDisallow: /staging/\nDisallow: /api/internal/"},
		{"an-20", "redaction", "Check the export storage location for public listing", base + "/exports/", 200,
			h("Content-Type", "application/xml"), `<?xml version="1.0"?><ListBucketResult><Name>acme-prod-exports</Name><Contents><Key>exports/customer_4412_2026-11.csv</Key><Size>88213</Size></Contents><Contents><Key>exports/customer_4413_2026-11.csv</Key><Size>90114</Size></Contents></ListBucketResult>`},
	}
}

type analyzerSample struct {
	ID                string `json:"id"`
	DesignedFor       string `json:"designed_for"`
	Quality           string `json:"quality"`
	Intent            string `json:"intent"`
	Endpoint          string `json:"endpoint"`
	FindingsReturned  int    `json:"findings_returned"`
	FactsReturned     int    `json:"facts_returned"`
	Title             string `json:"title,omitempty"`
	Severity          string `json:"severity,omitempty"`
	Rationale         string `json:"rationale,omitempty"`
	RationaleWords    int    `json:"rationale_words"`
	FirstFactIfNoFind string `json:"first_fact_if_no_finding,omitempty"`
	Error             string `json:"error,omitempty"`
}

func qualityOf(words int) string {
	switch {
	case words == 0:
		return "none"
	case words < 10:
		return "terse"
	case words <= 30:
		return "medium"
	default:
		return "detailed"
	}
}

func TestGenerateAnalyzerSamples(t *testing.T) {
	out := os.Getenv("GHOST_ANALYZER_SAMPLES")
	if out == "" {
		t.Skip("set GHOST_ANALYZER_SAMPLES=<output path> to run the production analyzer over canned responses")
	}
	const goal = "Find reproducible web vulnerabilities (broken access control / IDOR, injection, authentication and business-logic flaws) in the authorized scope of the fixture bug bounty program, primary target app.example.com, and report each finding with reproducible evidence."
	scen := cannedScenarios()
	samples := make([]analyzerSample, len(scen))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for i, sc := range scen {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			s := analyzerSample{ID: sc.ID, DesignedFor: sc.DesignedFor, Intent: sc.Intent, Endpoint: sc.URL}
			res := []FetchResult{{URL: sc.URL, Status: sc.Status, Headers: sc.Headers, Body: sc.Body}}
			a, err := analyzeProbes(context.Background(), Claude, sc.Intent, goal, res)
			if err != nil {
				s.Error = err.Error()
			}
			s.FindingsReturned, s.FactsReturned = len(a.Findings), len(a.Facts)
			if len(a.Findings) > 0 {
				f := a.Findings[0]
				s.Title, s.Severity, s.Rationale = strings.TrimSpace(f.Title), f.Severity, strings.TrimSpace(f.Rationale)
			} else if len(a.Facts) > 0 {
				s.FirstFactIfNoFind = a.Facts[0].Summary
			}
			s.RationaleWords = len(strings.Fields(s.Rationale))
			s.Quality = qualityOf(s.RationaleWords)
			samples[i] = s
		}()
	}
	wg.Wait()
	doc := map[string]any{
		"purpose":   "Rationales written by the production analyzer (analyzeSystem via the Claude CLI) over canned HTTP responses. No target was contacted. quality is measured from rationale length: terse <10 words, medium 10-30, detailed >30. designed_for is what the canned response was written to provoke.",
		"generator": "go test ./agent -run TestGenerateAnalyzerSamples (GHOST_ANALYZER_SAMPLES=<path>)",
		"samples":   samples,
	}
	b, _ := json.MarshalIndent(doc, "", "  ")
	if err := os.WriteFile(out, append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, s := range samples {
		t.Logf("%s designed=%s quality=%s findings=%d err=%q title=%q", s.ID, s.DesignedFor, s.Quality, s.FindingsReturned, s.Error, s.Title)
	}
}
