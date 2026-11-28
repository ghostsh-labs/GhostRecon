package dedup

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
)

// Opt-in measurement of the r2 builder on real analyzer output
// (testdata/analyzer_samples.json). No model calls, no thresholds, nothing changes:
// it reports survival per field, summary-cap loss, severity/caveat contamination, and
// what candidate extraction rules would do. GHOST_ANALYZER_MEASURE=1.

// caveatTerms marks a sentence as severity or triage reasoning rather than issue
// description. Proposal input only; not used by the builder.
var caveatTerms = regexp.MustCompile(`(?i)\b(informational|informative|severity|cvss|critical|high|medium|low|caveats?|unconfirmed|not (yet )?(been )?confirmed|confirm(ed)?|unverified|re-verified|unlikely|triager?s?|triage|programs?|payouts?|bounty|out of scope|in scope|standalone|on its own)\b`)

// issueTerms marks a sentence that names a vulnerability class or mechanism.
var issueTerms = regexp.MustCompile(`(?i)\b(idor|bola|xss|cross-site|scripting|sqli|sql|injection|ssrf|csrf|cors|redirect|traversal|takeover|bypass|disclos\w*|expos\w*|leak\w*|enumerat\w*|introspection|listing|unauthenticated|authoriz\w*|authenticat\w*|access control|token|cookie|stack trace|reflected|unencoded|encoding|origin)\b`)

var reSentence = regexp.MustCompile(`[^.!?]+(?:[.!?]+|$)`)

type analyzerSampleIn struct {
	ID, Title, Rationale, Endpoint string
}

func loadAnalyzerSamples(t *testing.T) []analyzerSampleIn {
	raw, err := os.ReadFile("testdata/analyzer_samples.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct{ Samples []analyzerSampleIn }
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f.Samples
}

func sentences(s string) []string {
	var out []string
	for _, x := range reSentence.FindAllString(s, -1) {
		if strings.TrimSpace(x) != "" {
			out = append(out, strings.TrimSpace(x))
		}
	}
	return out
}

func approvedWords(s string) []string { return strings.Fields(approvedText(s, 0, 0)) }

// capWindow returns the first 40 approved words and how many came from caveat sentences.
func capWindow(rationale string) (words []string, fromCaveat int) {
	for _, s := range sentences(rationale) {
		w := approvedWordsLoose(s)
		cav := caveatTerms.MatchString(s)
		for _, x := range w {
			if len(words) == maxSummaryWords {
				return
			}
			words = append(words, x)
			if cav {
				fromCaveat++
			}
		}
	}
	return
}

// approvedWordsLoose is approvedText without the minimum or share gates, for attribution.
func approvedWordsLoose(s string) []string {
	n := normalizeSource(s)
	n = reQuoted.ReplaceAllString(n, " ")
	n = reURL.ReplaceAllString(n, " ")
	n = reEmail.ReplaceAllString(n, " ")
	var kept []string
	for _, tok := range reToken.FindAllString(n, -1) {
		if reCWE.MatchString(tok) {
			kept = append(kept, strings.Trim(tok, "([.,;:)]"))
			continue
		}
		if hasDigit(tok) {
			continue
		}
		for _, w := range reWord.FindAllString(tok, -1) {
			if isApproved(w) {
				kept = append(kept, w)
			}
		}
	}
	return kept
}

func TestAnalyzerSamplesRedactionMeasure(t *testing.T) {
	if os.Getenv("GHOST_ANALYZER_MEASURE") != "1" {
		t.Skip("set GHOST_ANALYZER_MEASURE=1")
	}
	samples := loadAnalyzerSamples(t)
	type tally struct{ intact, trimmed, missing int }
	var tt, ts, tc tally
	var sanitized []string
	dominated := []string{}
	ruleSan := map[string][]string{"A drop caveat sentences, cap 40": nil, "B start at first issue sentence, cap 40": nil}
	t.Logf("redaction %s, %d samples", RedactionVersion, len(samples))
	t.Logf("%-6s %4s %5s %5s %6s %8s | %s", "id", "rat", "appr", "kept", "caveat", "pathcomp", "summary as built (first 40 approved words)")
	for _, s := range samples {
		f, missing := Build(map[string]any{"summary": s.Title, "rationale": s.Rationale, "endpoint": s.Endpoint})
		bucket := func(src, out string, tl *tally) {
			switch {
			case out == "":
				tl.missing++
			case len(strings.Fields(out)) == sourceWordCount(src):
				tl.intact++
			default:
				tl.trimmed++
			}
		}
		bucket(s.Title, f.Title, &tt)
		bucket(s.Rationale, f.Summary, &ts)
		// Component source: the path segments of the endpoint.
		u, _ := url.Parse(s.Endpoint)
		var segs []string
		for _, x := range strings.Split(u.Path, "/") {
			if x != "" {
				segs = append(segs, x)
			}
		}
		switch {
		case f.Component == "":
			tc.missing++
		case len(strings.Fields(f.Component)) == len(segs):
			tc.intact++
		default:
			tc.trimmed++
		}
		if len(missing) > 0 {
			sanitized = append(sanitized, fmt.Sprintf("%s(%s: path %q)", s.ID, strings.Join(missing, ","), u.Path))
		}
		all := approvedWordsLoose(s.Rationale)
		win, cav := capWindow(s.Rationale)
		share := 0.0
		if len(win) > 0 {
			share = float64(cav) / float64(len(win))
		}
		if share > 0.5 {
			dominated = append(dominated, fmt.Sprintf("%s(%.0f%%)", s.ID, 100*share))
		}
		t.Logf("%-6s %4d %5d %5d %5.0f%% %8q | %s", s.ID, len(strings.Fields(s.Rationale)), len(all), len(win), 100*share, f.Component, f.Summary)

		// Candidate rules (proposal input only).
		var keep, fromIssue []string
		started := false
		for _, sen := range sentences(s.Rationale) {
			if !caveatTerms.MatchString(sen) {
				keep = append(keep, sen)
			}
			if !started && issueTerms.MatchString(sen) {
				started = true
			}
			if started {
				fromIssue = append(fromIssue, sen)
			}
		}
		a := approvedText(strings.Join(keep, " "), minSummaryWords, maxSummaryWords)
		b := approvedText(strings.Join(fromIssue, " "), minSummaryWords, maxSummaryWords)
		if a == "" {
			ruleSan["A drop caveat sentences, cap 40"] = append(ruleSan["A drop caveat sentences, cap 40"], s.ID)
		}
		if b == "" {
			ruleSan["B start at first issue sentence, cap 40"] = append(ruleSan["B start at first issue sentence, cap 40"], s.ID)
		}
		_, bcav := capWindow(strings.Join(fromIssue, " "))
		t.Logf("         rule A (%2d words): %s", len(strings.Fields(a)), a)
		t.Logf("         rule B (%2d words, %d from caveat sentences)", len(strings.Fields(b)), bcav)
	}
	n := len(samples)
	t.Logf("title:     intact %d, trimmed %d, sanitized-needed %d", tt.intact, tt.trimmed, tt.missing)
	t.Logf("summary:   intact %d, trimmed %d, sanitized-needed %d", ts.intact, ts.trimmed, ts.missing)
	t.Logf("component: intact %d, trimmed %d, sanitized-needed %d (derived from endpoint path; no operator label)", tc.intact, tc.trimmed, tc.missing)
	t.Logf("findings with any field sanitized-needed: %d/%d = %.0f%% %v", len(sanitized), n, 100*float64(len(sanitized))/float64(n), sanitized)
	t.Logf("cap window >50%% from caveat sentences: %d/%d %v", len(dominated), n, dominated)
	for k, v := range ruleSan {
		t.Logf("%s: summary sanitized-needed %d/%d %v", k, len(v), n, v)
	}
}
