// Package dedup builds redacted fingerprints of findings and compares them within a
// verified program. Phase B is observation only: results are recorded, and nothing
// here changes acceptance or export.
package dedup

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"regexp"
	"strings"
)

// RedactionVersion identifies the construction rule below together with the
// vocabulary. Bump it whenever either changes, so comparisons built under the old
// rule are never reused. r2: expanded vocabulary, possessives folded, CWE ids kept.
const RedactionVersion = "r2"

// TaskPrefix is the nomic-embed-text task instruction. It is part of the hashed input.
const TaskPrefix = "clustering: "

// Field names, also the values recorded in finding_check_queue.missing_fields.
const (
	FieldTitle     = "title"
	FieldSummary   = "summary"
	FieldComponent = "component"
)

// Payload keys the builder reads. Operator-supplied sanitized values (B2 will add the
// form) take precedence; they pass through the same vocabulary filter.
// Everything else in the payload (receipt, excerpt, evidence, headers, cookies,
// response bodies, verified/review notes, severity) is never read.
const (
	keyTitleOverride     = "dedup_title"
	keySummaryOverride   = "dedup_summary"
	keyComponentOverride = "dedup_component"
	keyTitle             = "summary"   // the writer stores the finding title here
	keyRationale         = "rationale" // source for the issue summary
	keyEndpoint          = "endpoint"  // only vocabulary path words are used
)

// Minimum approved words per field, and the share of a source's words that must be
// approved. Below either, the source is mostly unapproved content and the field is
// reported as needing a sanitized description instead of being embedded half-empty.
const (
	minTitleWords     = 2
	minSummaryWords   = 3
	minComponentWords = 1
	minApprovedShare  = 0.5
	maxSummaryWords   = 40
)

var (
	reQuoted = regexp.MustCompile("\"[^\"]*\"|'[^']{2,}'|`[^`]*`|“[^”]*”|‘[^’]*’")
	reURL    = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://\S+`)
	reEmail  = regexp.MustCompile(`\S+@\S+`)
	reWord   = regexp.MustCompile(`[a-z]+`)
	reToken  = regexp.MustCompile(`\S+`)
	// A CWE identifier is a public taxonomy reference, kept whole as "cwe-639".
	reCWE = regexp.MustCompile(`^[(\[]*cwe-[0-9]{1,4}[.,;:)\]]*$`)
	// Possessives fold to their noun: "organization's" -> "organization".
	rePossessive = regexp.MustCompile(`([a-z])['’]s\b|([a-z]s)['’](\s|$)`)
)

// normalizeSource lower-cases and folds possessives before any filtering.
func normalizeSource(src string) string {
	return rePossessive.ReplaceAllString(strings.ToLower(src), "$1$2$3")
}

// Fields is the redacted description that is embedded.
type Fields struct {
	Title, Summary, Component string
}

// Text is the exact string sent to the model: task prefix, then the three labeled
// fields in fixed order.
func (f Fields) Text() string {
	return TaskPrefix + "title: " + f.Title + "\nsummary: " + f.Summary + "\ncomponent: " + f.Component
}

// InputDigest is the lowercase hex SHA-256 of Text().
func (f Fields) InputDigest() string {
	sum := sha256.Sum256([]byte(f.Text()))
	return hex.EncodeToString(sum[:])
}

// Build constructs the redacted fields from a finding payload. missing lists the
// fields that could not be described in approved terms; when it is non-empty the
// finding must not be embedded ("Sanitized description needed").
func Build(payload map[string]any) (f Fields, missing []string) {
	str := func(k string) string { s, _ := payload[k].(string); return s }

	title := first(str(keyTitleOverride), str(keyTitle))
	f.Title = approvedText(title, minTitleWords, 0)

	summary := first(str(keySummaryOverride), str(keyRationale))
	f.Summary = approvedText(summary, minSummaryWords, maxSummaryWords)

	if c := str(keyComponentOverride); strings.TrimSpace(c) != "" {
		f.Component = approvedText(c, minComponentWords, 0)
	} else {
		f.Component = componentFromEndpoint(str(keyEndpoint))
	}

	if f.Title == "" {
		missing = append(missing, FieldTitle)
	}
	if f.Summary == "" {
		missing = append(missing, FieldSummary)
	}
	if f.Component == "" {
		missing = append(missing, FieldComponent)
	}
	return f, missing
}

func first(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// approvedText keeps only approved vocabulary words, in order. Quoted spans, URLs and
// email addresses are removed whole first, so their parts cannot survive as words.
// It returns "" when too few words survive or most of the source was unapproved.
func approvedText(src string, minWords, maxWords int) string {
	s := normalizeSource(src)
	s = reQuoted.ReplaceAllString(s, " ")
	s = reURL.ReplaceAllString(s, " ")
	s = reEmail.ReplaceAllString(s, " ")

	total := 0
	var kept []string
	for _, tok := range reToken.FindAllString(s, -1) {
		if reCWE.MatchString(tok) {
			total++
			kept = append(kept, strings.Trim(tok, "([.,;:)]"))
			continue
		}
		words := reWord.FindAllString(tok, -1)
		if hasDigit(tok) {
			total++ // numbers, ids and hashes are dropped whole and count as unapproved
			continue
		}
		if len(words) == 0 {
			continue // punctuation such as "/" or "-" is not a word
		}
		for _, w := range words {
			total++
			if isApproved(w) {
				kept = append(kept, w)
			}
		}
	}
	if len(kept) < minWords || total == 0 || float64(len(kept))/float64(total) < minApprovedShare {
		return ""
	}
	if maxWords > 0 && len(kept) > maxWords {
		kept = kept[:maxWords]
	}
	return strings.Join(kept, " ")
}

func hasDigit(s string) bool { return strings.ContainsAny(s, "0123456789") }

// componentFromEndpoint keeps only path segments that are entirely one approved
// word ("/api/v2/invoices/123/download" -> "api invoices download"). The host,
// query string, fragment and every free-form, numeric or mixed segment are dropped.
func componentFromEndpoint(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Path == "" {
		return ""
	}
	var kept []string
	for _, seg := range strings.Split(u.Path, "/") {
		seg = strings.ToLower(seg)
		if seg != "" && reWord.FindString(seg) == seg && isApproved(seg) {
			kept = append(kept, seg)
		}
	}
	if len(kept) < minComponentWords {
		return ""
	}
	return strings.Join(kept, " ")
}
