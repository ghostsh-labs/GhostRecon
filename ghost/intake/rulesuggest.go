package intake

import (
	"regexp"
	"strings"
)

// SuggestedRule is one rule a policy's own wording triggered, kept alongside the
// phrase that matched so the operator can see why it was proposed, not just trust it.
type SuggestedRule struct {
	Rule   string // ready to go straight into Program.Rules, e.g. "deny: ..."
	Reason string // the phrase in the policy that triggered it
}

// ruleTriggers maps a policy phrase (regex, case-insensitive) to the canonical
// operation constraint it implies. This is intentionally a small, fixed, auditable
// table — not an LLM guess at what a legal document means — so every suggestion traces
// to an exact match in the operator's own policy text. It is deliberately
// conservative in one direction only: a false positive adds a harmless extra "deny"
// (the planner/worker already default to deny on anything unclear); it never removes
// or loosens anything, and it never runs automatically — SuggestRules returns
// suggestions for the operator's form, and only what the operator keeps in the Rules
// field ever becomes a task_constraints row.
var ruleTriggers = []struct {
	pattern *regexp.Regexp
	rule    string
}{
	{regexp.MustCompile(`(?i)social engineering|phishing|pretext`),
		"deny: no social engineering, phishing, pretexting, or impersonation of staff, customers, or partners"},
	{regexp.MustCompile(`(?i)avoid automated scanning|automated scanning tools that generate large volumes|minimi[sz]e intrusiveness`),
		"deny: no high-volume automated scanning; minimal GET-only probing, proof-of-concept over exploitation"},
	{regexp.MustCompile(`(?i)exfiltrate personal data|access,? copy,? alter.{0,20}personal data|data minimi[sz]ation`),
		"deny: do not access, copy, alter, or exfiltrate personal data (PII/SPI) belonging to other users; stop and report immediately if encountered"},
	{regexp.MustCompile(`(?i)interfere with systems|modify(?:ing)? access rights|install(?:ing)? malware|manipulate system config`),
		"deny: do not modify system configuration, accounts, or access rights, or install anything on target systems"},
	{regexp.MustCompile(`(?i)alter,? delete,? (?:or )?destroy|corrupt(?:ing)? (?:gcash|customer|production)? ?data`),
		"deny: do not modify, delete, destroy, or corrupt any data"},
	{regexp.MustCompile(`(?i)service disruption|degrade.{0,20}availability|denial of service`),
		"deny: no denial-of-service, load testing, or any action that degrades availability or performance"},
	{regexp.MustCompile(`(?i)accounts and funds that you own|transact using another customer|alter production balances`),
		"deny: test financial/transaction logic only with your own account and funds; never act as another customer or alter production balances beyond the minimum needed to demonstrate a finding"},
	{regexp.MustCompile(`(?i)weaponi[sz]e|resell|extortion|demand compensation`),
		"deny: do not weaponize, resell, or seek compensation for a vulnerability outside the program's own process"},
	{regexp.MustCompile(`(?i)do not (?:publicly )?disclos|strict confidentiality`),
		"deny: do not publicly disclose or discuss any finding until the program confirms remediation and gives written permission"},
	{regexp.MustCompile(`(?i)read[- ]only|passive recon|no (?:state[- ]changing|destructive) (?:requests|testing)`),
		"allow: passive, read-only (GET) testing only"},
}

// SuggestRules scans a program's own policy text for the phrases above and returns
// the matching canonical rules, each paired with the exact text that triggered it, in
// table order with no duplicates. Pure text matching: no network, no LLM, no DB.
func SuggestRules(policyText string) []SuggestedRule {
	var out []SuggestedRule
	seen := map[string]bool{}
	for _, t := range ruleTriggers {
		loc := t.pattern.FindStringIndex(policyText)
		if loc == nil || seen[t.rule] {
			continue
		}
		seen[t.rule] = true
		out = append(out, SuggestedRule{Rule: t.rule, Reason: strings.TrimSpace(policyText[loc[0]:loc[1]])})
	}
	return out
}
