package intake

import (
	"encoding/csv"
	"fmt"
	"io"
	"strings"
)

// ParsedScope is what ParseScopeCSV extracted from a HackerOne (or similar) scope
// export. It never guesses: an asset type it cannot test over HTTP is returned
// separately, never folded into the testable scope, so the operator sees exactly
// what was kept and what was set aside.
type ParsedScope struct {
	// InScope is ready to pass as Program.InScope: one HTTP(S)-testable host/wildcard/
	// CIDR/IP pattern per in-scope row.
	InScope []string
	// Unsupported lists in-scope assets GHOST has no way to test yet (mobile app store
	// listings, hardware, source code, ...), each with why, so nothing is silently
	// dropped from the operator's view of the program's full authorized scope.
	Unsupported []UnsupportedAsset
	// Skipped counts rows that were explicitly marked not eligible for submission
	// (i.e. not actually in scope despite being listed).
	Skipped int
}

// UnsupportedAsset is one scope-CSV row kept out of InScope because its type isn't
// something a GET-based HTTP worker can exercise.
type UnsupportedAsset struct {
	Identifier string
	AssetType  string
	Reason     string
}

// webAssetTypes are HackerOne scope "asset_type" values that correspond to something
// reachable over HTTP(S). Case varies by export; compared upper-cased.
var webAssetTypes = map[string]bool{
	"URL": true, "WILDCARD": true, "DOMAIN": true, "CIDR": true, "IP_ADDRESS": true,
}

// ParseScopeCSV reads a HackerOne-style scope export: a header row, then one row per
// asset with at least identifier, asset_type, instruction and eligible_for_submission
// columns (column order and extra columns don't matter; missing optional columns are
// tolerated). It is pure parsing — no network, no DB.
func ParseScopeCSV(r io.Reader) (ParsedScope, error) {
	var out ParsedScope
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1 // tolerate ragged rows rather than failing the whole import
	header, err := cr.Read()
	if err != nil {
		return out, fmt.Errorf("read header: %w", err)
	}
	col := map[string]int{}
	for i, h := range header {
		col[strings.ToLower(strings.TrimSpace(h))] = i
	}
	get := func(row []string, name string) string {
		i, ok := col[name]
		if !ok || i >= len(row) {
			return ""
		}
		return strings.TrimSpace(row[i])
	}
	need := []string{"identifier", "asset_type"}
	for _, c := range need {
		if _, ok := col[c]; !ok {
			return out, fmt.Errorf("scope CSV missing required column %q", c)
		}
	}

	seen := map[string]bool{}
	rowNum := 1
	for {
		row, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return out, fmt.Errorf("row %d: %w", rowNum, err)
		}
		rowNum++
		id := get(row, "identifier")
		atype := strings.ToUpper(get(row, "asset_type"))
		if id == "" || atype == "" {
			continue
		}
		if e := get(row, "eligible_for_submission"); e != "" && strings.EqualFold(e, "false") {
			out.Skipped++
			continue
		}
		if !webAssetTypes[atype] {
			out.Unsupported = append(out.Unsupported, UnsupportedAsset{
				Identifier: id, AssetType: atype,
				Reason: "GHOST has no tester for asset type " + atype + " yet (web HTTP only)",
			})
			continue
		}
		pattern := webScopePattern(id, atype, get(row, "instruction"))
		key := strings.ToLower(pattern)
		if seen[key] {
			continue
		}
		seen[key] = true
		out.InScope = append(out.InScope, pattern)
	}
	return out, nil
}

// webScopePattern derives the HostInScope pattern for one web-testable row. A row
// whose own instruction text says "wildcard" gets "*.<host>" (which also matches the
// bare host itself — see goalgate.go domainMatches); anything else is kept exactly as
// the program wrote it, so scope is never widened beyond what was actually declared.
func webScopePattern(identifier, assetType, instruction string) string {
	host := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(identifier), "*."), "https://")
	host = strings.TrimPrefix(host, "http://")
	if assetType == "CIDR" || assetType == "IP_ADDRESS" {
		return strings.TrimSpace(identifier) // never host-ify an IP/CIDR literal
	}
	if strings.HasPrefix(strings.TrimSpace(identifier), "*.") ||
		strings.Contains(strings.ToLower(instruction), "wildcard") {
		return "*." + strings.TrimSuffix(host, "/")
	}
	return strings.TrimSuffix(host, "/")
}
