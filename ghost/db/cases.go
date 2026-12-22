package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	_ "modernc.org/sqlite"
)

//go:embed migrations/001_cases.sql
var migration string

type Store struct {
	conn *sql.DB
}

type Case struct {
	Slug        string   `json:"slug"`
	CaseType    string   `json:"case_type"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Tags        []string `json:"tags"`
	CreatedAt   string   `json:"created_at"`
	UpdatedAt   string   `json:"updated_at"`
}

type Indicator struct {
	CaseSlug string `json:"case_slug"`
	Type     string `json:"indicator_type"`
	Value    string `json:"indicator_value"`
	Evidence string `json:"evidence_sha256"`
	Artifact string `json:"artifact_id"`
}

type Index struct {
	Cases      []Case      `json:"cases"`
	Indicators []Indicator `json:"indicators"`
}

type Overlap struct {
	ID            string `json:"id"`
	Type          string `json:"indicator_type"`
	Value         string `json:"indicator_value"`
	LeftCase      string `json:"left_case"`
	RightCase     string `json:"right_case"`
	LeftEvidence  string `json:"left_evidence_sha256"`
	RightEvidence string `json:"right_evidence_sha256"`
	LeftArtifact  string `json:"left_artifact"`
	RightArtifact string `json:"right_artifact"`
}

var (
	slugPattern   = regexp.MustCompile("^[a-z0-9](?:[a-z0-9-]{0,46}[a-z0-9])?$")
	labelPattern  = regexp.MustCompile("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
	tldPattern    = regexp.MustCompile("^[a-z][a-z0-9-]*$")
	hexPattern    = regexp.MustCompile("^[0-9a-f]{64}$")
	tenantPattern = regexp.MustCompile("^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
	signedPattern = regexp.MustCompile("^-?[0-9]{1,10}$")
	asnPattern    = regexp.MustCompile("^[0-9]{1,10}$")
	owner         = "github:[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?"
	orgPattern    = regexp.MustCompile("^" + owner + "$")
	repoPattern   = regexp.MustCompile("^" + owner + "/[a-z0-9_.-]{1,100}$")
	secretPattern = regexp.MustCompile("(?i)(?:gh[pousr]_[a-z0-9_]{12,}|github_pat_[a-z0-9_]{12,}|glpat-[a-z0-9_-]{12,}|xox[baprs]-[a-z0-9-]{12,}|npm_[a-z0-9]{24,}|(?:sk|rk)_(?:live|test)_[a-z0-9]{12,}|(?:akia|asia)[a-z0-9]{16}|AIza[a-z0-9_-]{35})")
)

func ValidSlug(value string) bool {
	return value != "legacy" && slugPattern.MatchString(value) && !secretPattern.MatchString(value)
}

func Normalize(kind, value string) (string, bool) {
	if strings.Contains(value, "[redacted]") || secretPattern.MatchString(value) {
		return "", false
	}
	switch kind {
	case "domain":
		name := strings.TrimSuffix(strings.ToLower(value), ".")
		labels := strings.Split(name, ".")
		if len(labels) < 2 || len(name) > 253 || !tldPattern.MatchString(labels[len(labels)-1]) {
			return "", false
		}
		for _, label := range labels {
			if !labelPattern.MatchString(label) {
				return "", false
			}
		}
		return name, true
	case "ip":
		address, err := netip.ParseAddr(value)
		if err != nil || address.Zone() != "" ||
			netip.MustParsePrefix("2002::/16").Contains(address) ||
			netip.MustParsePrefix("2001::/32").Contains(address) {
			return "", false
		}
		return address.Unmap().String(), true
	case "cidr":
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return "", false
		}
		prefix = prefix.Masked()
		if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		return prefix.String(), true
	case "asn":
		raw := strings.TrimPrefix(strings.ToUpper(value), "AS")
		if !asnPattern.MatchString(raw) {
			return "", false
		}
		number, err := strconv.ParseUint(raw, 10, 32)
		if err == nil && number > 0 {
			return fmt.Sprintf("AS%d", number), true
		}
	case "tls_certificate_sha256", "tls_spki_sha256":
		value = strings.ToLower(value)
		return value, hexPattern.MatchString(value)
	case "tenant_id":
		value = strings.ToLower(value)
		return value, tenantPattern.MatchString(value)
	case "favicon_mmh3":
		if signedPattern.MatchString(value) {
			number, err := strconv.ParseInt(value, 10, 32)
			if err == nil {
				return strconv.FormatInt(number, 10), true
			}
		}
	case "organization":
		name := strings.ToLower(value)
		return name, orgPattern.MatchString(name)
	case "repository":
		name := strings.ToLower(value)
		return name, repoPattern.MatchString(name)
	}
	return "", false
}

func Open(path string) (*Store, error) {
	conn, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	conn.SetMaxOpenConns(1)
	if err := migrate(conn); err != nil {
		conn.Close()
		return nil, err
	}
	return &Store{conn: conn}, nil
}

func migrate(conn *sql.DB) error {
	if _, err := conn.Exec("PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000"); err != nil {
		return err
	}
	tx, err := conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var version int
	if err := tx.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version > 1 {
		return fmt.Errorf("unsupported case index version %d", version)
	}
	if version == 0 {
		if _, err := tx.Exec(migration); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) Close() error { return s.conn.Close() }

func (s *Store) Replace(ctx context.Context, index Index) error {
	tx, err := s.conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "DELETE FROM case_indicators; DELETE FROM cases"); err != nil {
		return err
	}
	for _, row := range index.Cases {
		if !ValidSlug(row.Slug) {
			return fmt.Errorf("invalid case slug")
		}
		tags, err := json.Marshal(row.Tags)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "INSERT INTO cases VALUES (?, ?, ?, ?, ?, ?, ?)",
			row.Slug, row.CaseType, row.Title, row.Description, string(tags), row.CreatedAt, row.UpdatedAt)
		if err != nil {
			return err
		}
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO case_indicators VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(case_slug, indicator_type, indicator_value, evidence_sha256)
        DO UPDATE SET artifact_id=min(artifact_id, excluded.artifact_id)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, row := range index.Indicators {
		value, ok := Normalize(row.Type, row.Value)
		if !ok || !hexPattern.MatchString(row.Evidence) || !hexPattern.MatchString(row.Artifact) {
			continue
		}
		if _, err := stmt.ExecContext(ctx, row.CaseSlug, row.Type, value, row.Evidence, row.Artifact); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) Cases(ctx context.Context) ([]Case, error) {
	rows, err := s.conn.QueryContext(ctx, "SELECT * FROM cases ORDER BY slug")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Case{}
	for rows.Next() {
		var row Case
		var tags string
		if err := rows.Scan(&row.Slug, &row.CaseType, &row.Title, &row.Description, &tags, &row.CreatedAt, &row.UpdatedAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(tags), &row.Tags); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func (s *Store) Overlaps(ctx context.Context, slug string) ([]Overlap, error) {
	rows, err := s.conn.QueryContext(ctx, `SELECT * FROM case_overlaps WHERE left_case = ? OR right_case = ?
      ORDER BY indicator_type, indicator_value, left_case, left_evidence_sha256, right_case, right_evidence_sha256`, slug, slug)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Overlap{}
	for rows.Next() {
		var row Overlap
		if err := rows.Scan(&row.Type, &row.Value, &row.LeftCase, &row.RightCase, &row.LeftEvidence,
			&row.RightEvidence, &row.LeftArtifact, &row.RightArtifact); err != nil {
			return nil, err
		}
		parts := []string{row.Type, row.Value, row.LeftCase, row.RightCase, row.LeftEvidence, row.RightEvidence}
		id := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
		row.ID = hex.EncodeToString(id[:])
		out = append(out, row)
	}
	return out, rows.Err()
}
