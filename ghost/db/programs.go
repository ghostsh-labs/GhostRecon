package db

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"
)

type RegistryProgram struct {
	ID        int64    `json:"id"`
	Name      string   `json:"name"`
	Platform  string   `json:"platform"`
	Reference string   `json:"reference"`
	Aliases   []string `json:"aliases"`
}

type ProgramChoice struct {
	ID         int64    `json:"id"`          // Existing entry. Zero selects explicit creation.
	ExpectedID int64    `json:"expected_id"` // Association the operator reviewed.
	Name       string   `json:"name"`
	Platform   string   `json:"platform"`
	Reference  string   `json:"reference"`
	Aliases    []string `json:"aliases"`
	VerifiedBy string   `json:"verified_by"`
}

var ErrStaleProgram = errors.New("program association changed; reopen the link form")
var ErrProgramInput = errors.New("invalid program verification")
var privateReference = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$`)

// Keep case-sensitive identifiers distinct. Normalize only the platform, web
// origin, and a trailing slash. Raw queries may contain credentials or tokens.
func normalizeReference(platform, raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if platform == "private" {
		if !privateReference.MatchString(raw) {
			return "", fmt.Errorf("%w: enter the private issuer and authorization reference as issuer/document-id", ErrProgramInput)
		}
		return raw, nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		strings.ContainsAny(raw, "?#\\") || u.RawPath != "" || (u.Port() != "" && u.Port() != "443") {
		return "", fmt.Errorf("%w: enter the HTTPS program listing without credentials, query or fragment", ErrProgramInput)
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	listing := strings.TrimSuffix(u.Path, "/")
	if listing == "" || listing == "/" || path.Clean(listing) != listing || strings.ContainsAny(listing, " \t\r\n") {
		return "", fmt.Errorf("%w: a specific program listing is required", ErrProgramInput)
	}
	if platform == "hackerone" || platform == "bugcrowd" {
		host = strings.TrimPrefix(host, "www.")
		if host != platform+".com" {
			return "", fmt.Errorf("%w: listing host does not match the selected platform", ErrProgramInput)
		}
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	u.Host, u.Path = host, listing
	return u.String(), nil
}

func (d *DB) Programs(ctx context.Context) ([]RegistryProgram, error) {
	rows, err := d.Pool.Query(ctx, `SELECT p.id,p.name,r.platform,r.reference,
		ARRAY(SELECT a.reference FROM program_references a WHERE a.program_id=p.id AND NOT a.is_primary ORDER BY a.reference)
		FROM program_registry p JOIN program_references r ON r.program_id=p.id AND r.is_primary ORDER BY p.name,p.id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[RegistryProgram])
}

type TaskIdentity struct {
	TaskID      int64  `json:"task_id"`
	Platform    string `json:"intake_platform"`
	ProgramID   int64  `json:"program_id"`
	Name        string `json:"name"`
	PlatformKey string `json:"platform"`
	Reference   string `json:"reference"`
}

func (d *DB) TaskIdentity(ctx context.Context, exp int64) (i TaskIdentity, err error) {
	err = d.Pool.QueryRow(ctx, `SELECT t.id,coalesce(c.platform,''),coalesce(c.program_id,0),coalesce(p.name,''),
		coalesce(r.platform,''),coalesce(r.reference,'') FROM explorations e JOIN tasks t ON t.id=e.task_id
		LEFT JOIN companies c ON c.id=t.company_id LEFT JOIN program_registry p ON p.id=c.program_id
		LEFT JOIN program_references r ON r.program_id=p.id AND r.is_primary WHERE e.id=$1`, exp).
		Scan(&i.TaskID, &i.Platform, &i.ProgramID, &i.Name, &i.PlatformKey, &i.Reference)
	return
}

// LinkProgram participates in the caller's intake or link transaction. The
// association belongs to the intake company, including all tasks of that intake.
func LinkProgram(ctx context.Context, tx pgx.Tx, task int64, choice ProgramChoice) error {
	actor := strings.TrimSpace(choice.VerifiedBy)
	if actor == "" || choice.ID < 0 {
		return fmt.Errorf("%w: verification requires an operator name", ErrProgramInput)
	}
	var company, old int64
	if err := tx.QueryRow(ctx, `SELECT c.id,coalesce(c.program_id,0) FROM tasks t JOIN companies c ON c.id=t.company_id
		WHERE t.id=$1 FOR UPDATE OF c FOR SHARE OF t`, task).Scan(&company, &old); err != nil {
		return err
	}
	if old != choice.ExpectedID {
		return ErrStaleProgram
	}
	id := choice.ID
	platform := strings.ToLower(strings.TrimSpace(choice.Platform))
	if id == 0 {
		name := strings.TrimSpace(choice.Name)
		if name == "" || platform == "" {
			return fmt.Errorf("%w: registry name and platform required", ErrProgramInput)
		}
		ref, err := normalizeReference(platform, choice.Reference)
		if err != nil {
			return err
		}
		if err = tx.QueryRow(ctx, `INSERT INTO program_registry(name) VALUES($1) RETURNING id`, name).Scan(&id); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO program_references(program_id,platform,reference,is_primary,verified_by) VALUES($1,$2,$3,true,$4)`, id, platform, ref, actor); err != nil {
			return err
		}
	} else {
		if err := tx.QueryRow(ctx, `SELECT platform FROM program_references WHERE program_id=$1 AND is_primary`, id).Scan(&platform); err != nil {
			return err
		}
	}
	for _, raw := range choice.Aliases {
		ref, err := normalizeReference(platform, raw)
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO program_references(program_id,platform,reference,is_primary,verified_by) VALUES($1,$2,$3,false,$4)`, id, platform, ref, actor); err != nil {
			return err
		}
	}
	if old == id {
		return nil
	}
	// Lock both membership revisions in stable order for opposing corrections.
	if _, err := tx.Exec(ctx, `SELECT id FROM program_registry WHERE id IN ($1,$2) ORDER BY id FOR NO KEY UPDATE`, old, id); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE program_registry SET membership_revision=membership_revision+1 WHERE id IN ($1,$2)`, old, id); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE companies SET program_id=$1 WHERE id=$2`, id, company); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO program_link_history(task_id,company_id,previous_program_id,program_id,verified_by)
		VALUES($1,$2,nullif($3::bigint,0),$4,$5)`, task, company, old, id, actor); err != nil {
		return err
	}
	// Node inserts take FK locks on exploration rows. Finish any in-flight
	// inserts before snapshotting membership; later inserts are post-link writes.
	if _, err := tx.Exec(ctx, `SELECT e.id FROM explorations e JOIN tasks t ON t.id=e.task_id
		WHERE t.company_id=$1 ORDER BY e.id FOR UPDATE OF e`, company); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO finding_check_queue(finding_id,program_id)
		SELECT finding_id,program_id FROM verified_program_findings WHERE company_id=$1
		ON CONFLICT(finding_id) DO UPDATE SET program_id=excluded.program_id,queued_at=now(),
			state='queued',attempts=0,next_attempt_at=now(),last_error=NULL,
			service_unavailable_since=NULL,missing_fields=NULL`, company)
	return err
}
