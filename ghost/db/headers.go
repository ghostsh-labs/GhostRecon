package db

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// Header is one per-program request header (company_headers, migration 006).
type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// ExplorationHeaders returns the headers of the program behind an exploration, in the
// order they were entered. A task without a program, or a program without headers,
// returns an empty slice. Read fresh for every iteration: there is no cache, so one
// program's headers can never be applied to another program's requests.
func (d *DB) ExplorationHeaders(ctx context.Context, expID int64) ([]Header, error) {
	rows, err := d.Pool.Query(ctx, `SELECT h.name, h.value
		FROM explorations e JOIN tasks t ON t.id=e.task_id
		JOIN company_headers h ON h.company_id=t.company_id
		WHERE e.id=$1 ORDER BY h.created_at, lower(h.name)`, expID)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Header])
	if out == nil {
		out = []Header{}
	}
	return out, err
}

// ReplaceTaskHeaders replaces the headers of the program behind taskID in one
// transaction. Callers validate first (intake.ValidateHeaders); the table's CHECK
// constraints refuse anything that slips through. Returns pgx.ErrNoRows when the task
// does not exist or has no program.
func (d *DB) ReplaceTaskHeaders(ctx context.Context, taskID int64, headers []Header) error {
	return pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error {
		var company int64
		if err := tx.QueryRow(ctx, `SELECT company_id FROM tasks WHERE id=$1 AND company_id IS NOT NULL FOR UPDATE`, taskID).Scan(&company); err != nil {
			return err
		}
		return replaceCompanyHeaders(ctx, tx, company, headers)
	})
}

// AddCompanyHeaders records a new program's headers inside the intake transaction.
func (tx IntakeTx) AddCompanyHeaders(ctx context.Context, companyID int64, headers []Header) error {
	return replaceCompanyHeaders(ctx, tx.Tx, companyID, headers)
}

func replaceCompanyHeaders(ctx context.Context, tx pgx.Tx, company int64, headers []Header) error {
	if _, err := tx.Exec(ctx, `DELETE FROM company_headers WHERE company_id=$1`, company); err != nil {
		return err
	}
	for _, h := range headers {
		if _, err := tx.Exec(ctx, `INSERT INTO company_headers (company_id, name, value, created_at) VALUES ($1,$2,$3,clock_timestamp())`,
			company, h.Name, h.Value); err != nil {
			return err
		}
	}
	return nil
}
