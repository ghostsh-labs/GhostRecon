package db

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
)

// Activity is one row of the per-step trace — the observation-dashboard feed.
type Activity struct {
	ID            int64     `json:"id"`
	ExplorationID int64     `json:"exploration_id"`
	NodeID        *int64    `json:"node_id,omitempty"`
	Worker        string    `json:"worker"`
	Kind          string    `json:"kind"`
	Tool          string    `json:"tool,omitempty"`
	Summary       string    `json:"summary"`
	Detail        string    `json:"detail,omitempty"`
	IsError       bool      `json:"is_error"`
	CreatedAt     time.Time `json:"created_at"`
}

// IntakeTx persists the task and its full policy before other sessions can see it.
type IntakeTx struct{ pgx.Tx }

func (d *DB) BeginIntake(ctx context.Context) (IntakeTx, error) {
	tx, err := d.Pool.Begin(ctx)
	return IntakeTx{tx}, err
}

// CreateCompany inserts a program/company (with its link + raw policy) and returns its id.
func (tx IntakeTx) CreateCompany(ctx context.Context, name, platform, handle, url, policy string) (int64, error) {
	var id int64
	err := tx.QueryRow(ctx,
		`INSERT INTO companies (name, platform, handle, url, policy) VALUES ($1,$2,$3,$4,$5) RETURNING id`,
		name, platform, handle, url, policy).Scan(&id)
	return id, err
}

// AddCompanyScope records one scope entry (in or out of scope) for a company.
func (tx IntakeTx) AddCompanyScope(ctx context.Context, companyID int64, kind, value string, inScope bool, note string) error {
	_, err := tx.Exec(ctx,
		`INSERT INTO company_scope (company_id, kind, in_scope, value, note) VALUES ($1,$2,$3,$4,$5)`,
		companyID, kind, inScope, value, note)
	return err
}

// InScopePatterns returns the in-scope scope values for a company (domains /
// wildcards) — what the goal-gate's in-scope check matches against.
func (d *DB) InScopePatterns(ctx context.Context, companyID int64) ([]string, error) {
	rows, err := d.Pool.Query(ctx,
		`SELECT value FROM company_scope WHERE company_id=$1 AND in_scope=true ORDER BY id`, companyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// OutScopePatterns returns the explicitly out-of-scope values for a company. These
// are exclusions the fetch gate must honor even when a host also matches an in-scope
// wildcard.
func (d *DB) OutScopePatterns(ctx context.Context, companyID int64) ([]string, error) {
	rows, err := d.Pool.Query(ctx,
		`SELECT value FROM company_scope WHERE company_id=$1 AND in_scope=false ORDER BY id`, companyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// CreateTask creates the task, its exploration, and the begin + goal nodes, in one
// transaction. Returns the task id and exploration id.
func (tx IntakeTx) CreateTask(ctx context.Context, companyID int64, title, goal string) (taskID, expID int64, err error) {
	if err = tx.QueryRow(ctx,
		`INSERT INTO tasks (company_id, title, goal, status) VALUES ($1,$2,$3,'created') RETURNING id`,
		companyID, title, goal).Scan(&taskID); err != nil {
		return
	}
	if err = tx.QueryRow(ctx,
		`INSERT INTO explorations (task_id, goal) VALUES ($1,$2) RETURNING id`,
		taskID, goal).Scan(&expID); err != nil {
		return
	}
	if _, err = tx.Exec(ctx,
		`INSERT INTO exploration_nodes (exploration_id, kind, state, payload) VALUES ($1,'begin','open','{}')`,
		expID); err != nil {
		return
	}
	goalPayload, _ := json.Marshal(map[string]string{"text": goal})
	if _, err = tx.Exec(ctx,
		`INSERT INTO exploration_nodes (exploration_id, kind, state, payload) VALUES ($1,'goal','open',$2)`,
		expID, goalPayload); err != nil {
		return
	}
	return
}

// AddTaskScope records one minimal-scope entry for a task.
func (tx IntakeTx) AddTaskScope(ctx context.Context, taskID int64, kind, value, reason string) error {
	_, err := tx.Exec(ctx,
		`INSERT INTO task_scope (task_id, kind, value, reason) VALUES ($1,$2,$3,$4)`,
		taskID, kind, value, reason)
	return err
}

// TaskTarget retains the kind and literal value authorized for one task.
type TaskTarget struct {
	Kind  string
	Value string
}

func (d *DB) TaskTargets(ctx context.Context, taskID int64) ([]TaskTarget, error) {
	rows, err := d.Pool.Query(ctx, `SELECT kind, value FROM task_scope WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[TaskTarget])
}

// LogActivity appends one activity row and returns its id.
func (d *DB) LogActivity(ctx context.Context, a Activity) (int64, error) {
	var id int64
	err := d.Pool.QueryRow(ctx,
		`INSERT INTO activity (exploration_id, node_id, worker, kind, tool, summary, detail, is_error)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
		a.ExplorationID, a.NodeID, a.Worker, a.Kind, a.Tool, a.Summary, a.Detail, a.IsError).Scan(&id)
	return id, err
}

// RecentActivity returns up to limit activity rows for an exploration with id greater
// than afterID (0 = from the start), oldest first — the SSE dashboard's incremental feed.
func (d *DB) RecentActivity(ctx context.Context, explorationID, afterID int64, limit int) ([]Activity, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := d.Pool.Query(ctx,
		`SELECT id, exploration_id, node_id, worker, kind, COALESCE(tool,''), COALESCE(summary,''),
		        COALESCE(detail,''), is_error, created_at
		 FROM activity WHERE exploration_id=$1 AND id>$2 ORDER BY id LIMIT $3`,
		explorationID, afterID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Activity
	for rows.Next() {
		var a Activity
		if err := rows.Scan(&a.ID, &a.ExplorationID, &a.NodeID, &a.Worker, &a.Kind, &a.Tool,
			&a.Summary, &a.Detail, &a.IsError, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// DeleteCompany removes a company, its tasks (and, by cascade, their explorations,
// nodes and activity) and its scope. tasks.company_id is ON DELETE SET NULL, so the
// tasks must be deleted explicitly or they would be orphaned. Used by tests.
func (d *DB) DeleteCompany(ctx context.Context, id int64) error {
	if _, err := d.Pool.Exec(ctx, `DELETE FROM tasks WHERE company_id=$1`, id); err != nil {
		return err
	}
	_, err := d.Pool.Exec(ctx, `DELETE FROM companies WHERE id=$1`, id)
	return err
}
