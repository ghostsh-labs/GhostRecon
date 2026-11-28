package db

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// IterationScope identifies the dashboard iteration a piece of work belongs to. The
// server puts it on the iteration's context (WithIteration) before calling
// engine.RunOnce; RunOnce itself neither reads nor changes it. Two writers consult it:
// the engine CLI adapter (agent.Run) records one invocation row per call, and
// AddNode/AddPendingFinding link each new node to the iteration that wrote it.
// Without a scope on the context, nothing extra is written.
type IterationScope struct {
	TaskID        int64
	ExplorationID int64
	IterationID   int64
}

type iterationKey struct{}

// WithIteration returns ctx carrying scope.
func WithIteration(ctx context.Context, scope IterationScope) context.Context {
	return context.WithValue(ctx, iterationKey{}, scope)
}

// IterationFrom returns the scope on ctx, if any. A scope with a zero ID is ignored.
func IterationFrom(ctx context.Context) (IterationScope, bool) {
	s, ok := ctx.Value(iterationKey{}).(IterationScope)
	if !ok || s.TaskID == 0 || s.ExplorationID == 0 || s.IterationID == 0 {
		return IterationScope{}, false
	}
	return s, true
}

// Invocation is one engine CLI call: the exact text sent and the exact text received.
type Invocation struct {
	ID            int64     `json:"id"`
	TaskID        int64     `json:"task_id"`
	ExplorationID int64     `json:"exploration_id"`
	IterationID   int64     `json:"iteration_id"`
	Role          string    `json:"role"`
	PromptText    string    `json:"prompt_text"`
	ResponseText  string    `json:"response_text"`
	ErrorText     string    `json:"error_text"`
	ModelName     string    `json:"model_name"`
	StartedAt     time.Time `json:"started_at"`
	FinishedAt    time.Time `json:"finished_at"`
}

// RecordInvocation stores one invocation row and returns its ID.
func (d *DB) RecordInvocation(ctx context.Context, v Invocation) (int64, error) {
	var id int64
	err := d.Pool.QueryRow(ctx, `INSERT INTO invocation_records (task_id, exploration_id, iteration_id,
		role, prompt_text, response_text, error_text, model_name, started_at, finished_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING id`,
		v.TaskID, v.ExplorationID, v.IterationID, v.Role, v.PromptText, v.ResponseText, v.ErrorText,
		v.ModelName, v.StartedAt, v.FinishedAt).Scan(&id)
	return id, err
}

// linkNodeIteration records which iteration wrote node id, when ctx carries a scope
// for the same exploration. Best effort and after the node insert: a failed link
// never fails or changes the node write; the inspector then shows "Not recorded".
func (d *DB) linkNodeIteration(ctx context.Context, expID, id int64) {
	s, ok := IterationFrom(ctx)
	if !ok || s.ExplorationID != expID {
		return
	}
	_, _ = d.Pool.Exec(ctx, `INSERT INTO iteration_nodes (node_id, exploration_id, iteration_id)
		VALUES ($1,$2,$3) ON CONFLICT (node_id) DO NOTHING`, id, expID, s.IterationID)
}

const invocationColumns = `id, task_id, exploration_id, iteration_id, role, prompt_text, response_text,
	error_text, model_name, started_at, finished_at`

// IterationInvocations returns the invocation rows of one iteration of a task, in
// call order.
func IterationInvocations(ctx context.Context, q pgx.Tx, taskID, iterationID int64) ([]Invocation, error) {
	rows, err := q.Query(ctx, `SELECT `+invocationColumns+` FROM invocation_records
		WHERE task_id=$1 AND iteration_id=$2 ORDER BY started_at, id`, taskID, iterationID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Invocation])
}

// RecentInvocations returns every invocation row of the task's most recent `iterations`
// iterations (by each iteration's first call), oldest iteration first, calls in order.
func (d *DB) RecentInvocations(ctx context.Context, taskID int64, iterations int) ([]Invocation, error) {
	rows, err := d.Pool.Query(ctx, `WITH recent AS (
			SELECT iteration_id, min(started_at) AS first_call FROM invocation_records
			WHERE task_id=$1 GROUP BY iteration_id ORDER BY first_call DESC, iteration_id DESC LIMIT $2)
		SELECT r.id, r.task_id, r.exploration_id, r.iteration_id, r.role, r.prompt_text,
		r.response_text, r.error_text, r.model_name, r.started_at, r.finished_at FROM invocation_records r JOIN recent USING (iteration_id)
		WHERE r.task_id=$1 ORDER BY recent.first_call, r.iteration_id, r.started_at, r.id`, taskID, iterations)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Invocation])
}
