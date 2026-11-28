package db

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"
)

// AddNode inserts an exploration node with a JSON payload and returns its id.
func (d *DB) AddNode(ctx context.Context, expID int64, kind, state string, payload any) (int64, error) {
	b, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}
	var id int64
	err = d.Pool.QueryRow(ctx,
		`INSERT INTO exploration_nodes (exploration_id, kind, state, payload) VALUES ($1,$2,$3,$4) RETURNING id`,
		expID, kind, state, b).Scan(&id)
	if err == nil {
		d.linkNodeIteration(ctx, expID, id)
	}
	return id, err
}

// AddEdge links two nodes (idempotent on the (exp,src,rel,dst) key).
func (d *DB) AddEdge(ctx context.Context, expID, src, dst int64, rel string) error {
	_, err := d.Pool.Exec(ctx,
		`INSERT INTO exploration_edges (exploration_id, src_id, dst_id, rel) VALUES ($1,$2,$3,$4)
		 ON CONFLICT DO NOTHING`, expID, src, dst, rel)
	return err
}

// GoalNodeID returns the exploration's goal node id (the intent lineage root).
func (d *DB) GoalNodeID(ctx context.Context, expID int64) (int64, error) {
	var id int64
	err := d.Pool.QueryRow(ctx,
		`SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal' ORDER BY id LIMIT 1`,
		expID).Scan(&id)
	return id, err
}

// ClaimOpenIntent atomically moves the highest-priority open intent to 'running'
// and returns it. Returns pgx.ErrNoRows when there is nothing to claim.
func (d *DB) ClaimOpenIntent(ctx context.Context, expID int64) (id int64, summary string, err error) {
	err = d.Pool.QueryRow(ctx,
		`UPDATE exploration_nodes SET state='running'
		 WHERE id = (
		   SELECT id FROM exploration_nodes
		   WHERE exploration_id=$1 AND kind='intent' AND state='open'
		   ORDER BY priority DESC, id LIMIT 1
		   FOR UPDATE SKIP LOCKED
		 )
		 RETURNING id, COALESCE(payload->>'summary','')`, expID).Scan(&id, &summary)
	return
}

// SetNodeState updates a node's state.
func (d *DB) SetNodeState(ctx context.Context, id int64, state string) error {
	_, err := d.Pool.Exec(ctx, `UPDATE exploration_nodes SET state=$2 WHERE id=$1`, id, state)
	return err
}

// SetTaskStatus updates a task's status.
func (d *DB) SetTaskStatus(ctx context.Context, taskID int64, status string) error {
	_, err := d.Pool.Exec(ctx, `UPDATE tasks SET status=$2 WHERE id=$1`, taskID, status)
	return err
}

// Constraint is one operator operation rule (allow/deny), injected into the
// planner/worker prompts to bound exploration within the program's policy.
type Constraint struct {
	Kind string `json:"kind"` // "allow" | "deny"
	Text string `json:"text"`
}

// AddConstraint records one operation constraint for an exploration.
func (tx IntakeTx) AddConstraint(ctx context.Context, expID int64, kind, text, origin string) error {
	_, err := tx.Exec(ctx,
		`INSERT INTO task_constraints (exploration_id, kind, text, origin) VALUES ($1,$2,$3,$4)`,
		expID, kind, text, origin)
	return err
}

// ListConstraints returns an exploration's operation constraints (oldest first).
func (d *DB) ListConstraints(ctx context.Context, expID int64) ([]Constraint, error) {
	rows, err := d.Pool.Query(ctx,
		`SELECT kind, text FROM task_constraints WHERE exploration_id=$1 ORDER BY id`, expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Constraint{}
	for rows.Next() {
		var c Constraint
		if err := rows.Scan(&c.Kind, &c.Text); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ExplorationProgram returns the program name, link, and the raw policy text stored at
// intake (the authorization record) for an exploration, for the UI header.
func (d *DB) ExplorationProgram(ctx context.Context, expID int64) (company, url, policy string, err error) {
	err = d.Pool.QueryRow(ctx,
		`SELECT COALESCE(c.name,''), COALESCE(c.url,''), COALESCE(c.policy,'')
		 FROM explorations e JOIN tasks t ON t.id=e.task_id
		 LEFT JOIN companies c ON c.id=t.company_id WHERE e.id=$1`, expID).Scan(&company, &url, &policy)
	return
}

// TaskContext resolves a task's exploration id, company id, and goal in one query.
func (d *DB) TaskContext(ctx context.Context, taskID int64) (expID, companyID int64, goal string, err error) {
	err = d.Pool.QueryRow(ctx,
		`SELECT COALESCE(e.id,0), COALESCE(t.company_id,0), t.goal
		 FROM tasks t LEFT JOIN explorations e ON e.task_id=t.id WHERE t.id=$1`,
		taskID).Scan(&expID, &companyID, &goal)
	return
}

// AddPendingFinding saves an evidence-backed finding and, when its intake is linked
// to a verified program, its duplicate-check request, in one transaction. Either
// both are written or neither is. The node insert comes first: it takes the
// exploration's key-share lock, so a concurrent LinkProgram (which locks the
// explorations before snapshotting membership) either sees this finding or has
// already committed the program_id this read returns.
func (d *DB) AddPendingFinding(ctx context.Context, expID int64, payload any) (int64, error) {
	b, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}
	var id int64
	err = pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO exploration_nodes (exploration_id, kind, state, payload)
			VALUES ($1,'finding','pending_review',$2) RETURNING id`, expID, b).Scan(&id); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO finding_check_queue(finding_id, program_id)
			SELECT $1, c.program_id FROM explorations e JOIN tasks t ON t.id=e.task_id
			JOIN companies c ON c.id=t.company_id WHERE e.id=$2 AND c.program_id IS NOT NULL
			ON CONFLICT (finding_id) DO NOTHING`, id, expID)
		return err
	})
	if err != nil {
		return 0, err
	}
	d.linkNodeIteration(ctx, expID, id)
	return id, nil
}
