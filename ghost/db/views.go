package db

import "context"

// TaskRow is the task-list projection for the dashboard selector.
type TaskRow struct {
	ID            int64  `json:"id"`
	Title         string `json:"title"`
	Status        string `json:"status"`
	Goal          string `json:"goal"`
	ExplorationID int64  `json:"exploration_id"`
	Company       string `json:"company"`
}

// ListTasks returns recent tasks (newest first) with their exploration id + program.
func (d *DB) ListTasks(ctx context.Context) ([]TaskRow, error) {
	rows, err := d.Pool.Query(ctx,
		`SELECT t.id, t.title, t.status, t.goal, COALESCE(e.id,0), COALESCE(c.name,'')
		 FROM tasks t
		 LEFT JOIN explorations e ON e.task_id=t.id
		 LEFT JOIN companies c ON c.id=t.company_id
		 ORDER BY t.id DESC LIMIT 100`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskRow{}
	for rows.Next() {
		var t TaskRow
		if err := rows.Scan(&t.ID, &t.Title, &t.Status, &t.Goal, &t.ExplorationID, &t.Company); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// NodeRow is the exploration-graph projection for the tree + findings panels.
type NodeRow struct {
	ID      int64  `json:"id"`
	Kind    string `json:"kind"`
	State   string `json:"state"`
	Summary string `json:"summary"`
}

// Nodes returns an exploration's nodes (oldest first) with a one-line summary.
func (d *DB) Nodes(ctx context.Context, expID int64) ([]NodeRow, error) {
	rows, err := d.Pool.Query(ctx,
		`SELECT id, kind, state, COALESCE(payload->>'summary', payload->>'text', '')
		 FROM exploration_nodes WHERE exploration_id=$1 ORDER BY id`, expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []NodeRow{}
	for rows.Next() {
		var n NodeRow
		if err := rows.Scan(&n.ID, &n.Kind, &n.State, &n.Summary); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// TaskBoundary groups the program policy entries and the narrower task selection.
type TaskBoundary struct {
	Included []string `json:"included"`
	Excluded []string `json:"excluded"`
	Selected []string `json:"selected"`
}

func (d *DB) DashboardBrief(ctx context.Context, expID int64) (goal, status string, scope TaskBoundary, err error) {
	err = d.Pool.QueryRow(ctx, `SELECT e.goal, t.status,
		ARRAY(SELECT value FROM company_scope WHERE company_id=t.company_id AND in_scope ORDER BY id),
		ARRAY(SELECT value FROM company_scope WHERE company_id=t.company_id AND NOT in_scope ORDER BY id),
		ARRAY(SELECT value FROM task_scope WHERE task_id=t.id ORDER BY id)
		FROM explorations e JOIN tasks t ON t.id=e.task_id WHERE e.id=$1`, expID).
		Scan(&goal, &status, &scope.Included, &scope.Excluded, &scope.Selected)
	return
}
