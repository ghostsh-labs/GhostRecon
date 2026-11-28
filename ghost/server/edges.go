package server

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/jackc/pgx/v5"
)

// lineageEdge is one exploration_edges row. The table's primary key is the
// composite (exploration_id, src_id, rel, dst_id); it has no surrogate id column.
type lineageEdge struct {
	ExplorationID int64  `json:"exploration_id"`
	FromNodeID    int64  `json:"from_node_id"`
	ToNodeID      int64  `json:"to_node_id"`
	Kind          string `json:"kind"`
}

// handleEdges is read-only: GET /api/tasks/{id}/edges[?exp=N].
// An unknown task and an exploration that belongs to another task get the same 404.
func (s *Server) handleEdges(w http.ResponseWriter, r *http.Request) {
	task, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || task < 1 {
		writeJSON(w, 400, map[string]string{"error": "valid task id required"})
		return
	}
	var exp int64
	if raw := r.URL.Query().Get("exp"); raw != "" {
		exp, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || exp < 1 {
			writeJSON(w, 400, map[string]string{"error": "invalid exploration id"})
			return
		}
	}
	ctx := r.Context()
	edges := []lineageEdge{}
	err = pgx.BeginTxFunc(ctx, s.d.Pool, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		var owned int
		if err := tx.QueryRow(ctx, `SELECT 1 FROM tasks t WHERE t.id=$1 AND
			($2::bigint=0 OR EXISTS (SELECT 1 FROM explorations e WHERE e.id=$2 AND e.task_id=t.id))`,
			task, exp).Scan(&owned); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT x.exploration_id, x.src_id, x.dst_id, x.rel
			FROM exploration_edges x JOIN explorations e ON e.id=x.exploration_id
			WHERE e.task_id=$1 AND ($2::bigint=0 OR x.exploration_id=$2)
			ORDER BY x.exploration_id, x.created_at, x.src_id, x.dst_id, x.rel`, task, exp)
		if err != nil {
			return err
		}
		edges, err = pgx.CollectRows(rows, pgx.RowToStructByPos[lineageEdge])
		return err
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		writeJSON(w, 404, map[string]string{"error": "task or exploration unavailable"})
	case err != nil:
		writeJSON(w, 500, map[string]string{"error": "could not read lineage edges"})
	default:
		if edges == nil {
			edges = []lineageEdge{}
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, 200, map[string]any{"edges": edges})
	}
}
