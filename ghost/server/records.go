package server

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"ghost/agent"
	"ghost/db"
)

const recordPageSize = 25

type recordSummary struct {
	ID        int64     `json:"id"`
	Kind      string    `json:"kind"`
	Summary   string    `json:"summary"`
	CreatedAt time.Time `json:"created_at"`
}

type recordLink struct {
	Source   string `json:"source"`
	ID       int64  `json:"id"`
	Relation string `json:"relation"`
	Kind     string `json:"kind"`
}

type recordDetail struct {
	recordSummary
	TaskID        int64             `json:"task_id"`
	ExplorationID int64             `json:"exploration_id"`
	Source        string            `json:"source"`
	Role          string            `json:"role,omitempty"`
	RoleEventID   *int64            `json:"role_event_id,omitempty"`
	Fields        map[string]string `json:"fields"`
	Links         []recordLink      `json:"links"`
	Transcript    recordTranscript  `json:"transcript"`
}

// recordTranscript is the exact model input and raw reply of the iteration that wrote
// the record, when that iteration was recorded (Phase 6). IterationID is null when the
// record is not linked to a recorded iteration; RecordedSince is when the first
// transcript row anywhere was written (null if none yet), for the fallback line.
type recordTranscript struct {
	IterationID   *int64           `json:"iteration_id"`
	Calls         []transcriptCall `json:"calls"`
	RecordedSince *time.Time       `json:"recorded_since"`
}

type transcriptCall struct {
	db.Invocation
	// ReplyText is the model's reply extracted from the raw CLI output (the claude
	// JSON envelope's result), for reading; ResponseText stays the raw output.
	ReplyText string `json:"reply_text"`
}

// readTranscript fills d.Transcript from the iteration linked to node (0 = none).
// Links come only from iteration_nodes, written when the node was inserted under
// that iteration; never inferred from timestamps.
func readTranscript(ctx context.Context, tx pgx.Tx, d *recordDetail, node int64) error {
	d.Transcript.Calls = []transcriptCall{}
	if err := tx.QueryRow(ctx, `SELECT min(started_at) FROM invocation_records`).Scan(&d.Transcript.RecordedSince); err != nil {
		return err
	}
	if node == 0 {
		return nil
	}
	var iter int64
	err := tx.QueryRow(ctx, `SELECT iteration_id FROM iteration_nodes WHERE node_id=$1 AND exploration_id=$2`,
		node, d.ExplorationID).Scan(&iter)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	calls, err := db.IterationInvocations(ctx, tx, d.TaskID, iter)
	if err != nil || len(calls) == 0 {
		return err
	}
	d.Transcript.IterationID = &iter
	for _, c := range calls {
		d.Transcript.Calls = append(d.Transcript.Calls, transcriptCall{Invocation: c, ReplyText: agent.ReplyText(c.ResponseText)})
	}
	return nil
}

// Authorize the task/exploration pair and read its records in the same snapshot.
// Node and activity IDs are independent sequences, so the source is part of every link.
func (s *Server) handleRecords(w http.ResponseWriter, r *http.Request) {
	task, e1 := strconv.ParseInt(r.PathValue("id"), 10, 64)
	exp, e2 := strconv.ParseInt(r.URL.Query().Get("exp"), 10, 64)
	source := r.PathValue("source")
	if e1 != nil || e2 != nil || task < 1 || exp < 1 || (source != "nodes" && source != "events") {
		writeJSON(w, 400, map[string]string{"error": "valid task, exploration and record source required"})
		return
	}
	var record, before int64
	var err error
	if raw := r.PathValue("record"); raw != "" {
		record, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || record < 1 {
			writeJSON(w, 400, map[string]string{"error": "invalid record id"})
			return
		}
	}
	if raw := r.URL.Query().Get("before"); raw != "" {
		before, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || before < 1 {
			writeJSON(w, 400, map[string]string{"error": "invalid record cursor"})
			return
		}
	}
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	if len(query) > 1024 {
		writeJSON(w, 400, map[string]string{"error": "search text is too long"})
		return
	}
	ctx := r.Context()
	var result any
	err = pgx.BeginTxFunc(ctx, s.d.Pool, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		var owned int
		if err := tx.QueryRow(ctx, "SELECT 1 FROM explorations WHERE id=$1 AND task_id=$2", exp, task).Scan(&owned); err != nil {
			return err
		}
		var readErr error
		if record == 0 {
			result, readErr = listRecords(ctx, tx, source, exp, before, query)
		} else {
			result, readErr = readRecord(ctx, tx, source, task, exp, record)
		}
		return readErr
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		writeJSON(w, 404, map[string]string{"error": "record or exploration unavailable for this task"})
	case err != nil:
		writeJSON(w, 500, map[string]string{"error": "could not read task records"})
	default:
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, 200, result)
	}
}

func listRecords(ctx context.Context, tx pgx.Tx, source string, exp, before int64, query string) (any, error) {
	projection := `SELECT id, kind, COALESCE(payload->>'summary',payload->>'text','') AS summary, created_at
		FROM exploration_nodes WHERE exploration_id=$1`
	if source == "events" {
		projection = `SELECT id, COALESCE(kind,'') AS kind, COALESCE(summary,'') AS summary, created_at
			FROM activity WHERE exploration_id=$1`
	}
	rows, err := tx.Query(ctx, "SELECT * FROM ("+projection+`) records
		WHERE ($2::bigint=0 OR id<$2) AND
		($3='' OR strpos(lower(kind || ' ' || summary),lower($3))>0 OR '#' || id::text=$3)
		ORDER BY id DESC LIMIT $4`, exp, before, query, recordPageSize+1)
	if err != nil {
		return nil, err
	}
	items, err := pgx.CollectRows(rows, pgx.RowToStructByPos[recordSummary])
	if err != nil {
		return nil, err
	}
	var next int64
	if len(items) > recordPageSize {
		items = items[:recordPageSize]
		next = items[len(items)-1].ID
	}
	return map[string]any{"records": items, "next_before": next}, nil
}

func readRecord(ctx context.Context, tx pgx.Tx, source string, task, exp, id int64) (*recordDetail, error) {
	d := &recordDetail{TaskID: task, ExplorationID: exp, Source: source, Links: []recordLink{}}
	d.ID = id
	if source == "events" {
		var nodeID *int64
		var nodeKind string
		err := tx.QueryRow(ctx, `SELECT COALESCE(a.kind,''), COALESCE(a.summary,''), a.created_at,
			COALESCE(a.worker,''), jsonb_strip_nulls(jsonb_build_object('tool',a.tool,'detail',a.detail,
			'is_error',a.is_error::text)), n.id, COALESCE(n.kind,'')
			FROM activity a LEFT JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
			WHERE a.exploration_id=$1 AND a.id=$2`, exp, id).
			Scan(&d.Kind, &d.Summary, &d.CreatedAt, &d.Role, &d.Fields, &nodeID, &nodeKind)
		if err != nil {
			return nil, err
		}
		var linked int64
		if nodeID != nil {
			d.Links = append(d.Links, recordLink{"nodes", *nodeID, "Recorded against", nodeKind})
			linked = *nodeID
		}
		return d, readTranscript(ctx, tx, d, linked)
	}
	// Attribute a node only to a matching emission event, never to an inferred
	// owner or a nearby timestamp. Expose named fields, not the entire payload.
	err := tx.QueryRow(ctx, `SELECT n.kind, COALESCE(payload->>'summary',payload->>'text',''), n.created_at,
		COALESCE(a.worker,''), a.id, jsonb_strip_nulls(jsonb_build_object(
		'state', n.state, 'detail',payload->>'detail', 'source',payload->>'source',
		'confidence',payload->>'confidence', 'severity',payload->>'severity',
		'endpoint',payload->>'endpoint', 'excerpt',payload->>'excerpt', 'evidence',payload->>'evidence',
		'rationale',payload->>'rationale', 'receipt',payload->>'receipt',
		'verified',payload->>'verified', 'review',payload->>'review',
		'reviewer',n.reviewer, 'accepted_at',n.accepted_at::text))
		FROM exploration_nodes n LEFT JOIN LATERAL (
		  SELECT id,worker FROM activity WHERE exploration_id=n.exploration_id AND node_id=n.id
		  AND kind=n.kind AND COALESCE(worker,'')<>'' ORDER BY id LIMIT 1
		) a ON true WHERE n.exploration_id=$1 AND n.id=$2`, exp, id).
		Scan(&d.Kind, &d.Summary, &d.CreatedAt, &d.Role, &d.RoleEventID, &d.Fields)
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT 'nodes' AS source,n.id,edge.rel || ' →' AS relation,n.kind
		FROM exploration_edges edge JOIN exploration_nodes n ON n.id=edge.dst_id AND n.exploration_id=edge.exploration_id
		WHERE edge.exploration_id=$1 AND edge.src_id=$2
		UNION ALL SELECT 'nodes',n.id,'← ' || edge.rel,n.kind
		FROM exploration_edges edge JOIN exploration_nodes n ON n.id=edge.src_id AND n.exploration_id=edge.exploration_id
		WHERE edge.exploration_id=$1 AND edge.dst_id=$2
		UNION ALL SELECT 'events',id,'Activity',COALESCE(kind,'') FROM activity WHERE exploration_id=$1 AND node_id=$2
		ORDER BY source DESC,id`, exp, id)
	if err != nil {
		return nil, err
	}
	d.Links, err = pgx.CollectRows(rows, pgx.RowToStructByPos[recordLink])
	if err != nil {
		return nil, err
	}
	return d, readTranscript(ctx, tx, d, id)
}
