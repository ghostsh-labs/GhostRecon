package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type findingRow struct {
	ID              int64      `json:"id"`
	TaskID          int64      `json:"task_id"`
	Summary         string     `json:"summary"`
	State           string     `json:"state"`
	SubmissionReady bool       `json:"submission_ready"`
	Reviewer        *string    `json:"reviewer"`
	AcceptedAt      *time.Time `json:"accepted_at"`
	Endpoint        string     `json:"endpoint"`
	Excerpt         string     `json:"excerpt"`
}

func (s *Server) findings(ctx context.Context, exp int64) ([]findingRow, error) {
	rows, err := s.d.Pool.Query(ctx, `SELECT n.id, v.task_id, COALESCE(n.payload->>'summary',n.payload->>'text',''),
		v.state, v.submission_ready, v.reviewer, v.accepted_at, COALESCE(n.payload->>'endpoint',''),
		COALESCE(n.payload->>'excerpt','') FROM finding_reviews v
		JOIN exploration_nodes n ON n.id=v.finding_id WHERE n.exploration_id=$1 ORDER BY n.id`, exp)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[findingRow])
}

func (s *Server) handleAcceptFinding(w http.ResponseWriter, r *http.Request) {
	task, taskErr := strconv.ParseInt(r.PathValue("id"), 10, 64)
	id, idErr := strconv.ParseInt(r.PathValue("finding"), 10, 64)
	if taskErr != nil || idErr != nil || id <= 0 || task <= 0 {
		writeJSON(w, 404, map[string]string{"error": "Finding unavailable for this task."})
		return
	}
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if media != "application/json" {
		writeJSON(w, 415, map[string]string{"error": "Send the review as application/json."})
		return
	}
	var req struct {
		Reviewer string `json:"reviewer"`
		Attested bool   `json:"reproduction_attested"`
		Note     string `json:"note"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.Decode(new(any)) != io.EOF {
		writeJSON(w, 400, map[string]string{"error": "Invalid review fields."})
		return
	}
	req.Reviewer = strings.TrimSpace(req.Reviewer)
	if req.Reviewer == "" || !req.Attested {
		writeJSON(w, 400, map[string]string{"error": "Enter a reviewer name and attest to reproduction."})
		return
	}

	ctx := r.Context()
	conflict := errors.New("finding is no longer awaiting review")
	err := pgx.BeginFunc(ctx, s.d.Pool, func(tx pgx.Tx) error {
		var exp int64
		var state string
		err := tx.QueryRow(ctx, `SELECT n.exploration_id, n.state FROM exploration_nodes n
			JOIN explorations e ON e.id=n.exploration_id
			WHERE n.id=$1 AND e.task_id=$2 AND n.kind='finding' FOR UPDATE OF n FOR SHARE OF e`,
			id, task).Scan(&exp, &state)
		if err != nil {
			return err
		}
		if state != "pending_review" && state != "legacy_confirmed" {
			return conflict
		}
		_, err = tx.Exec(ctx, `UPDATE exploration_nodes SET state='confirmed', accepted_at=statement_timestamp(),
			reviewer=$2, reproduction_attested=true WHERE id=$1`, id, req.Reviewer)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO activity(exploration_id,node_id,worker,kind,summary,detail)
			VALUES ($1,$2,'operator','finding_accepted',$3,$4)`,
			exp, id, fmt.Sprintf("%s accepted finding #%d and attested to reproduction.", req.Reviewer, id), req.Note)
		return err
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		writeJSON(w, 404, map[string]string{"error": "Finding unavailable for this task."})
	case errors.Is(err, conflict):
		writeJSON(w, 409, map[string]string{"error": "Finding is no longer awaiting review."})
	case err != nil:
		writeJSON(w, 500, map[string]string{"error": "Could not save this review."})
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}
