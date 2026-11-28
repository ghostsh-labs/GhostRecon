package db

import (
	"context"
	"time"
)

// HTTPExchange is one stored live request/response (http_exchanges, migration 007).
// Researcher header values are already masked in RequestHeaders; ResponseBody and
// ResponseHeaders are truncated copies, ResponseSHA256 covers every body byte GHOST read.
type HTTPExchange struct {
	ID              int64     `json:"id"`
	TaskID          int64     `json:"task_id"`
	ExplorationID   int64     `json:"exploration_id"`
	ActivityID      *int64    `json:"activity_id,omitempty"`
	Method          string    `json:"method"`
	URL             string    `json:"url"`
	Status          int       `json:"status"`
	ErrorText       string    `json:"error_text"`
	RequestHeaders  string    `json:"request_headers"`
	ResponseHeaders string    `json:"response_headers"`
	ResponseBody    string    `json:"response_body"`
	BodyTruncated   bool      `json:"body_truncated"`
	ResponseBytes   int       `json:"response_bytes"`
	ResponseSHA256  string    `json:"response_sha256"`
	CreatedAt       time.Time `json:"created_at"`
}

// RecordExchange stores one exchange for an exploration (its task is looked up) and
// returns the new row's id.
func (d *DB) RecordExchange(ctx context.Context, x HTTPExchange) (int64, error) {
	var id int64
	err := d.Pool.QueryRow(ctx, `INSERT INTO http_exchanges (task_id, exploration_id, activity_id, method, url,
		status, error_text, request_headers, response_headers, response_body, body_truncated, response_bytes, response_sha256)
		SELECT e.task_id, e.id, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12 FROM explorations e WHERE e.id=$1
		RETURNING id`,
		x.ExplorationID, x.ActivityID, x.Method, x.URL, x.Status, x.ErrorText, x.RequestHeaders,
		x.ResponseHeaders, x.ResponseBody, x.BodyTruncated, x.ResponseBytes, x.ResponseSHA256).Scan(&id)
	return id, err
}

// FetchedURLs returns the distinct URLs already recorded for an exploration. A recon
// sweep seeds its dedup set from these so it never re-fetches a URL a prior sweep or
// single step already fetched (dedup is per task = per exploration).
func (d *DB) FetchedURLs(ctx context.Context, expID int64) ([]string, error) {
	rows, err := d.Pool.Query(ctx, `SELECT DISTINCT url FROM http_exchanges WHERE exploration_id=$1`, expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// CountExchanges returns how many HTTP exchanges an exploration has recorded. The recon
// sweep reads it before and during a run to enforce the per-sweep request ceiling.
func (d *DB) CountExchanges(ctx context.Context, expID int64) (int, error) {
	var n int
	err := d.Pool.QueryRow(ctx, `SELECT count(*) FROM http_exchanges WHERE exploration_id=$1`, expID).Scan(&n)
	return n, err
}

// ExplorationExchanges lists an exploration's stored exchanges, newest first (no bodies).
func (d *DB) ExplorationExchanges(ctx context.Context, expID int64, limit int) ([]HTTPExchange, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := d.Pool.Query(ctx, `SELECT id, task_id, exploration_id, activity_id, method, url, status, error_text,
		request_headers, response_headers, '', body_truncated, response_bytes, response_sha256, created_at
		FROM http_exchanges WHERE exploration_id=$1 ORDER BY id DESC LIMIT $2`, expID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []HTTPExchange{}
	for rows.Next() {
		var x HTTPExchange
		if err := rows.Scan(&x.ID, &x.TaskID, &x.ExplorationID, &x.ActivityID, &x.Method, &x.URL, &x.Status, &x.ErrorText,
			&x.RequestHeaders, &x.ResponseHeaders, &x.ResponseBody, &x.BodyTruncated, &x.ResponseBytes, &x.ResponseSHA256, &x.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}
