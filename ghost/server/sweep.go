package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"ghostrecon/db"
	"ghostrecon/intake"
)

// Options enables the recon sweep, continuous watch, activity stream and transcript routes.
type Options struct {
	StateDir string // single-workspace directory (holds state/sweep.sqlite)
	CasesDir string // case catalog (holds cases/<slug>/sweep.sqlite)
	Sweeps   SweepControl
	Watches  WatchControl
}

// SweepControl starts and stops background sweeps (agent.Sweeper implements it).
type SweepControl interface {
	Start(slug string, request intake.Sweep) error
	Stop(ctx context.Context, slug string) error
	Running(slug string) bool
}

// SweepResumer is optionally implemented by SweepControl implementations that support resuming runs.
type SweepResumer interface {
	Resume(slug string, request intake.SweepResume) error
}

type correlateBackend interface {
	Correlate(context.Context, string) (json.RawMessage, error)
}

type auditBackend interface {
	Audit(context.Context, string, bool, string, string) (json.RawMessage, error)
}

type briefBackend interface {
	Brief(context.Context, string) ([]byte, error)
}

// WatchControl starts and stops background continuous leak watchers (agent.Watcher implements it).
type WatchControl interface {
	Start(slug string, request intake.Watch) error
	Stop(ctx context.Context, slug string) error
	Running(slug string) bool
}

// NewDashboard is NewWithCases plus the sweep, activity, transcript and Ask routes.
func NewDashboard(backend CaseBackend, host string, index *db.Store, options Options) http.Handler {
	return newHandler(backend, host, &caseRoutes{backend: backend, index: index, options: &options})
}

// A run row whose heartbeat is older than this belongs to a sweep that was interrupted.
const heartbeatStale = 30 * time.Second

var errNoSweep = errors.New("no sweep store")

type sweepRun struct {
	Health       sweepHealth `json:"health"`
	ID           int64       `json:"id"`
	StartedAt    string      `json:"started_at"`
	FinishedAt   *string     `json:"finished_at"`
	HeartbeatAt  string      `json:"heartbeat_at"`
	State        string      `json:"state"`
	StopReason   string      `json:"stop_reason"`
	Mode         string      `json:"mode"`
	SeedKind     string      `json:"seed_kind"`
	SeedValue    string      `json:"seed_value"`
	Goal         string      `json:"goal"`
	Engine       string      `json:"engine"`
	MaxRounds    int         `json:"max_rounds"`
	MaxToolCalls int         `json:"max_tool_calls"`
	Rounds       int         `json:"rounds"`
	ToolCalls    int         `json:"tool_calls"`
	NewArtifacts int         `json:"new_artifacts"`
	NewExposures int         `json:"new_exposures"`
}

type sweepHealth struct {
	Completed      int  `json:"completed"`
	Failed         int  `json:"failed"`
	Skipped        int  `json:"skipped"`
	Running        int  `json:"running"`
	InvalidReplies int  `json:"invalid_replies"`
	EngineErrors   int  `json:"engine_errors"`
	Degraded       bool `json:"degraded"`
}

type activityRow struct {
	ID           int64           `json:"id"`
	RunID        int64           `json:"run_id"`
	At           string          `json:"at"`
	Round        int             `json:"round"`
	Worker       string          `json:"worker"`
	Kind         string          `json:"kind"`
	Summary      string          `json:"summary"`
	Detail       string          `json:"detail"`
	Tool         string          `json:"tool"`
	Target       string          `json:"target"`
	ArtifactIDs  json.RawMessage `json:"artifact_ids"`
	InvocationID *int64          `json:"invocation_id"`
	IsError      bool            `json:"is_error"`
}

type invocationRow struct {
	ID           int64  `json:"id"`
	RunID        *int64 `json:"run_id"`
	Round        int    `json:"round"`
	Role         string `json:"role"`
	Engine       string `json:"engine"`
	StartedAt    string `json:"started_at"`
	FinishedAt   string `json:"finished_at"`
	PromptText   string `json:"prompt_text,omitempty"`
	ResponseText string `json:"response_text,omitempty"`
	ErrorText    string `json:"error_text"`
	PromptBytes  int    `json:"prompt_bytes"`
	ReplyBytes   int    `json:"reply_bytes"`
}

func (o Options) caseDir(slug string) string {
	if slug == "legacy" {
		return o.StateDir
	}
	return filepath.Join(o.CasesDir, slug)
}

func (o Options) sweepPath(slug string) string {
	return filepath.Join(o.caseDir(slug), "sweep.sqlite")
}

func readWatchState(dir string) json.RawMessage {
	raw, err := os.ReadFile(filepath.Join(dir, "watch_state.json"))
	if err != nil || !json.Valid(raw) {
		return nil
	}
	return json.RawMessage(raw)
}

func readAlertsTail(dir string, limit int) []json.RawMessage {
	raw, err := os.ReadFile(filepath.Join(dir, "alerts.jsonl"))
	if err != nil {
		return []json.RawMessage{}
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	alerts := make([]json.RawMessage, 0, min(len(lines), limit))
	for i := len(lines) - 1; i >= 0 && len(alerts) < limit; i-- {
		line := strings.TrimSpace(lines[i])
		if line != "" && json.Valid([]byte(line)) {
			alerts = append(alerts, json.RawMessage(line))
		}
	}
	return alerts
}

// openSweep opens a case's sweep store read-only; the Python sweep is its only writer.
func openSweep(path string) (*sql.DB, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, errNoSweep
	}
	location := filepath.ToSlash(path)
	if !strings.HasPrefix(location, "/") {
		location = "/" + location // file:///C:/... on Windows
	}
	dsn := (&url.URL{Scheme: "file", Path: location, RawQuery: "mode=ro&_pragma=busy_timeout(5000)"}).String()
	return sql.Open("sqlite", dsn)
}

func latestRun(ctx context.Context, path string) (*sweepRun, error) {
	store, err := openSweep(path)
	if errors.Is(err, errNoSweep) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer store.Close()
	var run sweepRun
	var finished sql.NullString
	err = store.QueryRowContext(ctx, `SELECT id, started_at, finished_at, heartbeat_at, state, stop_reason, mode,
		seed_kind, seed_value, goal, engine, max_rounds, max_tool_calls, rounds, tool_calls, new_artifacts, new_exposures
		FROM sweep_runs ORDER BY id DESC LIMIT 1`).Scan(&run.ID, &run.StartedAt, &finished, &run.HeartbeatAt, &run.State,
		&run.StopReason, &run.Mode, &run.SeedKind, &run.SeedValue, &run.Goal, &run.Engine, &run.MaxRounds, &run.MaxToolCalls,
		&run.Rounds, &run.ToolCalls, &run.NewArtifacts, &run.NewExposures)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if finished.Valid {
		run.FinishedAt = &finished.String
	}
	h := &run.Health
	err = store.QueryRowContext(ctx, `SELECT
		count(*) FILTER (WHERE status = 'completed'), count(*) FILTER (WHERE status = 'failed'),
		count(*) FILTER (WHERE status = 'skipped'), count(*) FILTER (WHERE status = 'running'),
		(SELECT count(*) FROM sweep_activity WHERE run_id = ? AND kind = 'invalid_reply'),
		(SELECT count(*) FROM invocation_records WHERE run_id = ? AND error_text != '')
		FROM sweep_tool_runs WHERE run_id = ?`, run.ID, run.ID, run.ID).
		Scan(&h.Completed, &h.Failed, &h.Skipped, &h.Running, &h.InvalidReplies, &h.EngineErrors)
	if err != nil {
		return nil, err
	}
	h.Degraded = run.State == "failed" || run.State == "stopped" || run.State == "interrupted" ||
		h.Failed+h.Skipped+h.InvalidReplies+h.EngineErrors > 0 ||
		(run.State != "running" && h.Running > 0)
	return &run, nil
}

type sweepRunRow struct {
	ID           int64   `json:"id"`
	ParentRunID  *int64  `json:"parent_run_id"`
	StartedAt    string  `json:"started_at"`
	FinishedAt   *string `json:"finished_at"`
	HeartbeatAt  string  `json:"heartbeat_at"`
	State        string  `json:"state"`
	StopReason   string  `json:"stop_reason"`
	Mode         string  `json:"mode"`
	SeedKind     string  `json:"seed_kind"`
	SeedValue    string  `json:"seed_value"`
	Goal         string  `json:"goal"`
	Engine       string  `json:"engine"`
	MaxRounds    int     `json:"max_rounds"`
	MaxToolCalls int     `json:"max_tool_calls"`
	Rounds       int     `json:"rounds"`
	ToolCalls    int     `json:"tool_calls"`
	NewArtifacts int     `json:"new_artifacts"`
	NewExposures int     `json:"new_exposures"`
	Phase        string  `json:"phase"`
}

func tableExists(ctx context.Context, store *sql.DB, name string) bool {
	var count int
	if err := store.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, name).Scan(&count); err != nil {
		return false
	}
	return count > 0
}

func hasColumn(ctx context.Context, store *sql.DB, table, column string) bool {
	rows, err := store.QueryContext(ctx, `PRAGMA table_info(`+table+`)`)
	if err != nil {
		return false
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, colType string
		var notNull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err == nil && name == column {
			return true
		}
	}
	return false
}

func recentRuns(ctx context.Context, path string, limit int) ([]sweepRunRow, error) {
	rows := []sweepRunRow{}
	store, err := openSweep(path)
	if errors.Is(err, errNoSweep) {
		return rows, nil
	}
	if err != nil {
		return nil, err
	}
	defer store.Close()
	if limit <= 0 || limit > 20 {
		limit = 20
	}
	parentExpr := "NULL"
	if hasColumn(ctx, store, "sweep_runs", "parent_run_id") {
		parentExpr = "r.parent_run_id"
	}
	phaseExpr := "''"
	if tableExists(ctx, store, "sweep_checkpoints") {
		phaseExpr = "COALESCE((SELECT c.phase FROM sweep_checkpoints c WHERE c.run_id = r.id ORDER BY c.id DESC LIMIT 1), '')"
	}
	query := `SELECT r.id, ` + parentExpr + `, r.started_at, r.finished_at, r.heartbeat_at, r.state, r.stop_reason,
		r.mode, r.seed_kind, r.seed_value, r.goal, r.engine, r.max_rounds, r.max_tool_calls,
		r.rounds, r.tool_calls, r.new_artifacts, r.new_exposures, ` + phaseExpr + `
		FROM sweep_runs r ORDER BY r.id DESC LIMIT ?`
	result, err := store.QueryContext(ctx, query, limit)
	if err != nil {
		return nil, err
	}
	defer result.Close()
	for result.Next() {
		var row sweepRunRow
		var parent sql.NullInt64
		var finished sql.NullString
		if err := result.Scan(&row.ID, &parent, &row.StartedAt, &finished, &row.HeartbeatAt, &row.State,
			&row.StopReason, &row.Mode, &row.SeedKind, &row.SeedValue, &row.Goal, &row.Engine,
			&row.MaxRounds, &row.MaxToolCalls, &row.Rounds, &row.ToolCalls,
			&row.NewArtifacts, &row.NewExposures, &row.Phase); err != nil {
			return nil, err
		}
		if parent.Valid {
			row.ParentRunID = &parent.Int64
		}
		if finished.Valid {
			row.FinishedAt = &finished.String
		}
		rows = append(rows, row)
	}
	return rows, result.Err()
}

func latestAudit(ctx context.Context, path string) (json.RawMessage, error) {
	store, err := openSweep(path)
	if errors.Is(err, errNoSweep) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer store.Close()
	if !tableExists(ctx, store, "sweep_audits") {
		return nil, nil
	}
	var raw string
	err = store.QueryRowContext(ctx, `SELECT audit_json FROM sweep_audits ORDER BY id DESC LIMIT 1`).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !json.Valid([]byte(raw)) {
		return nil, nil
	}
	return json.RawMessage(raw), nil
}

// fresh reports whether a running sweep's heartbeat is recent enough to trust.
func (r *sweepRun) fresh(now time.Time) bool {
	if r == nil || r.State != "running" {
		return false
	}
	beat, err := time.Parse(time.RFC3339Nano, r.HeartbeatAt)
	return err == nil && now.Sub(beat) < heartbeatStale
}

func activitySince(ctx context.Context, path string, after int64, tail int) ([]activityRow, error) {
	rows := []activityRow{}
	store, err := openSweep(path)
	if errors.Is(err, errNoSweep) {
		return rows, nil
	}
	if err != nil {
		return nil, err
	}
	defer store.Close()
	columns := `id, run_id, at, round, worker, kind, summary, detail, tool, target, artifact_ids, invocation_id, is_error`
	query, args := `SELECT `+columns+` FROM sweep_activity WHERE id > ? ORDER BY id LIMIT 200`, []any{after}
	if after == 0 && tail > 0 {
		query = `SELECT ` + columns + ` FROM (SELECT ` + columns + ` FROM sweep_activity ORDER BY id DESC LIMIT ?) ORDER BY id`
		args = []any{min(tail, 200)}
	}
	result, err := store.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer result.Close()
	for result.Next() {
		var row activityRow
		var artifacts string
		var invocation sql.NullInt64
		if err := result.Scan(&row.ID, &row.RunID, &row.At, &row.Round, &row.Worker, &row.Kind, &row.Summary, &row.Detail,
			&row.Tool, &row.Target, &artifacts, &invocation, &row.IsError); err != nil {
			return nil, err
		}
		if !json.Valid([]byte(artifacts)) {
			artifacts = "[]"
		}
		row.ArtifactIDs = json.RawMessage(artifacts)
		if invocation.Valid {
			row.InvocationID = &invocation.Int64
		}
		rows = append(rows, row)
	}
	return rows, result.Err()
}

func invocations(ctx context.Context, path string) ([]invocationRow, error) {
	rows := []invocationRow{}
	store, err := openSweep(path)
	if errors.Is(err, errNoSweep) {
		return rows, nil
	}
	if err != nil {
		return nil, err
	}
	defer store.Close()
	result, err := store.QueryContext(ctx, `SELECT id, run_id, round, role, engine, started_at, finished_at,
		length(prompt_text), length(response_text), substr(error_text, 1, 200) FROM invocation_records ORDER BY id DESC LIMIT 100`)
	if err != nil {
		return nil, err
	}
	defer result.Close()
	for result.Next() {
		var row invocationRow
		var run sql.NullInt64
		if err := result.Scan(&row.ID, &run, &row.Round, &row.Role, &row.Engine, &row.StartedAt, &row.FinishedAt,
			&row.PromptBytes, &row.ReplyBytes, &row.ErrorText); err != nil {
			return nil, err
		}
		if run.Valid {
			row.RunID = &run.Int64
		}
		rows = append(rows, row)
	}
	return rows, result.Err()
}

func invocation(ctx context.Context, path string, id int64) (*invocationRow, error) {
	store, err := openSweep(path)
	if errors.Is(err, errNoSweep) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer store.Close()
	var row invocationRow
	var run sql.NullInt64
	err = store.QueryRowContext(ctx, `SELECT id, run_id, round, role, engine, started_at, finished_at, prompt_text,
		response_text, error_text FROM invocation_records WHERE id = ?`, id).Scan(&row.ID, &run, &row.Round, &row.Role,
		&row.Engine, &row.StartedAt, &row.FinishedAt, &row.PromptText, &row.ResponseText, &row.ErrorText)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if run.Valid {
		row.RunID = &run.Int64
	}
	row.PromptBytes, row.ReplyBytes = len(row.PromptText), len(row.ResponseText)
	return &row, nil
}

func writeJSON(w http.ResponseWriter, code int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(value)
}

// askGuard allows one in-flight question per case, so a double click cannot spend two engine calls.
type askGuard struct {
	mu   sync.Mutex
	busy map[string]bool
}

func (g *askGuard) acquire(slug string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.busy[slug] {
		return false
	}
	g.busy[slug] = true
	return true
}

func (g *askGuard) release(slug string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.busy, slug)
}

func (routes *caseRoutes) registerSweeps(mux *http.ServeMux, host string) {
	options := *routes.options
	guard := &askGuard{busy: map[string]bool{}}
	auditGuard := &askGuard{busy: map[string]bool{}}
	caseOf := func(w http.ResponseWriter, r *http.Request, slug string) (string, bool) {
		if slug != "legacy" && !db.ValidSlug(slug) {
			reply(w, nil, intake.ErrInvalid)
			return "", false
		}
		return slug, true
	}

	mux.HandleFunc("GET /api/cases/{slug}/runs", func(w http.ResponseWriter, r *http.Request) {
		slug, ok := caseOf(w, r, r.PathValue("slug"))
		if !ok {
			return
		}
		rows, err := recentRuns(r.Context(), options.sweepPath(slug), 20)
		replyValue(w, rows, err)
	})
	mux.HandleFunc("GET /api/cases/{slug}/sweep", func(w http.ResponseWriter, r *http.Request) {
		slug, ok := caseOf(w, r, r.PathValue("slug"))
		if !ok {
			return
		}
		run, err := latestRun(r.Context(), options.sweepPath(slug))
		if err != nil {
			reply(w, nil, err)
			return
		}
		fresh := run.fresh(time.Now())
		running := options.Sweeps != nil && options.Sweeps.Running(slug)
		writeJSON(w, http.StatusOK, map[string]any{"run": run, "active": running || fresh,
			"stale": run != nil && run.State == "running" && !fresh && !running})
	})
	mux.HandleFunc("POST /api/cases/{slug}/sweep", func(w http.ResponseWriter, r *http.Request) {
		slug, ok := caseOf(w, r, r.PathValue("slug"))
		if !ok {
			return
		}
		var request intake.Sweep
		if !decode(w, r, &request, host) {
			return
		}
		if _, err := request.Args(); err != nil {
			reply(w, nil, err)
			return
		}
		if options.Sweeps == nil {
			http.Error(w, "Recon sweeps are not enabled on this dashboard.", http.StatusServiceUnavailable)
			return
		}
		if run, err := latestRun(r.Context(), options.sweepPath(slug)); err == nil && run.fresh(time.Now()) {
			http.Error(w, "A recon sweep is already running in this case.", http.StatusConflict)
			return
		}
		if err := options.Sweeps.Start(slug, request); err != nil {
			if errors.Is(err, intake.ErrSweepRunning) {
				http.Error(w, "A recon sweep is already running in this case.", http.StatusConflict)
				return
			}
			reply(w, nil, err)
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]bool{"started": true})
	})
	mux.HandleFunc("POST /api/cases/{slug}/sweep/resume", func(w http.ResponseWriter, r *http.Request) {
		slug, ok := caseOf(w, r, r.PathValue("slug"))
		if !ok {
			return
		}
		var request intake.SweepResume
		if !decode(w, r, &request, host) {
			return
		}
		if _, err := request.Args(); err != nil {
			reply(w, nil, err)
			return
		}
		if options.Sweeps == nil {
			http.Error(w, "Recon sweeps are not enabled on this dashboard.", http.StatusServiceUnavailable)
			return
		}
		resumer, ok := options.Sweeps.(SweepResumer)
		if !ok {
			http.Error(w, "Recon sweep resume is not enabled on this dashboard.", http.StatusServiceUnavailable)
			return
		}
		if options.Sweeps.Running(slug) {
			http.Error(w, "A recon sweep is already running in this case.", http.StatusConflict)
			return
		}
		if run, err := latestRun(r.Context(), options.sweepPath(slug)); err == nil && run.fresh(time.Now()) {
			http.Error(w, "A recon sweep is already running in this case.", http.StatusConflict)
			return
		}
		if err := resumer.Resume(slug, request); err != nil {
			if errors.Is(err, intake.ErrSweepRunning) {
				http.Error(w, "A recon sweep is already running in this case.", http.StatusConflict)
				return
			}
			reply(w, nil, err)
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]bool{"resumed": true})
	})
	mux.HandleFunc("POST /api/cases/{slug}/sweep/stop", func(w http.ResponseWriter, r *http.Request) {
		slug, ok := caseOf(w, r, r.PathValue("slug"))
		if !ok {
			return
		}
		var empty struct{}
		if !decode(w, r, &empty, host) {
			return
		}
		if options.Sweeps == nil {
			http.Error(w, "Recon sweeps are not enabled on this dashboard.", http.StatusServiceUnavailable)
			return
		}
		if err := options.Sweeps.Stop(r.Context(), slug); err != nil {
			reply(w, nil, err)
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]bool{"stop_requested": true})
	})
	mux.HandleFunc("GET /api/cases/{slug}/activity", func(w http.ResponseWriter, r *http.Request) {
		slug, ok := caseOf(w, r, r.PathValue("slug"))
		if !ok {
			return
		}
		after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
		tail, _ := strconv.Atoi(r.URL.Query().Get("tail"))
		rows, err := activitySince(r.Context(), options.sweepPath(slug), max(after, 0), tail)
		replyValue(w, rows, err)
	})
	mux.HandleFunc("GET /api/cases/{slug}/invocations", func(w http.ResponseWriter, r *http.Request) {
		slug, ok := caseOf(w, r, r.PathValue("slug"))
		if !ok {
			return
		}
		rows, err := invocations(r.Context(), options.sweepPath(slug))
		replyValue(w, rows, err)
	})
	mux.HandleFunc("GET /api/cases/{slug}/invocations/{id}", func(w http.ResponseWriter, r *http.Request) {
		slug, ok := caseOf(w, r, r.PathValue("slug"))
		if !ok {
			return
		}
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil || id < 1 {
			reply(w, nil, intake.ErrInvalid)
			return
		}
		row, err := invocation(r.Context(), options.sweepPath(slug), id)
		if err == nil && row == nil {
			http.NotFound(w, r)
			return
		}
		replyValue(w, row, err)
	})
	mux.HandleFunc("POST /api/cases/{slug}/ask", func(w http.ResponseWriter, r *http.Request) {
		slug, ok := caseOf(w, r, r.PathValue("slug"))
		if !ok {
			return
		}
		var input struct {
			Question   string `json:"question"`
			Invocation int64  `json:"invocation"`
			Engine     string `json:"engine"`
		}
		if !decode(w, r, &input, host) {
			return
		}
		question := strings.TrimSpace(input.Question)
		if question == "" || len([]rune(question)) > intake.MaxAskQuestion || input.Invocation < 0 {
			http.Error(w, fmt.Sprintf("Enter a question of up to %d characters.", intake.MaxAskQuestion), http.StatusBadRequest)
			return
		}
		if input.Engine != "" && !intake.ValidEngine(input.Engine) {
			reply(w, nil, intake.ErrInvalid)
			return
		}
		if !guard.acquire(slug) {
			http.Error(w, "A question about this case is already being answered.", http.StatusTooManyRequests)
			return
		}
		defer guard.release(slug)
		result, err := routes.backend.Ask(r.Context(), slug, question, input.Invocation, input.Engine)
		reply(w, result, err)
	})
	mux.HandleFunc("GET /api/cases/{slug}/watch", func(w http.ResponseWriter, r *http.Request) {
		slug, ok := caseOf(w, r, r.PathValue("slug"))
		if !ok {
			return
		}
		dir := options.caseDir(slug)
		running := options.Watches != nil && options.Watches.Running(slug)
		writeJSON(w, http.StatusOK, map[string]any{
			"active": running,
			"state":  readWatchState(dir),
			"alerts": readAlertsTail(dir, 50),
		})
	})
	mux.HandleFunc("POST /api/cases/{slug}/watch", func(w http.ResponseWriter, r *http.Request) {
		slug, ok := caseOf(w, r, r.PathValue("slug"))
		if !ok {
			return
		}
		var request intake.Watch
		if !decode(w, r, &request, host) {
			return
		}
		if _, err := request.Args(); err != nil {
			reply(w, nil, err)
			return
		}
		if options.Watches == nil {
			http.Error(w, "Continuous watch is not enabled on this dashboard.", http.StatusServiceUnavailable)
			return
		}
		if err := options.Watches.Start(slug, request); err != nil {
			if errors.Is(err, intake.ErrWatchRunning) {
				http.Error(w, "A continuous watcher is already running in this case.", http.StatusConflict)
				return
			}
			reply(w, nil, err)
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]bool{"started": true})
	})
	mux.HandleFunc("POST /api/cases/{slug}/watch/stop", func(w http.ResponseWriter, r *http.Request) {
		slug, ok := caseOf(w, r, r.PathValue("slug"))
		if !ok {
			return
		}
		var empty struct{}
		if !decode(w, r, &empty, host) {
			return
		}
		if options.Watches == nil {
			http.Error(w, "Continuous watch is not enabled on this dashboard.", http.StatusServiceUnavailable)
			return
		}
		if err := options.Watches.Stop(r.Context(), slug); err != nil {
			reply(w, nil, err)
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]bool{"stop_requested": true})
	})
	mux.HandleFunc("GET /api/cases/{slug}/alerts", func(w http.ResponseWriter, r *http.Request) {
		slug, ok := caseOf(w, r, r.PathValue("slug"))
		if !ok {
			return
		}
		writeJSON(w, http.StatusOK, readAlertsTail(options.caseDir(slug), 100))
	})
	mux.HandleFunc("GET /api/cases/{slug}/exchanges", func(w http.ResponseWriter, r *http.Request) {
		slug, ok := caseOf(w, r, r.PathValue("slug"))
		if !ok {
			return
		}
		type reportBackend interface {
			Exchanges(context.Context, string, int) (json.RawMessage, error)
		}
		rb, ok := routes.backend.(reportBackend)
		if !ok {
			http.Error(w, "HTTP receipts are unavailable.", http.StatusNotFound)
			return
		}
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		result, err := rb.Exchanges(r.Context(), slug, limit)
		reply(w, result, err)
	})
	mux.HandleFunc("GET /api/cases/{slug}/findings/{id}/report", func(w http.ResponseWriter, r *http.Request) {
		slug, ok := caseOf(w, r, r.PathValue("slug"))
		if !ok {
			return
		}
		findingID := r.PathValue("id")
		if !nodeID.MatchString(findingID) {
			reply(w, nil, intake.ErrInvalid)
			return
		}
		type reportBackend interface {
			FindingReport(context.Context, string, string) (json.RawMessage, error)
		}
		rb, ok := routes.backend.(reportBackend)
		if !ok {
			http.Error(w, "Finding report export is unavailable.", http.StatusNotFound)
			return
		}
		raw, err := rb.FindingReport(r.Context(), slug, findingID)
		if err != nil {
			reply(w, nil, err)
			return
		}
		var doc struct {
			Markdown string `json:"markdown"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			http.Error(w, "Malformed finding report.", http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		if r.URL.Query().Get("download") == "1" {
			w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="ghostrecon-finding-%s.md"`, findingID[:12]))
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(doc.Markdown))
	})
	mux.HandleFunc("GET /api/cases/{slug}/chains", func(w http.ResponseWriter, r *http.Request) {
		slug, ok := caseOf(w, r, r.PathValue("slug"))
		if !ok {
			return
		}
		cb, ok := routes.backend.(correlateBackend)
		if !ok {
			http.Error(w, "Exposure chain correlation is unavailable.", http.StatusNotFound)
			return
		}
		result, err := cb.Correlate(r.Context(), slug)
		reply(w, result, err)
	})
	mux.HandleFunc("GET /api/cases/{slug}/audit", func(w http.ResponseWriter, r *http.Request) {
		slug, ok := caseOf(w, r, r.PathValue("slug"))
		if !ok {
			return
		}
		if r.URL.Query().Get("fresh") != "1" {
			if cached, err := latestAudit(r.Context(), options.sweepPath(slug)); err == nil && len(cached) > 0 {
				reply(w, cached, nil)
				return
			}
		}
		ab, ok := routes.backend.(auditBackend)
		if !ok {
			http.Error(w, "Coverage audit is unavailable.", http.StatusNotFound)
			return
		}
		result, err := ab.Audit(r.Context(), slug, false, "", "")
		reply(w, result, err)
	})
	mux.HandleFunc("POST /api/cases/{slug}/audit", func(w http.ResponseWriter, r *http.Request) {
		slug, ok := caseOf(w, r, r.PathValue("slug"))
		if !ok {
			return
		}
		var input struct {
			LLM    bool   `json:"llm"`
			Engine string `json:"engine"`
			Model  string `json:"model"`
		}
		if !decode(w, r, &input, host) {
			return
		}
		if input.Engine != "" && !intake.ValidEngine(input.Engine) {
			reply(w, nil, intake.ErrInvalid)
			return
		}
		model := strings.TrimSpace(input.Model)
		if model != "" && !intake.ValidModel(model) {
			reply(w, nil, intake.ErrInvalid)
			return
		}
		ab, ok := routes.backend.(auditBackend)
		if !ok {
			http.Error(w, "Coverage audit is unavailable.", http.StatusNotFound)
			return
		}
		if input.LLM {
			if !auditGuard.acquire(slug) {
				http.Error(w, "An LLM audit for this case is already running.", http.StatusTooManyRequests)
				return
			}
			defer auditGuard.release(slug)
		}
		result, err := ab.Audit(r.Context(), slug, input.LLM, input.Engine, model)
		reply(w, result, err)
	})
	mux.HandleFunc("GET /api/cases/{slug}/brief", func(w http.ResponseWriter, r *http.Request) {
		slug, ok := caseOf(w, r, r.PathValue("slug"))
		if !ok {
			return
		}
		bb, ok := routes.backend.(briefBackend)
		if !ok {
			http.Error(w, "Case brief export is unavailable.", http.StatusNotFound)
			return
		}
		raw, err := bb.Brief(r.Context(), slug)
		if err != nil {
			reply(w, nil, err)
			return
		}
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		if r.URL.Query().Get("download") == "1" {
			w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="ghostrecon-brief-%s.md"`, slug))
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
	})
	mux.HandleFunc("GET /api/cases/{slug}/scope", func(w http.ResponseWriter, r *http.Request) {
		slug, ok := caseOf(w, r, r.PathValue("slug"))
		if !ok {
			return
		}
		result, err := routes.backend.ShowScope(r.Context(), slug)
		reply(w, result, err)
	})
	mux.HandleFunc("POST /api/cases/{slug}/scope", func(w http.ResponseWriter, r *http.Request) {
		slug, ok := caseOf(w, r, r.PathValue("slug"))
		if !ok {
			return
		}
		var edit intake.ScopeEdit
		if !decode(w, r, &edit, host) {
			return
		}
		result, err := routes.backend.EditScope(r.Context(), slug, edit)
		reply(w, result, err)
	})
	mux.HandleFunc("GET /api/stream", func(w http.ResponseWriter, r *http.Request) {
		slug, ok := caseOf(w, r, r.URL.Query().Get("case"))
		if !ok {
			return
		}
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
			return
		}
		lastID, err := strconv.ParseInt(r.Header.Get("Last-Event-ID"), 10, 64)
		if err != nil || lastID < 0 {
			lastID, _ = strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
			lastID = max(lastID, 0)
		}
		// The server's write timeout would cut a long-lived stream; EventSource reconnects anyway,
		// but clearing the deadline keeps the feed steady while a sweep runs.
		_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprint(w, ": connected\n\n")
		flusher.Flush()
		path := options.sweepPath(slug)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for tick := 1; ; tick++ {
			select {
			case <-r.Context().Done():
				return
			case <-ticker.C:
			}
			rows, err := activitySince(r.Context(), path, lastID, 0)
			if err != nil {
				return // EventSource reconnects with its last delivered event ID.
			}
			for _, row := range rows {
				data, _ := json.Marshal(row)
				fmt.Fprintf(w, "id: %d\ndata: %s\n\n", row.ID, data)
				lastID = row.ID
			}
			if len(rows) == 0 && tick%15 == 0 {
				fmt.Fprint(w, ": keepalive\n\n")
			}
			flusher.Flush()
		}
	})
}
