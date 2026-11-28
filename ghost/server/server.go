// Package server is GHOST's localhost HTTP surface: a JSON API and the embedded
// observation dashboard (SSE over the activity table). Binds 127.0.0.1 only.
package server

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"ghost/agent"
	"ghost/db"
	"ghost/engine"
	"ghost/intake"
)

//go:embed ui/dashboard.html
var dashboardHTML []byte

//go:embed ui/*.js ui/*.css
var uiAssets embed.FS

// Server holds the data layer and the route mux.
type Server struct {
	d     *db.DB
	mux   *http.ServeMux
	iters *iterationTracker
	asks  *askGuard
	// calibrationFile is the dedup calibration pairs JSON the labeling view edits.
	calibrationFile string
	calibrationMu   sync.Mutex
}

// runIteration performs one engine iteration. Tests replace it with a stub; production
// always calls engine.RunOnce unchanged.
var runIteration = func(ctx context.Context, d *db.DB, taskID int64) error {
	return engine.RunOnce(ctx, d, agent.Claude, taskID)
}

// runSweep runs one recon sweep (many internal rounds). Tests replace it with a stub;
// production always calls engine.RunReconSweep unchanged.
var runSweep = func(ctx context.Context, d *db.DB, taskID int64) error {
	return engine.RunReconSweep(ctx, d, agent.Claude, taskID)
}

// New builds the server over a db handle.
func New(d *db.DB) *Server {
	s := &Server{d: d, mux: http.NewServeMux(), iters: newIterationTracker(), asks: newAskGuard()}
	s.mux.HandleFunc("GET /", s.handleIndex)
	ui, _ := fs.Sub(uiAssets, "ui")
	assets := http.FileServer(http.FS(ui))
	for _, name := range uiAssetNames {
		s.mux.Handle("GET /"+name, noCache(assets))
	}
	s.mux.HandleFunc("GET /api/tasks", s.handleTasks)
	s.mux.HandleFunc("GET /api/programs", s.handlePrograms)
	s.mux.Handle("POST /api/tasks/{id}/program", requireSameOriginJSON(s.handleLinkProgram))
	s.mux.HandleFunc("GET /api/tasks/{id}/records/{source}", s.handleRecords)
	s.mux.HandleFunc("GET /api/tasks/{id}/records/{source}/{record}", s.handleRecords)
	s.mux.HandleFunc("GET /api/tasks/{id}/edges", s.handleEdges)
	s.mux.Handle("POST /api/intake", requireSameOriginJSON(s.handleIntake))
	s.mux.Handle("POST /api/intake/parse", requireSameOriginJSON(s.handleIntakeParse))
	s.mux.Handle("POST /api/tasks/{id}/run", requireSameOriginJSON(s.handleRun))
	s.mux.Handle("POST /api/tasks/{id}/findings/{finding}/accept", requireSameOriginJSON(s.handleAcceptFinding))
	s.mux.Handle("POST /api/tasks/{id}/ask", requireSameOriginJSON(s.handleAsk))
	s.mux.Handle("POST /api/tasks/{id}/headers", requireSameOriginJSON(s.handleHeaders))
	s.mux.HandleFunc("GET /api/calibration", s.handleCalibration)
	s.mux.Handle("POST /api/calibration/pairs/{id}/label", requireSameOriginJSON(s.handleCalibrationLabel))
	s.mux.HandleFunc("GET /api/state", s.handleState)
	s.mux.HandleFunc("GET /api/stream", s.handleStream)
	return s
}

// handleRun starts one engine iteration (plan + work the top intent) for a task in
// the background; its activity streams to the dashboard. Returns 202 once started.
//
// Before answering 202 it reports, synchronously, the refusals the operator can act
// on: a missing task, and, in live mode, a task with no saved target. This is a
// read-only preflight for reporting only. The Phase 1 gate itself stays in
// engine.RunOnce (engine.go, "live step requires a recorded task target") and still
// refuses on its own; this code neither replaces nor relaxes it. Any later stop
// reason is written to the task's activity so it appears in Worker output.
func (s *Server) handleRun(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if id == 0 {
		writeJSON(w, 400, map[string]string{"error": "task id required"})
		return
	}
	// Run mode: "" or "step" = one engine.RunOnce (the default, unchanged); "recon" =
	// a recon sweep (engine.RunReconSweep). A malformed body is treated as a single step.
	var body struct {
		Mode string `json:"mode"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body)
	sweep := body.Mode == "recon"
	if body.Mode != "" && body.Mode != "step" && body.Mode != "recon" {
		writeJSON(w, 400, map[string]string{"error": "unknown run mode: " + body.Mode})
		return
	}
	expID, _, _, err := s.d.TaskContext(r.Context(), id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, 404, map[string]string{"error": "Task not found."})
		return
	}
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "Could not read the task."})
		return
	}
	if expID == 0 {
		writeJSON(w, 409, map[string]string{"error": "Step refused: this task has no exploration record."})
		return
	}
	if agent.LiveFetch {
		targets, err := s.d.TaskTargets(r.Context(), id)
		if err != nil {
			writeJSON(w, 500, map[string]string{"error": "Step refused: could not read the saved task targets."})
			return
		}
		if len(targets) == 0 {
			writeJSON(w, 409, map[string]string{"error": "Live step refused: this task has no saved task target, " +
				"so GHOST will not send requests for it. Create a task whose goal names a specific in-scope host."})
			return
		}
	}
	// A live iteration chains several engine calls (plan, probe-plan, analyze) plus
	// rate-limited fetches; give it room, and let the engine persist its end state even
	// if this deadline is hit. A recon sweep loops many rounds, so it gets far longer —
	// its own safety ceilings (rounds/requests) are the real bound, not this deadline.
	budget := 12 * time.Minute
	if agent.LiveFetch {
		budget = 30 * time.Minute
	}
	if sweep {
		budget = 2 * time.Hour
	}
	// One iteration per task at a time. A second request while one is in flight is
	// refused rather than started alongside it.
	iterID, ok := s.iters.start(expID)
	if !ok {
		writeJSON(w, 409, map[string]any{"error": "Step refused: an iteration is already running for this task.",
			"running_iteration_id": iterID})
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), budget)
		defer cancel()
		// Transcript recording only: the scope lets the CLI adapter store each call's
		// exact input/output and lets new nodes be linked to this iteration. RunOnce
		// is called exactly as before and never reads it.
		ctx = agent.WithIteration(ctx, s.d, db.IterationScope{TaskID: id, ExplorationID: expID, IterationID: iterID})
		run := runIteration
		if sweep {
			run = runSweep
		}
		err := run(ctx, s.d, id)
		// A recon sweep that stops at a safety ceiling is a notice, not a failure: the
		// sweep already logged the warning to Activity; record it so Attention shows it
		// without flagging an error.
		var ceil *engine.CeilingStop
		if errors.As(err, &ceil) {
			s.iters.finishNotice(expID, iterID, ceil.Reason)
		} else {
			if err != nil {
				log.Printf("[engine] task %d: %v", id, err)
				lctx, lcancel := context.WithTimeout(context.Background(), 15*time.Second)
				_, _ = s.d.LogActivity(lctx, db.Activity{ExplorationID: expID, Worker: "system", Kind: "error",
					IsError: true, Summary: "step stopped: " + err.Error()})
				lcancel()
			}
			s.iters.finish(expID, iterID, err)
		}
	}()
	writeJSON(w, 202, map[string]any{"status": "running", "iteration_id": iterID})
}

// Handler returns the http.Handler to serve. Every POST route is registered behind
// requireSameOriginJSON.
func (s *Server) Handler() http.Handler { return s.mux }

// crossOrigin refuses requests a browser marks as coming from another origin
// (Sec-Fetch-Site, or an Origin that differs from Host).
var crossOrigin = http.NewCrossOriginProtection()

// requireSameOriginJSON blocks cross-site request forgery against the local API.
// Cross-origin requests are refused with 403. A POST must also carry
// application/json: a page on another site cannot send that type without a CORS
// preflight, which this server never approves. That covers browsers that send no
// fetch metadata.
func requireSameOriginJSON(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := crossOrigin.Check(r); err != nil {
			writeJSON(w, 403, map[string]string{"error": "Cross-origin request refused."})
			return
		}
		if media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); media != "application/json" {
			writeJSON(w, 415, map[string]string{"error": "Use application/json."})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	setNoCache(w)
	_, _ = w.Write(dashboardHTML)
}

// uiAssetNames are the embedded UI files served next to the dashboard page.
var uiAssetNames = []string{"task-console.js", "workspace.js", "program-identity.js", "run-control.js", "d3-force.bundle.js", "lineage-graph.js", "calibration.js", "dashboard.css"}

// The UI is embedded in the binary, so a deploy changes it without changing its URL.
// The page and its assets are never cached: a normal refresh always loads the running
// binary's UI (they are small and served from localhost).
func setNoCache(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
}

func noCache(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setNoCache(w)
		h.ServeHTTP(w, r)
	})
}

func (s *Server) handleTasks(w http.ResponseWriter, r *http.Request) {
	tasks, err := s.d.ListTasks(r.Context())
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, tasks)
}

// handleIntakeParse is the "better way to get it in there": the operator pastes the
// program's policy text and/or its exported scope CSV, and this returns what GHOST
// extracted — ready-to-use in-scope entries, suggested rules (each traced to the exact
// phrase that triggered it), and any in-scope asset GHOST has no tester for. Pure
// parsing: it writes nothing and is purely a preview for the New Task form, which the
// operator still reviews and edits before POSTing /api/intake.
func (s *Server) handleIntakeParse(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Policy string `json:"policy"`
		CSV    string `json:"csv"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad json: " + err.Error()})
		return
	}
	resp := map[string]any{"in_scope": []string{}, "unsupported": []intake.UnsupportedAsset{}, "suggested_rules": []intake.SuggestedRule{}}
	if strings.TrimSpace(req.CSV) != "" {
		parsed, err := intake.ParseScopeCSV(strings.NewReader(req.CSV))
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": "scope CSV: " + err.Error()})
			return
		}
		resp["in_scope"] = parsed.InScope
		resp["unsupported"] = parsed.Unsupported
		resp["skipped"] = parsed.Skipped
	}
	if strings.TrimSpace(req.Policy) != "" {
		resp["suggested_rules"] = intake.SuggestRules(req.Policy)
	}
	writeJSON(w, 200, resp)
}

// handleIntake creates a task from a program. The goal-gate runs inside
// intake.CreateTask; a gate failure is a 400 (operator-fixable), not a 500.
func (s *Server) handleIntake(w http.ResponseWriter, r *http.Request) {
	var p intake.Program
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&p); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad json: " + err.Error()})
		return
	}
	res, err := intake.CreateTask(r.Context(), s.d, p)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, res)
}

func (s *Server) handleState(w http.ResponseWriter, r *http.Request) {
	exp, _ := strconv.ParseInt(r.URL.Query().Get("exp"), 10, 64)
	if exp == 0 {
		writeJSON(w, 400, map[string]string{"error": "exp query param required"})
		return
	}
	goal, status, scope, err := s.d.DashboardBrief(r.Context(), exp)
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, 404, map[string]string{"error": "Task not found."})
		return
	}
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "could not read task goal"})
		return
	}
	nodes, err := s.d.Nodes(r.Context(), exp)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	cons, err := s.d.ListConstraints(r.Context(), exp)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "could not read task rules"})
		return
	}
	program, url, policy, err := s.d.ExplorationProgram(r.Context(), exp)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "could not read program brief"})
		return
	}
	findings, err := s.findings(r.Context(), exp)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "could not read finding reviews"})
		return
	}
	identity, err := s.d.TaskIdentity(r.Context(), exp)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "Could not read program identity."})
		return
	}
	headers, err := s.d.ExplorationHeaders(r.Context(), exp)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "could not read program headers"})
		return
	}
	iter := s.iters.status(exp)
	writeJSON(w, 200, map[string]any{
		"findings":                       findings,
		"live":                           agent.LiveFetch,
		"running_iteration_id":            iter.Running,
		"last_completed_iteration_id":     iter.LastCompleted,
		"last_completed_iteration_error":  iter.LastError,
		"last_completed_iteration_notice": iter.LastNotice,
		"identity":                       identity,
		"exploration_id":                 exp, "goal": goal, "nodes": nodes, "task_status": status, "scope": scope,
		"constraints": cons, "program": program, "program_url": url, "program_policy": policy,
		"program_headers": headers,
	})
}

// handleStream is the SSE feed: it polls the activity table once a second and
// pushes new rows (id > lastID) to the browser until the client disconnects.
func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	exp, _ := strconv.ParseInt(r.URL.Query().Get("exp"), 10, 64)
	if exp == 0 {
		http.Error(w, "exp query param required", 400)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", 500)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	fmt.Fprint(w, ": connected\n\n")
	flusher.Flush()

	ctx := r.Context()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	lastID, err := strconv.ParseInt(r.Header.Get("Last-Event-ID"), 10, 64)
	if err != nil || lastID < 0 {
		lastID = 0
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			acts, err := s.d.RecentActivity(ctx, exp, lastID, 200)
			if err != nil {
				return // EventSource reconnects with its last delivered event ID.
			}
			for _, a := range acts {
				b, _ := json.Marshal(a)
				fmt.Fprintf(w, "id: %d\ndata: %s\n\n", a.ID, b)
				lastID = a.ID
			}
			flusher.Flush()
		}
	}
}

// WithCalibrationFile sets the dedup calibration pairs file used by the labeling view.
func (s *Server) WithCalibrationFile(path string) *Server {
	s.calibrationFile = path
	return s
}
