package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/jackc/pgx/v5"

	"ghost/intake"
)

// handleHeaders replaces the researcher headers of the program behind a task:
// POST /api/tasks/{id}/headers {"headers":["Name: value", ...]}. An empty list clears
// them. Behind requireSameOriginJSON like every other POST. Headers identify the
// researcher; credential, session, routing and method headers are refused
// (intake.ValidateHeader, and the company_headers CHECK constraints).
func (s *Server) handleHeaders(w http.ResponseWriter, r *http.Request) {
	task, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || task < 1 {
		writeJSON(w, 400, map[string]string{"error": "valid task id required"})
		return
	}
	var body struct {
		Headers []string `json:"headers"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad json: " + err.Error()})
		return
	}
	headers, err := intake.ParseHeaderLines(body.Headers)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	err = s.d.ReplaceTaskHeaders(r.Context(), task, headers)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		writeJSON(w, 404, map[string]string{"error": "task or program unavailable"})
	case err != nil:
		writeJSON(w, 400, map[string]string{"error": "could not save program headers"})
	default:
		writeJSON(w, 200, map[string]any{"headers": headers})
	}
}
