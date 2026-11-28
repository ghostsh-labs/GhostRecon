package server

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"

	"ghost/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func (s *Server) handlePrograms(w http.ResponseWriter, r *http.Request) {
	programs, err := s.d.Programs(r.Context())
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "Could not read program registry."})
		return
	}
	writeJSON(w, 200, programs)
}

func (s *Server) handleLinkProgram(w http.ResponseWriter, r *http.Request) {
	task, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || task <= 0 {
		http.NotFound(w, r)
		return
	}
	content, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if content != "application/json" {
		writeJSON(w, 415, map[string]string{"error": "Use application/json."})
		return
	}
	var choice db.ProgramChoice
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&choice); err != nil || dec.Decode(new(any)) != io.EOF {
		writeJSON(w, 400, map[string]string{"error": "Invalid program selection."})
		return
	}
	ctx := r.Context()
	err = pgx.BeginFunc(ctx, s.d.Pool, func(tx pgx.Tx) error { return db.LinkProgram(ctx, tx, task, choice) })
	var pe *pgconn.PgError
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, db.ErrProgramInput):
		writeJSON(w, 400, map[string]string{"error": err.Error()})
	case errors.Is(err, pgx.ErrNoRows):
		writeJSON(w, 404, map[string]string{"error": "Task or registry entry unavailable."})
	case errors.Is(err, db.ErrStaleProgram):
		writeJSON(w, 409, map[string]string{"error": err.Error()})
	case errors.As(err, &pe) && pe.Code == "23505":
		writeJSON(w, 409, map[string]string{"error": "Reference already registered. Select its existing program."})
	default:
		writeJSON(w, 500, map[string]string{"error": "Could not save program association."})
	}
}
