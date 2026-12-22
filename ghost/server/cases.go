package server

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"regexp"
	"sync"

	"ghostrecon/db"
	"ghostrecon/intake"
)

type Point struct {
	X *float64 `json:"x"`
	Y *float64 `json:"y"`
}

type Layout struct {
	Positions map[string]Point `json:"positions"`
	Reset     bool             `json:"reset"`
}

type CaseBackend interface {
	Backend
	CaseIndex(context.Context) (json.RawMessage, error)
	CreateCase(context.Context, db.Case) (json.RawMessage, error)
	SnapshotCase(context.Context, string) (json.RawMessage, error)
	RunCase(context.Context, string, intake.Run) (json.RawMessage, error)
	TriageCase(context.Context, string, string, string, bool) (json.RawMessage, error)
	RevealCase(context.Context, string, string) (json.RawMessage, error)
	SaveLayout(context.Context, string, []byte) (json.RawMessage, error)
	Ask(context.Context, string, string, int64, string) (json.RawMessage, error)
	ShowScope(context.Context, string) (json.RawMessage, error)
	EditScope(context.Context, string, intake.ScopeEdit) (json.RawMessage, error)
}

type caseRoutes struct {
	backend CaseBackend
	index   *db.Store
	mu      sync.Mutex
	options *Options // nil: sweep, activity and transcript routes are off
}

func NewWithCases(backend CaseBackend, host string, index *db.Store) http.Handler {
	return newHandler(backend, host, &caseRoutes{backend: backend, index: index})
}

func (routes *caseRoutes) refresh(ctx context.Context) error {
	data, err := routes.backend.CaseIndex(ctx)
	if err != nil {
		return err
	}
	var index db.Index
	if err := json.Unmarshal(data, &index); err != nil {
		return err
	}
	return routes.index.Replace(ctx, index)
}

var nodeID = regexp.MustCompile("^[a-f0-9]{64}$")

func (p Point) valid() bool {
	return p.X != nil && p.Y != nil && math.Abs(*p.X) <= 100000 && math.Abs(*p.Y) <= 100000
}

func (routes *caseRoutes) register(mux *http.ServeMux, host string) {
	if routes.options != nil {
		routes.registerSweeps(mux, host)
	}
	mux.HandleFunc("GET /api/cases", func(w http.ResponseWriter, r *http.Request) {
		routes.mu.Lock()
		defer routes.mu.Unlock()
		err := routes.refresh(r.Context())
		if err != nil {
			reply(w, nil, err)
			return
		}
		rows, err := routes.index.Cases(r.Context())
		replyValue(w, rows, err)
	})
	mux.HandleFunc("POST /api/cases", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Slug        string   `json:"slug"`
			CaseType    string   `json:"case_type"`
			Title       string   `json:"title"`
			Description string   `json:"description"`
			Tags        []string `json:"tags"`
		}
		if !decode(w, r, &input, host) {
			return
		}
		if !db.ValidSlug(input.Slug) || (input.CaseType != "cti-campaign" && input.CaseType != "client-surface") {
			reply(w, nil, intake.ErrInvalid)
			return
		}
		result, err := routes.backend.CreateCase(r.Context(), db.Case{Slug: input.Slug, CaseType: input.CaseType,
			Title: input.Title, Description: input.Description, Tags: input.Tags})
		if err != nil {
			reply(w, result, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		w.Write(result)
	})
	mux.HandleFunc("GET /api/cases/{slug}/overlaps", func(w http.ResponseWriter, r *http.Request) {
		slug := r.PathValue("slug")
		if !db.ValidSlug(slug) {
			reply(w, nil, intake.ErrInvalid)
			return
		}
		routes.mu.Lock()
		defer routes.mu.Unlock()
		if err := routes.refresh(r.Context()); err != nil {
			reply(w, nil, err)
			return
		}
		list, err := routes.index.Cases(r.Context())
		if err != nil {
			reply(w, nil, err)
			return
		}
		for _, item := range list {
			if item.Slug == slug {
				alerts, err := routes.index.Overlaps(r.Context(), slug)
				replyValue(w, alerts, err)
				return
			}
		}
		http.NotFound(w, r)
	})
	mux.HandleFunc("POST /api/tasks/{id}/layout", func(w http.ResponseWriter, r *http.Request) {
		slug := r.PathValue("id")
		var input Layout
		if !decode(w, r, &input, host) {
			return
		}
		if (slug != "legacy" && !db.ValidSlug(slug)) || input.Positions == nil {
			reply(w, nil, intake.ErrInvalid)
			return
		}
		for key, point := range input.Positions {
			if !nodeID.MatchString(key) || !point.valid() {
				reply(w, nil, intake.ErrInvalid)
				return
			}
		}
		raw, err := json.Marshal(input)
		if err != nil {
			reply(w, nil, err)
			return
		}
		result, err := routes.backend.SaveLayout(r.Context(), slug, raw)
		reply(w, result, err)
	})
}

func replyValue(w http.ResponseWriter, data any, err error) {
	if err != nil {
		reply(w, nil, err)
		return
	}
	raw, err := json.Marshal(data)
	reply(w, raw, err)
}
