package server

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"ghostrecon/db"
	"ghostrecon/intake"
)

type runStatus struct {
	State    string    `json:"state"`
	Source   string    `json:"source,omitempty"`
	Started  time.Time `json:"started,omitzero"`
	Finished time.Time `json:"finished,omitzero"`
	Message  string    `json:"message,omitempty"`
}

// Keep the latest dashboard run for each case for the lifetime of the server.
func registerRuns(mux *http.ServeMux, host string, backend Backend, cases *caseRoutes) {
	latest := make(map[string]runStatus)
	var mu sync.Mutex
	mux.HandleFunc("/api/runs", func(w http.ResponseWriter, r *http.Request) {
		slug := r.URL.Query().Get("case")
		if slug != "legacy" && !db.ValidSlug(slug) {
			http.Error(w, "Select a case before starting a run.", http.StatusBadRequest)
			return
		}
		switch r.Method {
		case http.MethodGet:
			mu.Lock()
			status, found := latest[slug]
			mu.Unlock()
			if !found {
				status.State = "idle"
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(status)
		case http.MethodPost:
			var request intake.Run
			if !decode(w, r, &request, host) {
				return
			}
			if _, err := request.Args(); err != nil {
				reply(w, nil, err)
				return
			}
			status := runStatus{State: "running", Source: request.Source, Started: time.Now().UTC()}
			mu.Lock()
			if latest[slug].State == "running" {
				mu.Unlock()
				http.Error(w, "A pivot is already running in this case.", http.StatusConflict)
				return
			}
			latest[slug] = status
			mu.Unlock()
			go func(job runStatus) {
				// Safety net only: the bridge applies its own, shorter run timeout and reports it.
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
				defer cancel()
				var err error
				if cases != nil {
					_, err = cases.backend.RunCase(ctx, slug, request)
				} else {
					_, err = backend.Run(ctx, request)
				}
				job.Finished = time.Now().UTC()
				job.State = "completed"
				if err != nil {
					job.State = "failed"
					job.Message = publicError(err)
				}
				mu.Lock()
				latest[slug] = job
				mu.Unlock()
			}(status)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusAccepted)
			json.NewEncoder(w).Encode(status)
		default:
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "Unsupported method", http.StatusMethodNotAllowed)
		}
	})
}
