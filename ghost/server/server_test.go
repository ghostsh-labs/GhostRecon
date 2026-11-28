package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ghost/agent"
)

func TestStateReportsWorkerMode(t *testing.T) {
	d, task := reviewFixture(t)
	h := New(d).Handler()
	original := agent.LiveFetch
	t.Cleanup(func() { agent.LiveFetch = original })
	for _, live := range []bool{false, true} {
		agent.LiveFetch = live
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/state?exp=%d", task.ExplorationID), nil))
		var state struct {
			Live *bool `json:"live"`
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &state) != nil || state.Live == nil || *state.Live != live {
			t.Fatalf("GET state with LiveFetch=%t returned %d %s", live, w.Code, w.Body.String())
		}
	}
}

// Keep the HTML entry point and the embedded assets it references in sync.
func TestDashboardAssets(t *testing.T) {
	handler := New(nil).Handler()
	page := httptest.NewRecorder()
	handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/", nil))
	for _, path := range []string{"/dashboard.css", "/task-console.js", "/workspace.js", "/run-control.js"} {
		if !strings.Contains(page.Body.String(), `"`+path+`"`) {
			t.Errorf("dashboard does not reference %s", path)
		}
		asset := httptest.NewRecorder()
		handler.ServeHTTP(asset, httptest.NewRequest(http.MethodGet, path, nil))
		if asset.Code != http.StatusOK || asset.Body.Len() == 0 {
			t.Errorf("GET %s returned %d with %d bytes", path, asset.Code, asset.Body.Len())
		}
	}
}
