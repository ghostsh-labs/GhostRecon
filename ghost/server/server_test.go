package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ghostrecon/intake"
)

type fixture struct {
	requests []intake.Run
}

func (f *fixture) Snapshot(context.Context) (json.RawMessage, error) {
	return json.RawMessage("{}"), nil
}

func (f *fixture) Run(_ context.Context, r intake.Run) (json.RawMessage, error) {
	f.requests = append(f.requests, r)
	return json.RawMessage("{}"), nil
}

func (f *fixture) Triage(context.Context, string, string, bool) (json.RawMessage, error) {
	return json.RawMessage("{}"), nil
}

func TestDashboardAssets(t *testing.T) {
	host := "127.0.0.1:8787"
	handler := New(&fixture{}, host)
	for _, item := range []struct{ path, content string }{
		{"/", "GhostRecon"}, {"/", "graph-search"}, {"/", "graph-kind"}, {"/ui/dashboard.css", ".panel"}, {"/ui/workspace.js", "renderGraph"},
		{"/ui/lineage-graph.js", "renderGraph"}, {"/ui/run-control.js", "bindRun"},
		{"/ui/task-console.js", "renderFindings"}, {"/ui/sweep-control.js", "bindSweep"},
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest("GET", "http://"+host+item.path, nil))
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), item.content) {
			t.Errorf("%s returned %d or missing content", item.path, rec.Code)
		}
	}
}

func TestInvestigationGate(t *testing.T) {
	host := "127.0.0.1:8787"
	backend := &fixture{}
	handler := New(backend, host)
	for _, item := range []struct {
		origin, requestHost, body string
		code                      int
	}{
		{"https://external.test", host, "{\"mode\":\"active\"}", 403},
		{"http://" + host, "external.test", "{\"mode\":\"active\"}", 403},
		{"http://" + host, host, "{\"source\":\"tls\",\"kind\":\"domain\",\"seed\":\"example.test\"}", 400},
		{"http://" + host, host, "{\"source\":\"ct\",\"kind\":\"domain\",\"seed\":\"example.test\",\"method\":\"POST\"}", 400},
		{"http://" + host, host, "{\"source\":\"ct\",\"kind\":\"domain\",\"seed\":\"example.test\",\"rate\":500}", 400},
		{"http://" + host, host, "{\"source\":\"ct\",\"kind\":\"domain\",\"seed\":\"example.test\"}", 200},
		// The localhost alias works on the same port, but only as a matching same-origin pair.
		{"http://localhost:8787", "localhost:8787", "{\"source\":\"ct\",\"kind\":\"domain\",\"seed\":\"example.test\"}", 200},
		{"http://" + host, "localhost:8787", "{\"source\":\"ct\",\"kind\":\"domain\",\"seed\":\"example.test\"}", 403},
		{"http://localhost:9999", "localhost:9999", "{\"source\":\"ct\",\"kind\":\"domain\",\"seed\":\"example.test\"}", 403},
		{"http://localhost.attacker.test:8787", "localhost.attacker.test:8787", "{\"source\":\"ct\",\"kind\":\"domain\",\"seed\":\"example.test\"}", 403},
	} {
		request := httptest.NewRequest(http.MethodPost, "http://"+item.requestHost+"/api/run", strings.NewReader(item.body))
		request.Header.Set("Origin", item.origin)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != item.code {
			t.Errorf("got %d, want %d for %s", response.Code, item.code, item.body)
		}
	}
	if len(backend.requests) != 2 || backend.requests[0].Source != "ct" {
		t.Fatalf("unexpected requests reached the backend: %+v", backend.requests)
	}
}
