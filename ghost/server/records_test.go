package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"ghost/db"
	"ghost/intake"
)

func TestInspectorRejectsInvalidRequests(t *testing.T) {
	h := New(nil).Handler()
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{"GET", "/api/tasks/0/records/nodes?exp=1", 400},
		{"GET", "/api/tasks/1/records/nodes", 400},
		{"GET", "/api/tasks/1/records/unknown?exp=1", 400},
		{"GET", "/api/tasks/1/records/events/no?exp=1", 400},
		{"GET", "/api/tasks/1/records/events?exp=1&before=-1", 400},
		{"POST", "/api/tasks/1/records/events?exp=1", 405},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != tc.want {
			t.Errorf("%s %s: got %d, want %d", tc.method, tc.path, w.Code, tc.want)
		}
	}
}

func TestInspectorPostgres(t *testing.T) {
	ctx := context.Background()
	d, err := db.Open(ctx, db.DefaultDSN())
	if err != nil {
		t.Skipf("Postgres unavailable: %v", err)
	}
	t.Cleanup(d.Close)
	create := func(label string) *intake.Result {
		task, err := intake.CreateTask(ctx, d, intake.Program{
			Name: fmt.Sprintf("inspector-%s-%d", label, time.Now().UnixNano()), InScope: []string{"example.com"},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := d.DeleteCompany(ctx, task.CompanyID); err != nil {
				t.Error(err)
			}
		})
		return task
	}
	a, b := create("a"), create("b")
	node := func(exp int64, kind, state string, data map[string]any) int64 {
		id, err := d.AddNode(ctx, exp, kind, state, data)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	intent := node(a.ExplorationID, "intent", "done", map[string]any{"summary": "Review policy"})
	fact := node(a.ExplorationID, "fact", "confirmed", withEvidence(t, d, a.ExplorationID, map[string]any{
		"summary": "Saved observation", "detail": "Fixture output", "confidence": "inferred", "private_field": "never-expose",
	}))
	other := node(b.ExplorationID, "fact", "confirmed", withEvidence(t, d, b.ExplorationID, map[string]any{"summary": "foreign fixture"}))
	for _, dst := range []int64{fact, other} {
		if err := d.AddEdge(ctx, a.ExplorationID, intent, dst, "yields"); err != nil {
			t.Fatal(err)
		}
	}
	event := func(nid int64, kind string) int64 {
		id, err := d.LogActivity(ctx, db.Activity{ExplorationID: a.ExplorationID, NodeID: &nid,
			Worker: "fixture-role", Kind: kind, Summary: "Fixture entry", Detail: "Recorded fixture detail"})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	emit := event(fact, "fact")
	malformed := event(other, "text") // historical reference to a node in another task
	for i := 0; i < recordPageSize; i++ {
		event(intent, "text")
	}

	h := New(d).Handler()
	read := func(task, exp int64, path, query string, want int, out any) {
		t.Helper()
		url := fmt.Sprintf("/api/tasks/%d/records/%s?exp=%d%s", task, path, exp, query)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, url, nil))
		if w.Code != want || strings.Contains(w.Body.String(), "never-expose") || strings.Contains(w.Body.String(), "foreign fixture") {
			t.Fatalf("%s: %d %s", url, w.Code, w.Body.String())
		}
		if out != nil {
			if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
				t.Fatal(err)
			}
		}
	}
	var detail recordDetail
	read(a.TaskID, a.ExplorationID, fmt.Sprintf("nodes/%d", fact), "", 200, &detail)
	if detail.ID != fact || detail.CreatedAt.IsZero() || detail.TaskID != a.TaskID || detail.Role != "fixture-role" ||
		detail.RoleEventID == nil || *detail.RoleEventID != emit || detail.Fields["detail"] != "Fixture output" ||
		len(detail.Links) != 2 || detail.Links[0].ID != intent || detail.Links[1].ID != emit {
		t.Fatalf("incomplete provenance: %+v", detail)
	}
	var parent recordDetail
	read(a.TaskID, a.ExplorationID, fmt.Sprintf("nodes/%d", intent), "", 200, &parent)
	if parent.Role != "" || len(parent.Links) != recordPageSize+1 || parent.Links[0].ID != fact {
		t.Fatalf("incorrect intent attribution or lineage: %+v", parent)
	}
	var receipt recordDetail
	read(a.TaskID, a.ExplorationID, fmt.Sprintf("events/%d", malformed), "", 200, &receipt)
	if receipt.Fields["detail"] != "Recorded fixture detail" || len(receipt.Links) != 0 {
		t.Fatalf("incorrect event projection: %+v", receipt)
	}
	read(b.TaskID, a.ExplorationID, "nodes", "", 404, nil)
	read(a.TaskID, a.ExplorationID, fmt.Sprintf("nodes/%d", other), "", 404, nil)
	read(b.TaskID, b.ExplorationID, fmt.Sprintf("events/%d", emit), "", 404, nil)

	type page struct {
		Records []recordSummary `json:"records"`
		Next    int64           `json:"next_before"`
	}
	var first, second, filtered page
	read(a.TaskID, a.ExplorationID, "events", "&q=fixture", 200, &first)
	if len(first.Records) != recordPageSize || first.Next != first.Records[recordPageSize-1].ID {
		t.Fatalf("invalid page: %+v", first)
	}
	read(a.TaskID, a.ExplorationID, "events", fmt.Sprintf("&before=%d&q=fixture", first.Next), 200, &second)
	if len(second.Records) != 2 || second.Next != 0 || second.Records[0].ID >= first.Next {
		t.Fatalf("invalid older page: %+v", second)
	}
	read(a.TaskID, a.ExplorationID, "nodes", "&q=obSerVaTion", 200, &filtered)
	if len(filtered.Records) != 1 || filtered.Records[0].ID != fact {
		t.Fatalf("incorrect search result: %+v", filtered)
	}
}
