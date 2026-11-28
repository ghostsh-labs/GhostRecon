package server_test

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"ghostrecon/agent"
	"ghostrecon/db"
	"ghostrecon/server"
)

func TestCaseRoutesAndLayoutPersistence(t *testing.T) {
	python, err := exec.LookPath("python")
	if err != nil {
		t.Skip("Python unavailable")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	state := t.TempDir()
	index, err := db.Open(filepath.Join(state, "index.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer index.Close()
	bridge := agent.Bridge{Python: python, Root: root, State: state}
	host := "127.0.0.1:8787"
	handler := server.NewWithCases(bridge, host, index)
	send := func(method, path, body string, want int) []byte {
		t.Helper()
		input := httptest.NewRequest(method, "http://"+host+path, strings.NewReader(body))
		input.Header.Set("Origin", "http://"+host)
		input.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, input)
		if response.Code != want {
			t.Fatalf("%s %s returned %d, want %d: %s", method, path, response.Code, want, response.Body)
		}
		return response.Body.Bytes()
	}
	send("POST", "/api/cases", "{\"slug\":\"campaign\",\"case_type\":\"cti-campaign\",\"title\":\"Campaign\"}", 201)
	send("POST", "/api/cases", "{\"slug\":\"client\",\"case_type\":\"client-surface\"}", 201)
	var cases []db.Case
	if err := json.Unmarshal(send("GET", "/api/cases", "", 200), &cases); err != nil || len(cases) != 2 {
		t.Fatalf("unexpected case list %v: %v", cases, err)
	}
	for _, slug := range []string{"campaign", "client"} {
		cmd := exec.Command(python, filepath.Join(root, "ghostrecon.py"), "--state-dir", state, "ingest-intel",
			"--case", slug, "--kind", "domain", "--seed", "example.test", "--source", "infrastructure",
			"--platform", "licensed_feed", "--locator", "fixture")
		cmd.Stdin = strings.NewReader("{\"indicators\":[{\"kind\":\"ip\",\"value\":\"1.1.1.1\"}]}")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("ingest failed: %v %s", err, out)
		}
	}
	var alerts []db.Overlap
	if err := json.Unmarshal(send("GET", "/api/cases/campaign/overlaps", "", 200), &alerts); err != nil ||
		len(alerts) != 1 || alerts[0].Value != "1.1.1.1" {
		t.Fatalf("unexpected alert list %v: %v", alerts, err)
	}
	raw, err := os.ReadFile(filepath.Join(state, "overlaps.json"))
	if err != nil {
		t.Fatal(err)
	}
	var pythonAlerts []db.Overlap
	if err := json.Unmarshal(raw, &pythonAlerts); err != nil || len(pythonAlerts) != 1 || pythonAlerts[0] != alerts[0] {
		t.Fatalf("Python and Go disagree: %+v %+v %v", pythonAlerts, alerts, err)
	}

	id := alerts[0].LeftArtifact
	send("POST", "/api/tasks/campaign/layout", fmt.Sprintf("{\"positions\":{\"%s\":{\"x\":180,\"y\":220}},\"reset\":false}", id), 200)
	body := send("GET", "/api/state?case=campaign", "", 200)
	var workspace struct {
		Case   string                        `json:"case_slug"`
		Layout map[string]map[string]float64 `json:"layout"`
	}
	if err := json.Unmarshal(body, &workspace); err != nil || workspace.Case != "campaign" ||
		workspace.Layout[id]["x"] != 180 || workspace.Layout[id]["y"] != 220 {
		t.Fatalf("layout did not round trip: %+v %v", workspace, err)
	}
	send("POST", "/api/tasks/campaign/layout", fmt.Sprintf("{\"positions\":{\"%s\":{\"x\":2}},\"reset\":false}", id), 400)
	other := send("GET", "/api/state?case=client", "", 200)
	if !strings.Contains(string(other), "\"layout\": {}") {
		t.Fatal("layout crossed case boundaries")
	}
}
