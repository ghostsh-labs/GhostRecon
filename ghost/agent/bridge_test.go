package agent

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"ghostrecon/intake"
)

func TestBridgeUsesIsolatedScope(t *testing.T) {
	python, err := exec.LookPath("python")
	if err != nil {
		t.Skip("Python unavailable")
	}
	scope := filepath.Join(t.TempDir(), "scope.json")
	err = os.WriteFile(scope, []byte("{\"investigation\":\"test\",\"allow\":[],\"exclude\":[]}"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	b := Bridge{Python: python, Root: root, State: t.TempDir(), Scope: scope}
	snapshot, err := b.Snapshot(context.Background())
	if err != nil || !strings.Contains(string(snapshot), "\"planner\"") {
		t.Fatalf("snapshot: %s, %v", snapshot, err)
	}
	_, err = b.Run(context.Background(), intake.Run{Mode: "active",
		Source: "dns", Kind: "domain", Seed: "example.test"})
	if err == nil {
		t.Fatal("empty active scope was accepted")
	}
}
