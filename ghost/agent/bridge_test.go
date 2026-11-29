package agent

import (
	"context"
	"errors"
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
	var message intake.Message
	if !errors.As(err, &message) || !strings.Contains(string(message), "outside investigation scope") {
		t.Fatalf("scope rejection did not reach the dashboard: %v", err)
	}
}

func TestDiagnosticRelaysLastPrefixedLine(t *testing.T) {
	stderr := []byte("Traceback (most recent call last):\n  noise\nGhostRecon: crt.sh returned HTTP 502\x1b[31m\n")
	message, ok := diagnostic(stderr)
	if !ok || message != "crt.sh returned HTTP 502[31m" {
		t.Fatalf("got %q, %v", message, ok)
	}
	if _, ok := diagnostic([]byte("plain failure\n")); ok {
		t.Fatal("unprefixed output was relayed")
	}
	long, _ := diagnostic([]byte("GhostRecon: " + strings.Repeat("é", 1000)))
	if len([]rune(string(long))) != maxDiagnostic {
		t.Fatalf("diagnostic not bounded: %d runes", len([]rune(string(long))))
	}
}

func TestMissingInterpreterIsExplained(t *testing.T) {
	b := Bridge{Python: "ghostrecon-missing-python", Root: t.TempDir()}
	_, err := b.Snapshot(context.Background())
	var message intake.Message
	if !errors.As(err, &message) || !strings.Contains(string(message), "-python") {
		t.Fatalf("missing interpreter not explained: %v", err)
	}
}
