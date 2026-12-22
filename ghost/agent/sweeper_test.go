package agent

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"ghostrecon/intake"
)

func TestSweepRequestArgs(t *testing.T) {
	args, err := intake.Sweep{Seed: " example.test ", Rounds: 5, ToolCalls: 20, Analyze: true}.Args()
	if err != nil || !slices.Equal(args, []string{"auto", "--seed=example.test", "--kind=domain", "--mode=passive",
		"--max-rounds=5", "--max-tool-calls=20", "--quiet"}) {
		t.Fatalf("args: %v %v", args, err)
	}
	args, _ = intake.Sweep{Seed: "acme", Kind: "github_org", Mode: "active", UntilStop: true}.Args()
	if !slices.Contains(args, "--max-rounds=40") || !slices.Contains(args, "--max-tool-calls=500") ||
		!slices.Contains(args, "--no-analyze") || !slices.Contains(args, "--kind=github_org") {
		t.Fatalf("until-stop args: %v", args)
	}
	for _, bad := range []intake.Sweep{{}, {Seed: "-rf"}, {Seed: "a b"}, {Seed: "a/b"}, {Seed: "a.test", Kind: "url"},
		{Seed: "a.test", Mode: "aggressive"}, {Seed: "a.test", Rounds: 41}, {Seed: "a.test", ToolCalls: 501}} {
		if _, err := bad.Args(); !errors.Is(err, intake.ErrInvalid) {
			t.Errorf("%+v accepted", bad)
		}
	}
}

// TestHelperSleep is the stand-in sweep process for TestSweeperLifecycle.
func TestHelperSleep(t *testing.T) {
	if os.Getenv("GHOSTRECON_HELPER") != "sleep" {
		return
	}
	time.Sleep(30 * time.Second)
	os.Exit(0)
}

func TestSweeperLifecycle(t *testing.T) {
	var launched []string
	sweeper := &Sweeper{Bridge: Bridge{Python: "python-not-used", Root: t.TempDir()}, Grace: 200 * time.Millisecond}
	sweeper.command = func(slug string, args []string) *exec.Cmd {
		launched = append(launched, slug+" "+strings.Join(args, " "))
		cmd := exec.Command(os.Args[0], "-test.run=TestHelperSleep")
		cmd.Env = append(os.Environ(), "GHOSTRECON_HELPER=sleep")
		return cmd
	}
	request := intake.Sweep{Seed: "example.test", Analyze: true}
	if err := sweeper.Start("client-a", request); err != nil {
		t.Fatal(err)
	}
	if !sweeper.Running("client-a") || !strings.Contains(launched[0], "client-a auto --seed=example.test") {
		t.Fatalf("not running or wrong command: %v", launched)
	}
	if err := sweeper.Start("client-a", request); !errors.Is(err, intake.ErrSweepRunning) {
		t.Fatalf("second start: %v", err)
	}
	if err := sweeper.Start("../escape", request); !errors.Is(err, intake.ErrInvalid) {
		t.Fatalf("invalid slug: %v", err)
	}
	// The cooperative stop request fails here (no ghostrecon.py), so the grace period ends in a kill.
	if err := sweeper.Stop(context.Background(), "client-a"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for sweeper.Running("client-a") && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if sweeper.Running("client-a") {
		t.Fatal("sweep process survived the stop grace period")
	}
}

func TestAskValidatesBeforeRunningPython(t *testing.T) {
	b := Bridge{Python: "python-not-used", Root: t.TempDir()}
	for _, question := range []string{"", "   ", strings.Repeat("x", intake.MaxAskQuestion+1)} {
		if _, err := b.Ask(context.Background(), "legacy", question, 0, ""); !errors.Is(err, intake.ErrInvalid) {
			t.Errorf("question of %d chars: %v", len(question), err)
		}
	}
	if _, err := b.Ask(context.Background(), "Bad Slug", "why?", 0, ""); !errors.Is(err, intake.ErrInvalid) {
		t.Errorf("invalid slug: %v", err)
	}
	if _, err := b.Ask(context.Background(), "legacy", "why?", -1, ""); !errors.Is(err, intake.ErrInvalid) {
		t.Errorf("negative invocation: %v", err)
	}
	if _, err := b.Ask(context.Background(), "legacy", "why?", 0, "bogus-engine"); !errors.Is(err, intake.ErrInvalid) {
		t.Errorf("invalid engine: %v", err)
	}
}
