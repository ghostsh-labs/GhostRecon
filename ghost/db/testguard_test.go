package db

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Runs only inside the subprocess below. It resolves the DSN exactly as every
// database test does, and never connects.
func TestGuardHelperResolveDSN(t *testing.T) {
	if os.Getenv("GHOST_GUARD_HELPER") != "1" {
		t.Skip("subprocess helper")
	}
	t.Logf("resolved %s", DefaultDSN())
}

// A test run without GHOST_PG_DSN, or with it naming the live database, must fail
// loudly instead of quietly using production.
func TestDatabaseTestsRefuseWithoutFixtureDSN(t *testing.T) {
	for name, value := range map[string]string{
		"unset": "",
		"live":  "postgres://postgres:ghost@127.0.0.1:5432/ghost?sslmode=disable",
	} {
		t.Run(name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestGuardHelperResolveDSN$", "-test.v")
			env := []string{"GHOST_GUARD_HELPER=1"}
			for _, kv := range os.Environ() {
				if !strings.HasPrefix(kv, "GHOST_PG_DSN=") && !strings.HasPrefix(kv, "GHOST_GUARD_HELPER=") {
					env = append(env, kv)
				}
			}
			if value != "" {
				env = append(env, "GHOST_PG_DSN="+value)
			}
			cmd.Env = env
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("test binary ran with %s DSN instead of failing:\n%s", name, out)
			}
			if !strings.Contains(string(out), "refusing to run database tests") {
				t.Fatalf("failure does not explain itself:\n%s", out)
			}
			t.Logf("refused as expected: %s", firstLine(string(out), "refusing"))
		})
	}
}

// Open refuses the live database even when a test hard-codes its DSN. Port 1 means a
// broken guard would get a connection error, not a connection to production.
func TestOpenRefusesLiveDatabaseInTests(t *testing.T) {
	_, err := Open(context.Background(), "postgres://postgres:ghost@127.0.0.1:1/ghost?sslmode=disable")
	if !errors.Is(err, ErrProductionDSNInTest) {
		t.Fatalf("Open on the live database name returned %v, want ErrProductionDSNInTest", err)
	}
	if !isProductionDSN("not a dsn ::") {
		t.Fatal("an unparseable DSN must be treated as production")
	}
}

func firstLine(s, contains string) string {
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, contains) {
			return strings.TrimSpace(l)
		}
	}
	return ""
}
