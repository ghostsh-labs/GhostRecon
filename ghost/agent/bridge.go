package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"ghostrecon/intake"
)

type Bridge struct {
	Python string
	Root   string
	State  string
	Scope  string
}

var artifactID = regexp.MustCompile("^[a-f0-9]{64}$")

func (b Bridge) Snapshot(ctx context.Context) (json.RawMessage, error) {
	return b.call(ctx, "status")
}

func (b Bridge) Run(ctx context.Context, request intake.Run) (json.RawMessage, error) {
	args, err := request.Args()
	if err != nil {
		return nil, err
	}
	return b.call(ctx, args...)
}

func (b Bridge) Triage(ctx context.Context, id, status string, escalate bool) (json.RawMessage, error) {
	if !artifactID.MatchString(id) || !slices.Contains([]string{
		"unverified", "confirmed_exposure", "remediated", "false_positive",
	}, status) || (escalate && status != "confirmed_exposure") {
		return nil, intake.ErrInvalid
	}
	args := []string{"triage", id, status}
	if escalate {
		args = append(args, "--escalate")
	}
	return b.call(ctx, args...)
}

func (b Bridge) call(ctx context.Context, args ...string) (json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(ctx, 75*time.Second)
	defer cancel()
	command := []string{"-I", "-B", "-c",
		"import runpy,sys; from pathlib import Path; path=sys.argv.pop(1); sys.path.insert(0,str(Path(path).parent)); runpy.run_path(path,run_name='__main__')",
		filepath.Join(b.Root, "ghostrecon.py")}
	if b.State != "" {
		command = append(command, "--state-dir="+b.State)
	}
	if b.Scope != "" {
		command = append(command, "--scope="+b.Scope)
	}
	cmd := exec.CommandContext(ctx, b.Python, append(command, args...)...)
	cmd.Dir = b.Root
	for _, env := range os.Environ() {
		name := strings.ToUpper(strings.SplitN(env, "=", 2)[0])
		// The collector needs system configuration, never inherited service credentials.
		if slices.Contains([]string{"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "SYSTEMDRIVE", "LANG"}, name) {
			cmd.Env = append(cmd.Env, env)
		}
	}
	data, err := cmd.Output()
	if err != nil || !json.Valid(data) {
		return nil, errors.New("GhostRecon operation rejected or unavailable")
	}
	return data, nil
}
