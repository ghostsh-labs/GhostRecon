package agent

import (
	"bytes"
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

	"ghostrecon/db"
	"ghostrecon/intake"
)

type Bridge struct {
	Python string
	Root   string
	State  string
	Scope  string
	Cases  string
}

var artifactID = regexp.MustCompile("^[a-f0-9]{64}$")

func (b Bridge) Snapshot(ctx context.Context) (json.RawMessage, error) {
	return b.call(ctx, "status")
}

func (b Bridge) Run(ctx context.Context, request intake.Run) (json.RawMessage, error) {
	return b.RunCase(ctx, "", request)
}

func (b Bridge) RunCase(ctx context.Context, slug string, request intake.Run) (json.RawMessage, error) {
	args, err := request.Args()
	if err != nil {
		return nil, err
	}
	return b.caseCall(ctx, slug, nil, args...)
}

func (b Bridge) Triage(ctx context.Context, id, status string, escalate bool) (json.RawMessage, error) {
	return b.TriageCase(ctx, "", id, status, escalate)
}

func (b Bridge) TriageCase(ctx context.Context, slug, id, status string, escalate bool) (json.RawMessage, error) {
	if !artifactID.MatchString(id) || !slices.Contains([]string{
		"unverified", "confirmed_exposure", "remediated", "false_positive",
	}, status) || (escalate && status != "confirmed_exposure") {
		return nil, intake.ErrInvalid
	}
	args := []string{"triage", id, status}
	if escalate {
		args = append(args, "--escalate")
	}
	return b.caseCall(ctx, slug, nil, args...)
}

func (b Bridge) CaseIndex(ctx context.Context) (json.RawMessage, error) {
	return b.call(ctx, "case-index")
}

func (b Bridge) CreateCase(ctx context.Context, item db.Case) (json.RawMessage, error) {
	if !db.ValidSlug(item.Slug) {
		return nil, intake.ErrInvalid
	}
	args := []string{"case", "create", item.Slug, "--type=" + item.CaseType,
		"--title=" + item.Title, "--description=" + item.Description}
	for _, tag := range item.Tags {
		args = append(args, "--tag="+tag)
	}
	return b.call(ctx, args...)
}

func (b Bridge) SnapshotCase(ctx context.Context, slug string) (json.RawMessage, error) {
	b.Scope = ""
	return b.caseCall(ctx, slug, nil, "workspace")
}

func (b Bridge) SaveLayout(ctx context.Context, slug string, payload []byte) (json.RawMessage, error) {
	b.Scope = ""
	return b.caseCall(ctx, slug, payload, "layout")
}

func (b Bridge) call(ctx context.Context, args ...string) (json.RawMessage, error) {
	return b.caseCall(ctx, "", nil, args...)
}

func (b Bridge) caseCall(ctx context.Context, slug string, payload []byte, args ...string) (json.RawMessage, error) {
	if slug != "" && slug != "legacy" && !db.ValidSlug(slug) {
		return nil, intake.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 75*time.Second)
	defer cancel()
	command := []string{"-I", "-B", "-c",
		"import runpy,sys; from pathlib import Path; path=sys.argv.pop(1); sys.path.insert(0,str(Path(path).parent)); runpy.run_path(path,run_name='__main__')",
		filepath.Join(b.Root, "ghostrecon.py")}
	if b.State != "" {
		command = append(command, "--state-dir="+b.State)
	}
	if b.Cases != "" {
		command = append(command, "--cases-dir="+b.Cases)
	}
	if slug != "" {
		command = append(command, "--case="+slug)
	}
	if b.Scope != "" && (slug == "" || slug == "legacy") {
		command = append(command, "--scope="+b.Scope)
	}
	cmd := exec.CommandContext(ctx, b.Python, append(command, args...)...)
	cmd.Dir = b.Root
	if payload != nil {
		cmd.Stdin = bytes.NewReader(payload)
	}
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
