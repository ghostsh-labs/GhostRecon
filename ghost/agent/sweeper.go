package agent

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"ghostrecon/db"
	"ghostrecon/intake"
)

// Sweeper launches `ghostrecon.py auto` as a background process per case and stops it.
// The sweep writes its own run row, activity and transcripts to the case's sweep.sqlite;
// the dashboard reads those, so the process needs no pipe back to the server.
type Sweeper struct {
	Bridge Bridge
	LogDir string        // sweep-<slug>.log files land here
	Grace  time.Duration // time allowed for a cooperative stop before the process is killed

	mu    sync.Mutex
	procs map[string]*exec.Cmd
	// command builds the process; tests replace it.
	command func(slug string, args []string) *exec.Cmd
}

func (s *Sweeper) build(slug string, args []string) *exec.Cmd {
	if s.command != nil {
		return s.command(slug, args)
	}
	python, argv := s.Bridge.Command(slug, args...)
	cmd := exec.Command(python, argv...)
	cmd.Dir = s.Bridge.Root
	// Tools read their own configuration (~/.config/subfinder, OTX_API_KEY) and the engine CLI
	// authenticates from the operator profile, exactly as when the operator runs `auto` by hand.
	cmd.Env = os.Environ()
	return cmd
}

// Running reports whether this dashboard started a sweep for slug that has not exited.
func (s *Sweeper) Running(slug string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.procs[slug]
	return ok
}

// Start launches a sweep for slug with a validated request.
func (s *Sweeper) Start(slug string, request intake.Sweep) error {
	if slug != "legacy" && !db.ValidSlug(slug) {
		return intake.ErrInvalid
	}
	args, err := request.Args()
	if err != nil {
		return err
	}
	return s.launch(slug, args)
}

// Resume launches `ghostrecon.py auto --resume` for slug with a validated resume request.
func (s *Sweeper) Resume(slug string, request intake.SweepResume) error {
	if slug != "legacy" && !db.ValidSlug(slug) {
		return intake.ErrInvalid
	}
	args, err := request.Args()
	if err != nil {
		return err
	}
	return s.launch(slug, args)
}

func (s *Sweeper) launch(slug string, args []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.procs == nil {
		s.procs = map[string]*exec.Cmd{}
	}
	if _, ok := s.procs[slug]; ok {
		return intake.ErrSweepRunning
	}
	cmd := s.build(slug, args)
	var logFile *os.File
	if s.LogDir != "" {
		if err := os.MkdirAll(s.LogDir, 0o700); err == nil {
			logFile, _ = os.OpenFile(filepath.Join(s.LogDir, "sweep-"+slug+".log"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		}
	}
	if logFile != nil {
		cmd.Stdout, cmd.Stderr = logFile, logFile
	}
	if err := cmd.Start(); err != nil {
		if logFile != nil {
			logFile.Close()
		}
		return intake.Message("Cannot start the recon sweep: " + err.Error())
	}
	s.procs[slug] = cmd
	go func() {
		_ = cmd.Wait()
		if logFile != nil {
			logFile.Close()
		}
		s.mu.Lock()
		if s.procs[slug] == cmd {
			delete(s.procs, slug)
		}
		s.mu.Unlock()
	}()
	return nil
}

// Stop asks the case's sweep to stop after its in-flight tools finish, through the same stop
// file the CLI uses (so it also reaches a sweep started from a terminal). A process this
// dashboard started is killed if it is still running after the grace period.
func (s *Sweeper) Stop(ctx context.Context, slug string) error {
	if slug != "legacy" && !db.ValidSlug(slug) {
		return intake.ErrInvalid
	}
	_, requestErr := s.Bridge.caseCall(ctx, slug, nil, "auto", "--stop")
	s.mu.Lock()
	cmd := s.procs[slug]
	s.mu.Unlock()
	if cmd == nil {
		return requestErr
	}
	grace := s.Grace
	if grace <= 0 {
		grace = 60 * time.Second
	}
	go func() {
		deadline := time.Now().Add(grace)
		for time.Now().Before(deadline) {
			if !s.Running(slug) {
				return
			}
			time.Sleep(250 * time.Millisecond)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.procs[slug] == cmd && cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	}()
	return nil
}
