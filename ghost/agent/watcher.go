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

// Watcher launches `ghostrecon.py watch` as a background process per case and stops it cleanly.
// State and alerts land in watch_state.json and alerts.jsonl inside the case directory.
type Watcher struct {
	Bridge Bridge
	LogDir string
	Grace  time.Duration

	mu      sync.Mutex
	procs   map[string]*exec.Cmd
	command func(slug string, args []string) *exec.Cmd
}

func (w *Watcher) build(slug string, args []string) *exec.Cmd {
	if w.command != nil {
		return w.command(slug, args)
	}
	python, argv := w.Bridge.Command(slug, args...)
	cmd := exec.Command(python, argv...)
	cmd.Dir = w.Bridge.Root
	cmd.Env = os.Environ()
	return cmd
}

// Running reports whether this dashboard started a watcher for slug that is still alive.
func (w *Watcher) Running(slug string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	_, ok := w.procs[slug]
	return ok
}

// Start launches a continuous watcher for slug.
func (w *Watcher) Start(slug string, request intake.Watch) error {
	if slug != "legacy" && !db.ValidSlug(slug) {
		return intake.ErrInvalid
	}
	args, err := request.Args()
	if err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.procs == nil {
		w.procs = map[string]*exec.Cmd{}
	}
	if _, ok := w.procs[slug]; ok {
		return intake.ErrWatchRunning
	}
	cmd := w.build(slug, args)
	var logFile *os.File
	if w.LogDir != "" {
		if err := os.MkdirAll(w.LogDir, 0o700); err == nil {
			logFile, _ = os.OpenFile(filepath.Join(w.LogDir, "watch-"+slug+".log"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		}
	}
	if logFile != nil {
		cmd.Stdout, cmd.Stderr = logFile, logFile
	}
	if err := cmd.Start(); err != nil {
		if logFile != nil {
			logFile.Close()
		}
		return intake.Message("Cannot start continuous watch: " + err.Error())
	}
	w.procs[slug] = cmd
	go func() {
		_ = cmd.Wait()
		if logFile != nil {
			logFile.Close()
		}
		w.mu.Lock()
		if w.procs[slug] == cmd {
			delete(w.procs, slug)
		}
		w.mu.Unlock()
	}()
	return nil
}

// Stop requests a cooperative stop via watch.stop and kills the managed process after Grace.
func (w *Watcher) Stop(ctx context.Context, slug string) error {
	if slug != "legacy" && !db.ValidSlug(slug) {
		return intake.ErrInvalid
	}
	_, requestErr := w.Bridge.caseCall(ctx, slug, nil, "watch", "--stop")
	w.mu.Lock()
	cmd := w.procs[slug]
	w.mu.Unlock()
	if cmd == nil {
		return requestErr
	}
	grace := w.Grace
	if grace <= 0 {
		grace = 30 * time.Second
	}
	go func() {
		deadline := time.Now().Add(grace)
		for time.Now().Before(deadline) {
			if !w.Running(slug) {
				return
			}
			time.Sleep(250 * time.Millisecond)
		}
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.procs[slug] == cmd && cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	}()
	return nil
}
