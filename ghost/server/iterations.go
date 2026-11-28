package server

import (
	"sync"
	"time"
)

// iterationTracker gives every step request an ID and records, per exploration, which
// iteration is in flight and which one completed last. A client uses it to tell that a
// specific iteration finished instead of guessing from task_status, which reads
// "paused" both before and after a step.
//
// The tracker is in memory only and does not change engine.RunOnce. A server restart
// forgets in-flight and completed IDs; IDs are seeded from the start time so a new
// process never reissues an ID an old process handed out. A client that sees neither
// its ID running nor completed treats the iteration as lost and stops.
//
// One iteration runs per exploration at a time: start refuses while one is in flight.
type iterationTracker struct {
	mu    sync.Mutex
	next  int64
	byExp map[int64]*iterationRecord
}

type iterationRecord struct {
	running       int64
	lastCompleted int64
	lastError     string
	lastNotice    string
}

// IterationStatus is the per-exploration view reported by GET /api/state. Zero IDs are
// encoded as null.
type IterationStatus struct {
	Running       *int64 `json:"running_iteration_id"`
	LastCompleted *int64 `json:"last_completed_iteration_id"`
	LastError     string `json:"last_completed_iteration_error"`
	// LastNotice is a non-error stop reason from the last iteration — e.g. a recon
	// sweep that stopped at a safety ceiling. The Attention panel shows it distinctly
	// from an error.
	LastNotice string `json:"last_completed_iteration_notice"`
}

func newIterationTracker() *iterationTracker {
	// Milliseconds x 1000: room for 1000 iterations per millisecond of uptime before a
	// restarted process could overlap, and still below 2^53 so browsers read it exactly.
	return &iterationTracker{next: time.Now().UnixMilli() * 1000, byExp: map[int64]*iterationRecord{}}
}

// start reserves a new iteration ID for exp. It returns the in-flight ID and false
// when an iteration is already running for exp.
func (t *iterationTracker) start(exp int64) (int64, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	rec := t.byExp[exp]
	if rec == nil {
		rec = &iterationRecord{}
		t.byExp[exp] = rec
	}
	if rec.running != 0 {
		return rec.running, false
	}
	t.next++
	rec.running = t.next
	return rec.running, true
}

// finish records id as the last completed iteration for exp, with its stop reason
// (empty on success), and clears the in-flight marker in the same step.
func (t *iterationTracker) finish(exp, id int64, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	rec := t.byExp[exp]
	if rec == nil || rec.running != id {
		return
	}
	rec.running = 0
	rec.lastCompleted = id
	rec.lastError = ""
	rec.lastNotice = ""
	if err != nil {
		rec.lastError = err.Error()
	}
}

// finishNotice records id as completed with a non-error notice (e.g. a recon sweep that
// stopped at a safety ceiling) rather than an error. It clears any prior error.
func (t *iterationTracker) finishNotice(exp, id int64, notice string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	rec := t.byExp[exp]
	if rec == nil || rec.running != id {
		return
	}
	rec.running = 0
	rec.lastCompleted = id
	rec.lastError = ""
	rec.lastNotice = notice
}

func (t *iterationTracker) status(exp int64) IterationStatus {
	t.mu.Lock()
	defer t.mu.Unlock()
	var st IterationStatus
	rec := t.byExp[exp]
	if rec == nil {
		return st
	}
	if rec.running != 0 {
		v := rec.running
		st.Running = &v
	}
	if rec.lastCompleted != 0 {
		v := rec.lastCompleted
		st.LastCompleted = &v
		st.LastError = rec.lastError
		st.LastNotice = rec.lastNotice
	}
	return st
}
