package engine

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"ghost/agent"
	"ghost/db"
)

// Recon-sweep safety ceilings. These are runaway circuit breakers, NOT an operator
// budget: a normal sweep stops long before them by draining its frontier. When one
// trips, the sweep stops and reports "run again to continue" rather than failing.
const (
	sweepMaxRounds   = 40  // planner rounds per sweep
	sweepMaxRequests = 500 // gated HTTP requests per sweep (counted from exchanges)
	sweepWorkers     = 3   // intents worked concurrently (all share the global rate limiter)
)

// CeilingStop is returned by RunReconSweep when it stops at a safety ceiling instead of
// because the recon frontier was exhausted. It is not a failure: the operator just runs
// the sweep again to continue. handleRun surfaces it as a notice, not an error.
type CeilingStop struct{ Reason string }

func (c *CeilingStop) Error() string { return c.Reason }

// RunReconSweep runs breadth-first recon for a task until the frontier is empty (the
// planner proposes nothing new and no intent is left to work) or a safety ceiling trips.
// Each round: plan (recon prompt) -> claim every open intent -> work them through a
// bounded worker pool, all GET-only and all sharing the global rate limiter. It never
// exploits; findings it stumbles on are recorded for the operator's later gated steps.
// Like RunOnce it sets the task 'running' while active and 'paused' when done, even if
// the context expired.
func RunReconSweep(ctx context.Context, d *db.DB, eng agent.Engine, taskID int64) error {
	expID, companyID, goal, err := d.TaskContext(ctx, taskID)
	if err != nil {
		return fmt.Errorf("task context: %w", err)
	}
	if expID == 0 {
		return fmt.Errorf("task %d has no exploration", taskID)
	}
	in, err := d.InScopePatterns(ctx, companyID)
	if err != nil {
		return fmt.Errorf("read program inclusions: %w", err)
	}
	if len(in) == 0 {
		return errors.New("task has no recorded program inclusions")
	}
	out, err := d.OutScopePatterns(ctx, companyID)
	if err != nil {
		return fmt.Errorf("read program exclusions: %w", err)
	}
	targets, err := d.TaskTargets(ctx, taskID)
	if err != nil {
		return fmt.Errorf("read task targets: %w", err)
	}
	if agent.LiveFetch && len(targets) == 0 {
		return errors.New("live recon sweep requires a recorded task target")
	}
	sc := agent.Scope{In: in, Out: out, TaskTargets: targets}
	cons, err := d.ListConstraints(ctx, expID)
	if err != nil {
		return fmt.Errorf("read task rules: %w", err)
	}
	goalNode, _ := d.GoalNodeID(ctx, expID)

	// Cross-run dedup: seed from every URL this task already fetched (prior sweeps and
	// single steps), so the sweep never re-fetches one. Shared by the worker pool.
	seedURLs, _ := d.FetchedURLs(ctx, expID)
	seen := agent.NewURLSeen(seedURLs)
	dctx := agent.WithDedup(ctx, seen)

	startRequests, _ := d.CountExchanges(ctx, expID)

	_ = d.SetTaskStatus(ctx, taskID, "running")
	defer func() {
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		_ = d.SetTaskStatus(sctx, taskID, "paused")
	}()

	logSystem := func(kind, summary string) {
		lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_, _ = d.LogActivity(lctx, db.Activity{ExplorationID: expID, Worker: "system", Kind: kind, Summary: summary})
	}

	logSystem("round", "recon sweep started")
	rounds := 0
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if rounds >= sweepMaxRounds {
			reason := fmt.Sprintf("Safety ceiling reached (%d planner rounds) — run the sweep again to continue.", sweepMaxRounds)
			logSystem("warning", reason)
			return &CeilingStop{Reason: reason}
		}

		nodes, _ := d.Nodes(ctx, expID)
		added, err := agent.PlanRecon(ctx, d, eng, expID, goalNode, goal, sc, cons, nodes)
		if err != nil {
			return err
		}
		rounds++

		intents := claimAllOpenIntents(ctx, d, expID)

		if added == 0 && len(intents) == 0 {
			logSystem("text", fmt.Sprintf("recon sweep complete — no new in-scope surface to enumerate (%d round(s), %d request(s)).",
				rounds, requestsSince(ctx, d, expID, startRequests)))
			return nil
		}

		workIntents(dctx, d, eng, expID, intents, goal, sc, cons)

		if sent := requestsSince(ctx, d, expID, startRequests); sent >= sweepMaxRequests {
			reason := fmt.Sprintf("Safety ceiling reached (%d requests) — run the sweep again to continue.", sweepMaxRequests)
			logSystem("warning", reason)
			return &CeilingStop{Reason: reason}
		}
	}
}

// claimAllOpenIntents drains every currently-open intent into a slice (each atomically
// moved to 'running' by ClaimOpenIntent). New intents only appear from the next planner
// round, so this terminates.
func claimAllOpenIntents(ctx context.Context, d *db.DB, expID int64) []claimedIntent {
	var intents []claimedIntent
	for {
		id, summary, err := d.ClaimOpenIntent(ctx, expID)
		if errors.Is(err, pgx.ErrNoRows) {
			break
		}
		if err != nil {
			break // transient claim error: work what we have, re-plan next round
		}
		intents = append(intents, claimedIntent{id: id, summary: summary})
	}
	return intents
}

type claimedIntent struct {
	id      int64
	summary string
}

// workIntents runs the claimed intents through a bounded worker pool. All workers share
// the package-global rate limiter in agent.GatedGet, so concurrency never exceeds the
// configured per-host / global request rate — it only overlaps the idle model-latency
// and jitter waits. agent.Work records its own errors and marks a failed intent blocked.
func workIntents(ctx context.Context, d *db.DB, eng agent.Engine, expID int64, intents []claimedIntent, goal string, sc agent.Scope, cons []db.Constraint) {
	if len(intents) == 0 {
		return
	}
	sem := make(chan struct{}, sweepWorkers)
	var wg sync.WaitGroup
	for _, it := range intents {
		wg.Add(1)
		sem <- struct{}{}
		go func(it claimedIntent) {
			defer wg.Done()
			defer func() { <-sem }()
			// sc is passed by value; workLive mutates only its own copy, so sharing it
			// across goroutines is safe.
			_ = agent.Work(ctx, d, eng, expID, it.id, it.summary, goal, sc, cons)
		}(it)
	}
	wg.Wait()
}

func requestsSince(ctx context.Context, d *db.DB, expID int64, start int) int {
	now, err := d.CountExchanges(ctx, expID)
	if err != nil {
		return 0
	}
	if now < start {
		return 0
	}
	return now - start
}
