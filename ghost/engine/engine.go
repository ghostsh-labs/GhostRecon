// Package engine runs the GHOST orchestration loop over the exploration graph.
// This slice runs ONE iteration per call (plan a round, then work the top intent)
// and pauses — the operator re-runs for the next step. Autonomous looping with the
// claim-lease + budgets (per the ARTEX engine, knowledge/artex-review/02) comes next.
package engine

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"ghost/agent"
	"ghost/db"
)

// RunOnce plans one round for the task, then works its highest-priority open intent.
// It sets the task 'running' while active and 'paused' when the iteration is done —
// even if the run's own context expired, so a slow run can never leave the task stuck
// 'running'.
func RunOnce(ctx context.Context, d *db.DB, eng agent.Engine, taskID int64) error {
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
		return errors.New("live step requires a recorded task target")
	}
	sc := agent.Scope{In: in, Out: out, TaskTargets: targets}
	cons, err := d.ListConstraints(ctx, expID)
	if err != nil {
		return fmt.Errorf("read task rules: %w", err)
	}
	goalNode, _ := d.GoalNodeID(ctx, expID)
	nodes, _ := d.Nodes(ctx, expID)

	_ = d.SetTaskStatus(ctx, taskID, "running")
	defer func() {
		// detached from ctx: the run may have hit its deadline, but the status must still land
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		_ = d.SetTaskStatus(sctx, taskID, "paused") // one iteration, then hand back to the operator
	}()

	if _, err := agent.Plan(ctx, d, eng, expID, goalNode, goal, sc, cons, nodes); err != nil {
		return err
	}

	intentID, summary, err := d.ClaimOpenIntent(ctx, expID)
	if errors.Is(err, pgx.ErrNoRows) {
		_, _ = d.LogActivity(ctx, db.Activity{ExplorationID: expID, Worker: "system", Kind: "text",
			Summary: "no open intent to work this iteration"})
		return nil
	}
	if err != nil {
		return fmt.Errorf("claim intent: %w", err)
	}
	if err := agent.Work(ctx, d, eng, expID, intentID, summary, goal, sc, cons); err != nil {
		return err
	}
	_, _ = d.LogActivity(ctx, db.Activity{ExplorationID: expID, Worker: "system", Kind: "text",
		Summary: "iteration complete — run again to continue"})
	return nil
}
