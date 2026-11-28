# Skill: triage

Purpose: decide whether a warm lead has become a real, reportable finding or should be killed.
This is the gate between "interesting" and "finding".

## Method

1. **Restate the hypothesis** this task descends from, and what signal made it warm.
2. **Demand a root cause.** Can you name the exact mechanism that is wrong (missing ownership
   check, unverified signature, unsanitized value reaching a sink)? If you can only say
   "it behaved oddly", it is still a hypothesis — spawn a narrower task, do not add a finding.
3. **Demand a reproduction path.** Write the minimal in-scope steps a human could follow to see
   it again: preconditions, the request/action, and the observable that proves impact. No
   destructive steps, no out-of-scope assets.
4. **Assess severity honestly.** Map impact to `info|low|medium|high|critical` based on what an
   attacker actually gains, not on how hard it was to find. Note any preconditions that lower
   real-world severity.
5. **Check for duplication / known-safe.** If the behavior is intended, documented, or already
   covered, mark the task `dead_end` with that reason instead of filing noise.

## Output for this turn

If root cause AND reproduction are both solid: add a `findings_add` entry tied to its
`hypothesis_id`, and mark the task `completed`. Otherwise mark the task `dead_end` (intended /
not reproducible) or spawn one narrower child task to pin down the missing piece. GhostBounty
never submits; a finding here is a note for the operator to verify and report.
