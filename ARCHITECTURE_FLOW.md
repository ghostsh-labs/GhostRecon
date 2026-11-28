# GhostBounty — Architecture Flow

GhostBounty is a terminal-native orchestrator for **authorized** bug bounty research.
It does not test anything itself. It runs a disciplined planning loop over CLI reasoning
engines you are already authenticated to (`claude -p`, or `codex exec`), keeps all state in
flat JSON files, and renders progress in a live `rich` terminal dashboard. There is no web
server, no browser, no external API key, and no auto-submission of anything.

## The invariants (enforced in code, not just prose)

1. **Scope lock.** Every run validates `--target` against `state/scope.json` *before the loop
   starts*, and every action the planner proposes is tagged in-scope / out-of-scope against the
   same file. A host that is not matched by `in_scope_domains` aborts the run. `jurisdiction`
   must be `US-ONLY`. `scope.json` is the authorization boundary; editing it is an explicit
   human act of asserting permission.
2. **Local engines only.** Reasoning turns run through `subprocess` against your local CLI
   binaries on your existing subscription quota. No `anthropic` / `openai` SDK, no API key.
3. **Single-step atomic turns.** Each iteration executes exactly one `queued` task with one
   injected skill, then stops and writes state. No turn fans out into a scan.
4. **No blind scanning.** A task exists only to test a specific, written architectural
   hypothesis. Surface-level `nuclei` / `nmap` dumps without a hypothesis are forbidden by the
   planner system prompt.
5. **Evidence-gated findings.** A finding is a human-reviewable record with a root cause and
   reproduction notes. GhostBounty never submits to a program. Promotion to a real report is
   always an operator action outside this tool.

## The loop (one iteration)

```
load state ─▶ pick top `queued` task (by depth, then order)
          ─▶ load skills/<task.skill>.md  (falls back to .claude/skills/<skill>/SKILL.md)
          ─▶ build turn prompt = planner_system.md + ARCHITECTURE_FLOW rules + skill + JSON state
          ─▶ run engine (claude -p | codex exec) via subprocess   [scope badge: LOCKED]
          ─▶ parse the engine's trailing STATE PATCH block
          ─▶ apply patch: update tasks, spawn child hypotheses/tasks, append findings
          ─▶ append the planner's reasoning to state/telemetry.log
          ─▶ re-render the 4-panel live dashboard
          ─▶ repeat until the queue has no `queued` task (or --max-iterations / Ctrl-C)
```

## State files (`state/`)

| File | Owner | Contents |
| --- | --- | --- |
| `scope.json` | operator | authorization boundary: program, US-ONLY jurisdiction, in/out-of-scope assets, rate limits |
| `planner.json` | orchestrator | `current_objective`, `active_hypothesis`, `hypotheses[]`, `task_queue[]`, `iteration` |
| `findings.json` | orchestrator | confirmed anomalies: `id`, `title`, `severity`, `endpoint`, `hypothesis_id`, `root_cause`, `reproduction_notes` |
| `telemetry.log` | orchestrator | append-only reasoning / action trail, newest last |

## The turn contract

The engine must end every turn with a single machine-readable patch so the orchestrator can
update state deterministically:

```
<<<GHOSTBOUNTY_STATE_PATCH>>>
{ ...see prompts/planner_system.md for the exact schema... }
<<<END>>>
```

The orchestrator assigns all ids (`h<n>`, `t<n>`, `f<n>`); the engine references existing ids
and proposes new items without ids. Anything the orchestrator cannot parse is logged verbatim
to telemetry and the task is left `active` for the next turn rather than silently advanced.

## Relationship to the rest of the harness

The existing `harness/` package (DB, worker, dashboard) remains the heavier, persistent system.
GhostBounty is the lightweight terminal front for a single focused objective on one target, and
it deliberately reuses the same engine conventions (`codex exec -s read-only`, locked-down
`claude --print`) and the same `.claude/skills/*` playbooks.
