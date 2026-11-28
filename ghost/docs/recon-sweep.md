# Design: recon sweep (one Run drains the recon frontier)

Status: **implemented and deployed (2026-11-27, reasoning-only on the Kali VM).** The
four decisions below were accepted as written (N=3, 40 rounds / 500 requests, dedup
across the whole task, selector on the Run card). See HANDOFF.md "Recon sweep deployed".

## What the operator asked for

> Recon and enumeration should run in one shot with several agents, instead of one
> iteration per click. No fixed budget — the planner plans, recon/enum begins, and as
> it finds more it keeps going. It never exploits. If it *finds* an exploitable issue
> it records it, and once recon is done it re-plans and the exploits can be worked.

So: **breadth recon is batched and self-expanding; exploitation stays gated.**

## How GHOST runs today (the seam we're changing)

`engine.RunOnce` (engine/engine.go) does exactly one step per operator click:

```
Plan one round  →  ClaimOpenIntent (ONE)  →  Work it  →  set task 'paused'
```

`agent.Plan` asks the planner for ≤3 intents and writes them as `open` intent nodes.
`agent.Work` either reasons (live off) or sends gated GET probes and analyzes them
(live on). `db.ClaimOpenIntent` atomically moves the top open intent to `running` and
returns it — it is already a safe work queue.

The planner is currently tuned for **depth**: its rule 4 says "prefer depth over
breadth," and rule 5 says "if more than 5 intents are open, output `[]` and let the
worker drain first." Both exist to keep single-step runs from piling up a backlog.

## The change: a recon-sweep run mode

A new entry point, `engine.RunReconSweep`, alongside `RunOnce` (today's behavior is
unchanged and stays the default for exploitation):

```
loop:
    Plan one round (recon planner prompt — breadth, enumeration)
    claim ALL open intents
    Work them through a small worker pool (concurrency N)
    collect new facts
until  the planner returns no new in-scope direction
       AND the open-intent frontier is empty
then   set task 'paused' and hand back to the operator
```

- **Self-expanding:** each cycle re-plans over the facts the last cycle produced, so
  discovering a new subdomain/path/endpoint spawns new recon intents. That is the
  "keeps going as it finds more" the operator wants.
- **GET-only, no exploitation:** the worker's recon path (`planProbes` → gated GET →
  `analyzeProbes`) is already read-only. Nothing in this mode sends a non-GET request
  or attempts a PoC.
- **Findings are recorded, not pursued:** if the analyzer grounds a real issue, it is
  written as a `pending_review` finding exactly as today. The sweep does **not** act on
  it. After the sweep pauses, the operator works findings/exploits one gated step at a
  time (the existing `RunOnce` path, or an explicit "work this finding" action).

## Why parallel agents are safe (not faster-hitting)

The fetcher's rate limiter (`agent.rateLimit`, fetch.go) is a **package-global,
mutex-guarded** reservation: every `GatedGet`, from any goroutine, takes `rlMu` and
reserves the next monotonic send slot under the same per-host (0.5/s) and global (2/s)
limits. So N concurrent workers **cannot exceed the global rate** — they just queue on
the limiter.

What parallelism buys is wall-clock: today most of a step is model latency (probe
planning + analysis, minutes) and per-host jitter waits sitting idle. Running several
intents at once overlaps the thinking time and keeps the limiter saturated at 2 req/s
instead of trickling one step at a time. **More mapping per minute, same request rate.**

Concurrency is capped by a small worker pool (propose **N = 3**). Each `Work` spawns
several `claude` CLI processes in sequence, so unbounded fan-out would exhaust CLI
quota and memory; 3 in flight is plenty to hide the latency.

## Termination and runaway guards (since there's no operator budget)

The natural stop is "frontier empty and planner proposes nothing new." Two things keep
"keeps going" from becoming "never stops," and they are **circuit breakers, not tuning
knobs** — scope, not pace:

1. **Scope containment (already enforced):** every intent passes `intentScopeViolation`
   and every probe passes `CheckURL`. The frontier can only expand *within* the
   authorized scope, so it is bounded by the program's scope itself.
2. **URL dedup:** a run never fetches the same normalized URL (`urlKey`) twice, and
   skips URLs already in `http_exchanges` for the task. This is what actually stops
   enumeration loops.
3. **Safety ceiling (circuit breaker):** if a single sweep reaches a hard ceiling it
   stops early, records "recon paused at safety ceiling — Run again to continue," and
   hands back. This is a runaway guard, not a per-click budget. Proposed ceiling:
   **500 gated requests or 40 planner rounds**, whichever first. Expected real sweeps
   finish far below this; it only catches a pathological expansion.
4. **Stall guard:** if a cycle adds no new facts and no new intents, stop (don't spin).

## What it touches

- **engine/**: add `RunReconSweep`; the plan→claim-all→work-pool→repeat loop, dedup
  set, circuit breaker. `RunOnce` untouched.
- **agent/**: a recon-mode planner prompt (breadth/enumeration; relaxes the depth rule
  and the >5 drain rule, which only make sense for single-step runs). Worker, probe and
  analyzer prompts unchanged. A bounded worker pool around `Work`.
- **db/**: reuse `ClaimOpenIntent` in a loop (no new query strictly needed); optional
  helper to list a task's already-fetched URLs for cross-run dedup. **No schema change,
  no migration.**
- **server/**: a `mode` field on `POST /api/tasks/{id}/run` (`step` = today, `recon` =
  sweep) and a dashboard control to pick it. Live recon sweep is allowed; live
  exploitation stays single-step.

## What stays exactly as it is

- The no-autonomy guarantee where it matters: **nothing exploits without an explicit
  operator step.** The sweep only maps and records.
- Evidence discipline: confirmed facts and findings still require a stored response +
  verbatim excerpt; the untrusted-response framing is unchanged.
- Rate limits, anti-SSRF IP gate, researcher headers, scope gate: all unchanged and now
  shared across the parallel workers.

## Honest caveats

- **Token cost scales with surface.** A sweep over a large in-scope site is many
  `claude` calls. The concurrency cap limits the burst, not the total. Worth watching
  the first live sweep's cost on a small target.
- **Breadth planner widens probing.** Recon will touch more URLs than the depth planner
  does. The scope gate still contains it, and Mullvad + the 2 req/s cap keep it polite,
  but expect more total requests per run than the single-step mode.

## Decisions for the operator

1. Worker-pool concurrency **N = 3**? (higher = more CLI processes at once)
2. Safety-ceiling numbers — **500 requests / 40 rounds** per sweep as the runaway guard?
   (These never cap a normal run; they only stop a pathological one. OK, or different?)
3. Dedup scope: within a single sweep only, or **across the whole task** (never re-fetch
   a URL already recorded)? Across-task is cheaper and I'd recommend it.
4. Trigger: a **"Recon sweep" vs "Single step"** selector on the Run control, with live
   sweep allowed but live exploitation kept single-step — agreed?
