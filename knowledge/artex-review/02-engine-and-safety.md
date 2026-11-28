# ARTEX review pass 2b — engine supervision & the hard safety/rate layer (code-verified)

Read this pass: `server/engine.go` (core loop sections), `guard/guard.go`, `intercept/target_gate.go`,
`egress/egress.go`. These are the supervision loop and the *hard controls* that make an autonomous
pentester safe to run. From real source. Pairs with [[01-agent-roles-and-loop]].

## 1. Engine supervision (`server/engine.go`, 1507 lines; core loop read)

### Per-task goroutine set (`Run`, line 835)
On task start the engine launches, under one task-scoped runtime (`registerTaskRoutines`,
`2+workers` goroutines):
- **1 `plannerLoop`** — the event-driven planner.
- **1 `claimSweepLoop`** — crash-recovery for intent claims.
- **N `workerLoop`** — the worker pool.
Plus a deadline coordinator (task timeout). A `started` sync.Map makes start idempotent (a second
`Run` just nudges). First planning round is kicked only if `HasActiveIntent()` is false (a seeded
intent is run by a worker directly; the planner wakes when it finishes).

### plannerLoop (line 921) — wakes, debounce, guards
Two wake sources: `t.notify` (**edge**: worker finish / finding / kill / resume / seed) and
`heartbeat.C` (**periodic**, floor 600s = 10min — a deadlock fallback + supervises in-flight work).
Each round:
1. **Debounce**: coalesce a burst of `notify`s into one round (drain until the debounce timer fires)
   — so a burst of worker completions = one planning round, not N.
2. **Guards (all skip the round)**: no LLM configured, paused, deleting, terminal status, settling
   (task-timeout), budget-stop, **goalless branch** (direct-inject tasks: no planner; the frontier
   decides done), and **quiet-mode**.
3. **Quiet-mode** (`quietSkipEdge`, line 896): drop an *edge* round when the **open-goal
   fingerprint is unchanged** since the last completed round AND active work exists — there's no new
   decision to make. Fails **open** (plan when in doubt). After each round it stores the new
   fingerprint, so a goal opening/closing re-enables planning.
4. Emits a `round` activity marker (UI separates rounds), drains triggers, calls `planner.Plan(...)`
   with the task's **target-guard hooks** attached.
5. On `met` → set status done + `cancelExec(AbortGoalMet)` (cancel running workers — their in-flight
   output no longer matters).

### Crash-safe intent claims (the claim lease)
- `claimNext` (line 1499) claims the highest-priority open intent with a fresh **fencing token**.
- `startClaimHeartbeat` (line 1095) renews the claim every interval while the worker runs; if
  `HeartbeatIntentClaim` returns `ErrIntentClaimLost` (another worker took over) it cancels the run
  with `AbortWorkClaimLost` so the stale worker stops.
- `claimSweepLoop` (line 1067) periodically `ResetRunningIntents()` — any claim with no heartbeat
  within `IntentClaimTTL` (crashed worker) returns to the frontier for re-claim. A process restart
  also resets. **No intent is ever lost to a dead worker.**

### Control primitives (what makes it operable — translate these)
- **Pause/Resume/StopTask** via a per-task cancel context; `cancelExec(cause)` attaches a *named
  cause* (`AbortGoalMet`, `AbortShutdown`, `AbortWorkClaimLost`, pause) recorded in the trace.
- **SteerWork** (line 549) + `steerHooks`: queue a mid-run course-correction drained by the worker's
  `PreToolUse`/`Stop` hook before its next tool call — re-plan a running worker without killing it.
- **KillWork** (line 694) / **ControlWork** (line 494): per-intent cancel.
- **Delete barrier** (`BeginDelete`/`AbortDelete`, lines 195/207): atomically stop admitting new
  task-owned writes, cancel once in-flight writers drain — safe task deletion.
- **Budgets**: `budgetStop`/`budgetBlocksClaim` — a worker won't start if the remaining budget can't
  cover its estimate; crossing the budget forces a settle round.

Everything is **event-driven with a heartbeat safety net** — not a poll loop. This is the Go
concurrency model we translate directly (goroutines + channels + context + a DB-backed claim lease).

## 2. The approval gate (`guard/guard.go`, 372 lines)

`Guard` attaches `PreToolUse` + `PostToolUse` hooks to an agent session (norma `hook.Registry`).
Three flavors:
- `New()` — no interceptor (early pentest task).
- `NewWithInterceptor` — full: user rules + fallback LLM judge + target gate + audit ring.
- `NewTargetOnly` — **planner + main agent**: built-in deny rules + target gate only (no user rules,
  no judge, no audit pollution). They run Bash too, so the built-in deny rules still apply to them.

### `applyIntercept` decision order (`PreToolUse`)
1. (target-only) built-in **deny** rules (`MatchBuiltin`) → block.
2. Persistence tools (custom tools / MCP / skills) → `MatchPersistence` (always meet built-in
   approval).
3. User **rules** (`Match`); if none match → LLM **fallback judge** (`Judge`), else allow.
4. `deny` → log + block immediately (no approval prompt).
5. If gated → **target gate** `CheckTargets` → block on an unreachable/over-limit target.
6. `ask` or an unpinned target → **one human approval request** (`requestTargets`/`HandleAsk`),
   re-checked up to 3 passes (addresses can change between request and approval).

### The framing insight (steal this verbatim)
Every block the model sees is prefixed **`[ARTEX platform control, not target defense] … This
operation is forbidden.`** Rationale in the code: a bare "forbidden/403" reads exactly like a
WAF/403 on the target, so a pentest agent's instinct is to *bypass* it (rewrite the command, swap the
payload, re-encode, substitute an IP, retry). The framing states plainly it's a **platform policy
decision, not a target obstacle** → the agent pivots instead of evading. `targetGuidance` gives
per-code next-step guidance ("do not rewrite the command, switch tools or substitute an IP address").
Audit rows keep the raw reason; only the model-facing text is framed + capped (4000 runes).

### `PostToolUse` — failure attribution (Observer/G5)
Classifies Bash results into `ok`/`blocked`/`error` (regex for `403|forbidden|waf|429|captcha|
denied`) so the planner can *change strategy* at a WAF instead of giving up. Audit ring keeps the
last 2000 gated calls. Destructive/exfil gating is **not hardcoded** — it's DB intercept rules
seeded as editable built-ins.

## 3. The scope / SSRF gate (`intercept/target_gate.go`, 420 lines)

`CheckTargets` decides, per gated tool call, whether every network target it declares may be reached.
The pipeline (cheap checks first):
1. **Extract declared targets** from tool input (hosts, IP literals, CIDRs, URLs).
2. **Block rules on the declared form** (before any DNS): domain/IP/CIDR block rules are robust;
   URL rules (`exact_url`/`fuzzy_url`) are explicitly weak (evaded by encoding/case/trailing slash)
   — "to keep an agent off a host, write a domain/IP/CIDR rule." An exempt/pinned host matching a
   block rule is still blocked.
3. **Resolve names**, re-match block rules on the **resolved addresses**.
4. **Pins**: a target passes if a `TargetPin` covers it — `coveringPin` holds when the resolved IPs
   are a **subset of the pinned IPs** (or name-only behind a proxy). A host that resolves to a *new*
   IP after approval → `new_ip` → re-request. This is **DNS-rebinding defense**: approval is bound to
   specific addresses, not just a name.
5. **Exemptions** (auto-allow): a stored exemption is **void if the name resolves to a private /
   loopback / local address** (`voidsExemption`, `exemptionHolds`) — closes the SSRF-to-internal
   hole. IP-literal exemptions validated by `ValidateExemptionHost`.
6. **Unpinned** targets → request approval, **max 5 per call** (`TargetTooMany` otherwise — one
   approval = one human click on one host).
7. Behind any proxy (recording/egress/tool), pins become **name-only** (the proxy picks the connect
   address). The dial path re-checks **fresh** (no cache) and re-gates every **redirect hop**
   (`redirectFrom`).

**Our mapping:** a HackerOne program's in-scope domains/IPs → pins/exemptions (pre-approved);
out-of-scope → block rules; anything else → operator approval. DNS-rebinding/SSRF defended by
pinning resolved IPs, voiding exemptions on private IPs, and fresh dial-time re-resolution.

## 4. The noise governor (`egress/egress.go`, 556 lines)

The governor every platform-owned HTTP request to a target passes through (WebFetch, http tools,
enrich). A **noise profile** sets every lever; default `off` = strict passthrough.

| Profile | RPS/host | Burst | /host | global | retries |
| --- | --- | --- | --- | --- | --- |
| quiet | 2 | 4 | 1 | 8 | 3 |
| balanced | 5 | 10 | 2 | 16 | 3 |
| aggressive | 20 | 40 | 4 | 32 | 2 |

Mechanics: **per-host token bucket** (`reserve`: refill by elapsed×RPS, cap Burst, −1/send) + jitter
(uniform `[0, min(Jitter/RPS, 250ms)]`); per-host **and** global **concurrency slots** (global taken
last so a waiting host holds no global slot); **429/503 backoff** honoring `Retry-After` (seconds or
HTTP-date) else exponential `BaseDelay<<attempt` capped at `MaxDelay`, host paused via `notBefore`,
**only idempotent GET/HEAD/OPTIONS retried** (never state-changing); GET **coalescing + short cache**
(`share`, keyed by namespace+task+URL+headers, counts `duplicates_avoided`). Per-host counters
(`rpm`, `peak_rpm`, `peak_inflight`, `duplicates_avoided`) logged per minute + `Snapshot()` for a UI.
`SetProfile` swaps the governor live; in-flight requests finish on their old one.

**Our mapping:** a program's stated rate limit → a profile (or a derived RPS). This is exactly the
"stay within the program's rate budget" control, and its per-host counters are a ready-made feed for
the observation dashboard.

## 5. The safety model in one picture (what we must build in Go)

```
tool call ─▶ PreToolUse (Guard)
              ├─ built-in DENY rules (destructive/exfil; editable, seeded safe)      → block, framed
              ├─ user rules → else LLM judge (allow/ask/deny)                          → block/ask
              └─ TARGET GATE (gated scope):
                   block rules (declared + resolved) · pins (IP-subset, DNS-rebind) ·
                   exemptions (void on private IP) · ≤5 unpinned → human approval      → block/approve
            ─▶ egress governor: token bucket + concurrency + 429/503 backoff + dedup   → paced send
            ─▶ (all HTTP through recording proxy; every redirect re-gated fresh)
            ─▶ PostToolUse (Guard): classify ok/blocked/error → planner strategy signal
blocks are framed "[platform control, not target defense] … forbidden" so the agent PIVOTS, not evades
```

Three independent layers — **rules/judge** (what), **target gate** (where, with DNS pinning), **egress**
(how fast) — plus the recording proxy for the audit trail and the untrusted-output nonce boundary
([[00-how-artex-works]] §5). Scope is enforced in **code**, re-checked at **dial time**, and bound to
**resolved IPs**, not names. That is the bar for an authorized autonomous harness.

## 5b. Evidence / receipts (`evidence/store.go`, 439 lines) — code-verified

A finding's evidence is preserved **independently of the disposable traffic store** and is
**tamper-evident**:
- **Content-addressed blob store**: request/response bodies live at `blobs/<sha[:2]>/<sha>.bin`.
  `writeBody` stages to a temp file, hashes while copying, checks length + expected hash, atomically
  renames, fsyncs the dir. Identical bodies dedupe (verify-don't-rewrite). `verifyFile` re-hashes on
  every read, so a body can never silently change.
- **Snapshot** (`TrafficEvidenceSnapshot`): source traffic id, captured-at, URL/method/status/CT,
  request+response heads (inline), body hashes+lengths, and **rewrite provenance** (was this traffic
  modified by a tamper/rewrite rule, and which rule ids). The snapshot's own ID is a hash of its
  normalized content (`TrafficSnapshotID`) — so the metadata is tamper-evident too.
- **Versioned bindings**: `Record` (new finding+evidence) and `Bind` (attach to existing finding)
  run under advisory locks in an evidence tx; adding a genuinely new binding bumps `EvidenceVersion`
  / `ReportEvidenceVersion`, a duplicate binding doesn't — so a report can tell when its evidence
  changed under it.
- **Export makes real copies** (`StageFindingsExport`/`copySnapshots`) into the destination, never
  links into the disposable store; freezes binding + report versions first. Large downloads resolve
  metadata under the lock then stream the blob lock-free (content-addressed + GC-grace protects it).
- **GC** (`RunGC`, hourly): snapshots with no finding binding are marked unreferenced and deleted
  after a 24h grace; orphan blob files older than 24h are swept. Grace prevents reaping a mid-commit
  body.

**Our mapping:** a finding is not real without a hash-verified request/response receipt copied out of
the recording proxy's capture, versioned so a report knows if its evidence moved. This is exactly
what GHOST's evidence-gating was reaching for (see `knowledge/artex-source-review.md`).

## 6. Still to read (implementation detail — reference during the build, not blocking)

- `server/manager.go` (2068): task lifecycle, scope persistence, the `Manager`/`Engine` split.
- `agent/budget.go`, `coldgraph.go`, `wrapup.go`, `compaction.go`: budget math, cold-digest, settle.
- `intercept/argv_compound.go` (1156): the Bash argv allow/deny grammar in full (our `cmdguard.py`
  is a small Python cousin of this).
- Then **AntiFox** (`github.com/AntiFox-AI/antifox`): same read, translate to English, diff.
- Then **pass 4**: our Go design (schema subset, the loop, a CLI-subprocess engine adapter, the
  observation dashboard, the self-learning digest).
