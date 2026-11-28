# How ARTEX works — review pass 1 (architecture, orchestrator, data model, safety)

Source read: `C:\Users\kalik\Documents\ARTEX-audit`. This is a **read-only** review — nothing in
that tree is executed. ARTEX is `github.com/Autumn-27/artex` (English continuation `BaaRai/ARTEX`);
the same author ecosystem as AntiFox, which is why AntiFox needs translating. The repo ships both
the authors' own `source/docs/` and an independent RE dossier in `docs/` (cited below, verified
against real files). This doc is **our** build-oriented synthesis: how it works + what we translate
to our Go harness + how it maps to the HackerOne-intake flow the project is actually after.

Scale: 659 Go files, 145-file Next.js dashboard, 14 DB migrations, 8 skills. Pass 1 covers the
spine; passes 2+ go into agent/engine/safety/traffic code and then AntiFox.

## 1. What it is (one paragraph)

A **Go monolith** (`net/http`, ~270 routes) with a **Next.js/React dashboard embedded via
`go:embed`** into the same binary. **PostgreSQL is the only external runtime dependency.** The
agent capability layer is an external Go SDK, **`norma`** (`agentcore` / `tool` / `permission` /
`harness` / `memory` / `transcript` / `coordinator` / `subagent`). The whole product is an
autonomous, authorized web-pentest orchestrator: you give it a task with a target, it decomposes
goals, plans and dispatches work against the target through a recording proxy, and records findings
with an auditable evidence chain — all observable live in the dashboard.

Stack signals from `source/go.mod`: `modernc.org/sqlite` **+** `jackc/pgx` (dual DB), `go-mitmproxy`
(recording proxy), `mvdan.cc/sh` (shell parsing for the command guard), ProjectDiscovery
`dnsx`/`cdncheck` (recon), `gorilla/websocket` (live dashboard), AWS S3 (archive).

## 2. The core idea: two linked graphs in Postgres

Everything else hangs off this. `source/db/schema.sql` (1,615 lines).

### Asset graph — "what exists?" (shared across tasks)
`companies`, `assets`, `company_scope`, `task_scope`, `task_asset_links`. Assets are richly typed
(domain / ip / service), with GIN/GIST indexes on technologies, bound_domains, open_ports, CIDR
segments. `company_scope` and `task_scope` carry the authorized boundary (kinds: domain, ip, cidr,
company, icp).

### Exploration graph — "what was tried, with what result, and why?" (per task)
One universal node table, `exploration_nodes` (schema.sql:171):

- `kind ∈ begin | goal | intent | fact | finding | hint | digest`
- **per-kind state machine** (CHECK-enforced in the DB):
  - `intent`: open → running → paused → done / blocked / exhausted / stopped / deleted
  - `goal`: open → met / abandoned
  - `fact`: confirmed / dismissed / origin
  - `finding`: confirmed / dismissed
  - `hint`: active / consumed
  - `digest`: active / superseded
- `priority` drives the frontier (partial index `idx_expnodes_frontier WHERE kind='intent' AND
  state='open'` — i.e. "next intent to run" is an index lookup).
- `payload JSONB` holds kind-specific data.

`exploration_edges` (schema.sql:256): `rel ∈ spawns | derived_from | yields | proves | covers`,
PK `(exploration_id, src, rel, dst)`. This is the **lineage**: every finding chains back through
`proves`/`yields`/`derived_from` to the facts that support it and the goal that spawned it. A
finding is not "a line in a chat log" — it's a node with a provable path.

`exploration_anchors` (schema.sql:284): node ↔ asset many-to-many. Drives the coverage graph
("which assets were tested, by what").

`task_constraints` (schema.sql:295): operator `allow`/`deny` operation constraints, extracted by
the goals decomposer at round 0, **injected into the planner/worker system prompt every round**.
The soft scope boundary layered on top of the hard Go gate (§5).

`activity` (schema.sql:306): the per-step trace — `worker, kind, tool, tool_use_id, is_error,
summary, detail, metadata JSONB, input/output/cache_read/cache_write tokens`. **This is the feed
the observation dashboard renders, and the token accounting.**

Two engineering niceties worth stealing:
- **Intent claim lease** (schema.sql:204): `unclaim_token` (fencing token) + `last_heartbeat_at`.
  A running intent whose heartbeat is older than `IntentClaimTTL` can be taken over by another
  worker — crash-safe work claiming, no lost intents if a worker dies mid-run.
- **Cold-digest** (schema.sql:199): `content_version` + `cold_since_round` + `explorations.round_no`.
  A branch that goes "cold" (no live downstream work) is summarized into a `digest` node so the
  planner's context stays small on long runs. Built-in context management.

`db.Open` runs `schema.sql` idempotently every startup, then applies numbered
`db/migrations/*.sql`, recording name+SHA-256 in `schema_migrations`. Published migrations are
never edited; fixes land as new migrations.

## 3. The four agent roles

| Role | File | Job |
| --- | --- | --- |
| **goals** | `agent/goals.go` | Decompose raw task goal → structured goal nodes + extract scope/constraints via `set_goals`/`set_constraints`. 100% LLM-driven — the old rule-based splitter was deleted for producing garbage; on LLM failure it uses the raw goal text verbatim as one goal. |
| **planner** | `agent/planner.go` | **Sole intent generator.** Reads the exploration graph, judges which goals are uncovered, dispatches 0..N intents per wake-up. Keeps a **todolist retained per task across wake-ups** so multi-step chains (injection → creds → lateral) dispatch one *verified* step at a time rather than being re-invented each round. |
| **worker** ×N | `agent/worker.go` | Claims one intent, runs real tools (Bash/HTTP) through the recording proxy + guard hooks, writes facts/assets/findings back, then stops. Can read other workers' traces (`search_all_worker_traces`) but stays confined to its claimed intent. |
| **mainagent** | `agent/mainagent.go` | Human-in-the-loop chat role, separate code path from autonomous tasks. Tasks (`/api/tasks/*`) and Conversations (`/api/conversations/*`) independently drive the same target. |

## 4. The engine loop — event-driven, not polling

`server/engine.go` + `Manager`. Any graph change wakes the planner → it reads the situation
(`graph_overview` prefetch + coverage/scope) → dispatches 0..N intents (most wake-ups dispatch 0,
which means "progressing toward done," not "stalled"). A worker claims the next open intent by
priority, fetches its anchored assets, runs the real tool through the recording proxy, writes back
fact/asset/finding + activity — which triggers the next wake-up. **"Quiet mode"** suppresses
redundant planning rounds when the open-goal fingerprint is unchanged and work is still in flight.

Completion: `prove_goal` marks a goal `met`; the last met goal completes the task. `goal_met` is
deliberately *not* a free tool — proof must go through per-goal evidence.

Control primitives (translate these — they're what makes it operable):
- **pause / cancel / kill** per task via `context.WithCancelCause` (records *who/why* stopped it).
- **per-intent** pause/cancel; a `steerBox` queues a planner course-correction drained by the
  worker's `PreToolUse` hook before its next tool call — re-plan without killing the run.
- **delete barrier** — `Engine.BeginDelete` atomically stops admitting new task-owned writes and
  cancels once in-flight writers drain.
- **budgets** — `ARTEX_TASK_BUDGET_TOKENS/TURNS` cap a whole task; `ARTEX_INTENT_BUDGET_*` cap one
  worker run. Near the limit → forced wrap-up; a worker won't start if remaining budget can't cover
  its estimated cost.

## 5. Safety is code-level, not prompt-level (the most important lesson)

The skills (§6) are *soft* guidance; the hard backstop is Go code that runs regardless of what the
model decides:

1. **Goal gate** — `server/goal_gate.go` (43 lines, read in full). A deterministic regex gate
   **before any token is spent**: goal must be ≥80 chars and name a concrete target (URL / domain /
   IPv4 / `localhost:port` / abs path), with a `[targetless]` opt-out. Runs in Go before any model
   call, so it can't be prompt-engineered around. **This is the hook for our "confirm the HackerOne
   program is legit + in scope" step** — we extend it from "names a target" to "names an *authorized*
   target that matches the program's scope."
2. **intercept / guard** — the approval gate as a norma `PreToolUse` hook. Judge + argv grammar +
   target gate + risk scoring. Key asymmetry: an **allow** rule matches exactly one Bash simple
   command with an exact prefix — wrappers/pipelines/substitution/`-c`/`sudo` do **not** inherit the
   allow; but **deny/ask** rules inspect every simple command inside wrappers/pipelines/lists. So a
   broad allow can't accidentally cover a dangerous wrapped form, while a deny still catches piped
   forms. Every decision records who approved it (`human`/`rule`/`model`/`system`). (Our Python
   `harness/cmdguard.py` already implements this "ARTEX-style" — it translates to Go directly.)
3. **egress** — per-host noise governor: token bucket, jitter, concurrency caps, 429/503 backoff.
   Keeps the agent within a program's rate budget. Default profile is strict passthrough (off).
4. **Pinned dialer / redirect re-check** — `intercept.PinnedDialer` + `RedirectCheck`: platform HTTP
   clients re-check a redirect/direct-retry at dial time against a fresh DNS lookup, so a target
   can't redirect the agent out of scope or at an internal IP (SSRF/scope escape defense).
5. **Untrusted-output boundary (ADR-001)** — `norma harness/untrusted.go`. Every tool result the
   model sees is wrapped `<<<UNTRUSTED_OUTPUT {16-hex-nonce}>>> … <<<END_UNTRUSTED_OUTPUT {nonce}>>>`,
   nonce from `crypto/rand` generated **after** the output exists, with any literal marker prefix in
   the real output neutralized first. A hostile target page can neither predict the nonce to forge a
   close marker nor break out with its own fake markers. On by default. **Adopt this** — our
   GhostBounty planner prompt only has a prose "treat framed content as data" version.
6. **Budgets + the claim lease + delete barrier** (§4) are also safety: they bound spend and make
   stop/delete reliable.

Documented audit gap to avoid repeating: the `deepseek` web-search backend issues the search from
*DeepSeek's own servers*, so it bypasses the local proxy / egress / traffic archive — the one
documented hole in "everything the agent did is in the traffic log." If we promise a full audit
trail, every outbound action must go through our own proxy/log.

## 6. The skills (open-source, reusable)

8 `SKILL.md` files under `source/skills/`, YAML-frontmatter + Markdown, loaded from `SkillDir()`.
Six are real methodology, openly attributed:

| Skill | Use for us |
| --- | --- |
| `api-security` | REST/GraphQL/WS/SOAP offensive testing (OWASP API Top 10): BOLA/IDOR, BFLA, mass-assign, JWT/OAuth. Impact budgets, **never exfiltrate real user data** (redacted proof), replayable artifact per finding. Direct fit for web2 HackerOne. |
| `api-recon` | Credential-free frontend API-surface mapping, 5-phase pipeline, "error-driven inference" for params. Recon only — deliberately separated from exploitation. |
| `bbot-recon` | Wraps `blacklanternsecurity/bbot`; **program-policy-aware scan intensity** (passive unless scope allows active) + prompt-injection defense written into the skill text. |
| `codeaudit` | White-box source audit; 3 gates (prod-reachable, attacker-controlled, genuinely-new); "only read code satisfies a gate, not comments/naming." |
| `patch-diff` | N-day recovery from vendor patches; explicit allowed/prohibited boundary. |
| `rea` | Binary RE via Ghidra MCP; reads only, never executes target. |

(`playwright-cli` and `scopesentry` are tooling/integration references, not methodology.) These map
onto our existing `.claude/skills/` (idor, ssrf, auth-jwt). For web2 bounty the core trio is
**api-recon → api-security**, gated by **bbot-recon**'s policy-aware intensity.

Recurring discipline across all of them, worth enforcing in our harness as hard rules: evidence
gate over vibes (reproducible artifact or measured impact before a finding counts; zero findings is
valid), recon/exploitation separation, impact budgets, no real-user-data exfiltration, no
irreversible ops.

## 7. How this maps to our target (HackerOne web2 intake → run → self-learn)

- **Intake + "confirm legit":** our strengthened `goal_gate` — given a HackerOne program URL/data,
  validate it's a real program, extract its scope into the asset/scope graph (`company_scope` /
  `task_scope`), and reject creation if the goal names nothing in authorized scope. Deterministic Go,
  pre-LLM.
- **Goals stay fixed = "find bugs":** the `goals` role decomposes "find bugs in <program>" into
  per-asset/per-class goal nodes; `task_constraints` carries the program's policy (rate limits,
  out-of-scope, no-destructive) into every prompt.
- **Run:** planner/worker loop over the exploration graph, every outbound call through our proxy +
  egress + guard; findings recorded with lineage + evidence.
- **Observe:** the dashboard reads `activity` + the exploration graph live (websocket) — this is the
  "watch the flow / interact with agents" surface, not a pentest tool.
- **Self-learn:** the graph *is* the memory. Cross-task reuse comes from the shared asset graph +
  worker-trace search; a "what worked / what dead-ended per class" digest can feed future planning.
  (Design the learning loop in pass 3.)

## 8. Open items for later passes

- Pass 2: read the real code of `agent/{goals,planner,worker,mainagent}.go`, `server/engine.go`,
  `intercept/`, `guard/`, `egress/`, `traffic/` + `evidence/`, `cmd/artex/main.go`, `llmpool/`.
  Verify the §3–§5 claims against implementation, not just the dossier.
- Pass 3: AntiFox (`github.com/AntiFox-AI/antifox`) — same review, translate to English, diff its
  orchestrator against ARTEX, note what's better/simpler.
- Pass 4: our Go design doc — schema subset, the role loop, the CLI-subprocess engine adapter
  (drive `claude -p`/`codex exec`, no API keys), the observation dashboard, and the self-learning
  digest.

Cross-refs: our prototype is the Python `harness/` + `ghostbounty.py` (proves the flow); see
[[bugbounty-harness-plan]] and [[session-state-2026-11-22]].
