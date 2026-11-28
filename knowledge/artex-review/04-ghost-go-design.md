# Pass 4 — GHOST (Go) design: the build spec

Synthesis of the ARTEX + AntiFox review (docs 00–03) into *our* harness. Decisions locked with the
operator: **Postgres + pgvector**, **thin vertical slice first**, **local CLIs (no API keys)**, a
**Go backend with an observation dashboard**, authorized **web2 HackerOne** targets, localhost/USA.

Name: **GHOST** (the product). Module `ghost`. Lives in `ghost/` in this repo; the Python
`harness/` + `ghostbounty.py` remain the working prototype that proved the flow.

## 0. The one-sentence goal
Paste a HackerOne program → GHOST **confirms it's a real, in-scope program** → sets the standing goal
("find bugs") → runs the planner/worker loop over a dual-graph, every action scope-gated and traced
→ records evidence-gated findings → the operator watches it live and the harness **learns** across
runs.

## 1. Stack
- **Go** backend (`net/http`), single binary.
- **Postgres 17 + pgvector** (Docker `pgvector/pgvector:pg17`). DSN from env `GHOST_PG_DSN`
  (default `postgres://postgres:ghost@127.0.0.1:5432/ghost?sslmode=disable`).
- **Engine adapter = local CLIs** via `os/exec`: `claude --print --output-format json` and
  `codex exec -s read-only …`. No `anthropic`/`openai` SDKs. (This replaces AntiFox `engine/llm/*`.)
- **Dashboard** = Go-served single embedded HTML page + **SSE** (no Node/Next.js for the slice;
  `gorilla/websocket` or raw SSE). Reads the `activity` + exploration graph live.
- **Python 3.13** stays for report rendering later (python-docx), not needed for the slice.

## 2. Package layout (mirrors AntiFox, trimmed to the slice)
```
ghost/
  cmd/ghost/main.go         flags (-addr 127.0.0.1:8787, -proxy), wiring, graceful drain
  config/                   env + DSN resolve, redact
  db/                       pgx pool, schema.sql + migrations, the stores
    schema.sql              dual-graph (see §3)
    assets.go companies.go scope.go      asset graph
    exploration.go activity.go           exploration graph (+ claim lease)
    knowledge.go            pgvector RAG tables (self-learning)
  intake/                   HackerOne program intake + the goal-gate (confirm legit)  ← slice entry
  engine/                   event-driven supervision: planner loop, worker loop, claim sweep
  agent/                    the roles: goals, planner, worker  (prompts ported from ARTEX/AntiFox)
    cli.go                  the local-CLI provider adapter (claude -p / codex exec)
  guard/ intercept/         the gates (goal/target); egress governor         (present, hardened later)
  server/                   net/http API + SSE + the embedded dashboard
    ui/dashboard.html       one page: scope-lock header, planner brain, task/hypothesis tree, findings+telemetry
  knowledge/                chunk→embed→store + retrieve (pgvector; keyword fallback)
```

## 3. Data model (the dual-graph, Postgres) — the slice subset
Port the ARTEX schema ([[00-how-artex-works]] §2), trimmed. Keep the shapes so we can grow into the
full model without migration pain.

**Asset graph (global):**
- `companies(id, name, nkey, …)`
- `assets(id, company_id, type, domain, root_domain, ip, url, technologies[], task_ids[], last_seen)`
- `company_scope(id, company_id, kind[domain|ip|cidr|icp], value, net)` — the program's authorized scope
- `task_scope(id, task_id, kind[root_domain|subdomain|ip|cidr|company], value, net)`

**Exploration graph (per task):**
- `explorations(id, goal, status[open|achieved|failed], round_no)`
- `exploration_nodes(id, exploration_id, kind[begin|goal|intent|fact|finding|hint|digest], payload JSONB,
  priority, state, origin, owner, content_version, cold_since_round, last_heartbeat_at, unclaim_token)`
  — per-kind state CHECK as ARTEX.
- `exploration_edges(exploration_id, src_id, rel[spawns|derived_from|yields|proves|covers], dst_id)`
- `exploration_anchors(node_id, asset_id)`
- `task_constraints(id, exploration_id, kind[allow|deny], text, origin)`
- `activity(id, exploration_id, node_id, worker, kind, tool, tool_use_id, is_error, summary, detail,
  metadata JSONB, input_tokens, output_tokens, created_at)` — the dashboard + token feed.

**Tasks / LLM:**
- `tasks(id, title, goal, status, plan_heartbeat_seconds, created_at, …)`

**Knowledge (pgvector, self-learning):**
- `knowledge_docs(id, task_id NULL=global, category, title, content, created_at)`
- `knowledge_chunks(id, doc_id, idx, content, embedding vector(N), model)`
- `knowledge_retrieval_log(id, task_id, agent, query, scope, mode, topk, hits, doc_ids[])`
- `task_outcomes(id, task_id, vulnclass, surface, result, evidence_ref, created_at)` — the write-back
  half of self-learning (ARTEX RSI lessons): after a task, lessons are distilled here and indexed
  into `knowledge_docs` for future retrieval.

`db.Open` runs `schema.sql` idempotently, then numbered migrations (name+sha in `schema_migrations`).

## 4. The vertical slice — end-to-end, minimal
1. **Intake** (`intake/`): operator posts a HackerOne program (handle/URL or pasted policy + scope
   list). We parse the in-scope assets into `company_scope` and create a `task` with goal
   `"find bugs in <program>"`.
2. **Confirm legit = the goal-gate** (`intake/goalgate.go`, ported + hardened from ARTEX
   `goal_gate.go`): deterministic, pre-LLM. Reject unless the goal names a concrete target **that
   matches the program's parsed scope**. For the slice: (a) ARTEX's target-presence regexes, PLUS
   (b) at least one in-scope asset registered. `[targetless]` opt-out kept for code-review tasks.
   (Later: verify the program is real via the HackerOne directory.)
3. **Goals** (`agent/goals.go`): for the slice, one goal node from the task goal (LLM decomposition +
   constraint/scope extraction is the ARTEX design, added next). Minimal-scope rule from the start.
4. **Engine** (`engine/`): start the per-task goroutine set — 1 planner loop + 1 claim-sweep + N
   workers — exactly the ARTEX supervision model ([[02-engine-and-safety]] §1): edge+heartbeat
   wakes, debounce, quiet-mode, fencing-token claim lease.
5. **Planner** (`agent/planner.go`): one round → reads the graph → dispatches ONE intent. Prompt
   ported from ARTEX ([[01-agent-roles-and-loop]] §2): hard-floor anti-stall, code-owned goal
   anchor, nonce data-envelope.
6. **Worker** (`agent/worker.go`): claims the intent → runs one turn through `agent/cli.go`
   (`claude -p`) → writes a `fact`/`finding` back with `source`+`confidence`. Adversarial gate +
   evidence discipline from ARTEX ([[01]] §3). For the slice the "tool" can be the CLI reasoning
   itself; real Bash/HTTP-through-proxy is the next layer.
7. **Observe** (`server/` + `ui/dashboard.html`): SSE stream of `activity` rows → the 4-panel live
   view (the same panels GhostBounty's terminal TUI already proved). This is the "watch the flow"
   surface.

Gates present from the slice: **goal-gate** (hard). Stubbed-but-wired for hardening next:
**target-gate** (scope/SSRF pinning — [[02]] §3) and **egress** (rate — [[02]] §4). The
**untrusted-output nonce boundary** ([[03]] via `engine/llm/boundary.go`) wraps every CLI tool
result from day one — cheap and essential.

## 5. The engine adapter (our one real divergence) — `agent/cli.go`
A `Provider` interface with one implementation per CLI:
- `claude`: `claude --print --output-format json --tools "" --permission-mode dontAsk
  --no-session-persistence --system-prompt <sys>`, prompt on stdin, parse the JSON envelope's
  `.result`. (Exactly what `ghostbounty.py`/`harness/tasks.py` already do — port it.)
- `codex`: `codex exec -s read-only --skip-git-repo-check -c approval_policy="never" -o <out>`,
  prompt on stdin, read the out file, detect the content-filter refusal string.
Both return `(text, error)`; the engine extracts the structured state/tool-call block the prompt
asks for. Budgets (turns/time) enforced by the engine around the subprocess, not inside it.

## 6. Self-learning loop (wire the skeleton in the slice, enrich later)
- **Retrieve**: at planning time, `knowledge.Search(query, taskID, topK)` (pgvector; keyword
  fallback) → inject top-k as **framed data** in the planner's user message (nonce envelope).
- **Write-back**: on task completion, distill outcomes (`task_outcomes`: what class on what surface,
  proved or dead-ended, with evidence ref) into a `knowledge_doc` and index it. Next run retrieves
  it. Both halves from [[03]] §3.
- Seed the global KB with the AntiFox/ARTEX **skills** (api-security, idor, ssrf, …) as documents, so
  retrieval is useful on run one.

## 7. Safety posture (non-negotiable, from [[02]] §5 + main.go)
- Bind **127.0.0.1** only. Agent subprocesses run with least privilege (Windows: a restricted token
  / separate low-priv context where feasible; at minimum never elevated).
- Every outbound target request through a **recording proxy** (added with the real tool layer) +
  **egress** pacing; **target-gate** pins approved IPs (DNS-rebinding/SSRF defense).
- **Never auto-submit.** Findings are evidence-gated; the operator submits.
- Blocks framed `[GHOST platform control, not target defense] … forbidden` so the agent pivots, not
  evades ([[02]] §2).
- Untrusted-output **nonce boundary** on every tool result.

## 8. Build order (each step compiles + runs before the next)
1. `go mod init ghost`; `cmd/ghost/main.go` prints banner + connects to Postgres; `db.Open` applies
   `schema.sql`. → `go build && ./ghost` connects, creates the schema. **(First green.)**
2. `intake/` + goal-gate: POST a program → task + scope rows created, goal-gate accepts/rejects.
   Unit-test the gate (port the Python test).
3. `server/` + `ui/dashboard.html` + SSE: see an (empty) live dashboard at 127.0.0.1:8787.
4. `engine/` + `agent/` (goals→planner→worker) with `agent/cli.go` driving `claude -p`: one real
   loop iteration writes a fact/finding, visible live. **(Vertical slice complete.)**
5. Harden: target-gate + egress + recording proxy; LLM goal decomposition; knowledge write-back.

## 9. Open decisions deferred (not blocking the slice)
- Recording proxy: port go-mitmproxy (as ARTEX/AntiFox) vs a simpler Go `httputil.ReverseProxy`
  capture for web2. Decide at step 5.
- Dashboard richness: keep the single SSE page, or later embed a small SPA. Single page for now.
- Report delivery: Markdown now; python-docx (AntiFox model) when we reach delivery.
