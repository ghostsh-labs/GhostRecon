# AntiFox review pass 3 — the leaner, self-contained, delivery-focused fork

Source: `targets/antifox` (cloned read-only from `github.com/AntiFox-AI/antifox`, AGPL-3.0, **never
executed**). Chinese project ("AI 自主渗透测试平台"); ships official `README.en.md` + `README.ja.md`,
so "translate to English" is already done by the authors. Pairs with the ARTEX docs 00–02.

## 1. What it is, and why it matters to us

AntiFox is a **fork of ARTEX v0.1.1** (by Autumn-27) that tracks upstream but invests its own
engineering in the **delivery** half ("can find it" → "can deliver it"). Same core as ARTEX:
dual-graph (global asset graph + per-task exploration graph), event-driven engine, planner /
worker / mainagent, MITM recording, rule-based HITL interception. Leaner: **204 Go files vs ARTEX's
659**, agent planner 278 lines vs 621, worker 327 vs 737.

**The single most useful fact for our build:** ARTEX's agent harness is the *external, hard-to-read*
`norma` SDK (`github.com/BaaRai/Norma`). **AntiFox inlined the entire equivalent into an open
`engine/` package (11.5k lines).** So AntiFox is the better translation reference — we can read the
whole agent core, not an SDK behind a `replace` directive.

```
engine/agentcore/   the agent loop (prompt → tool calls → results → repeat)   agentcore.go 515
engine/tool/        bash, shell_session, webfetch, search, files, ripgrep, deferred, task  (largest subpkg)
engine/llm/         provider adapters: anthropic.go 386, openai.go 490, provider/retry/ratelimit, boundary.go 147
engine/harness/     query.go 882 + streaming.go — the harness/untrusted layer
engine/hook/        PreToolUse/PostToolUse (152)
engine/permission/  permission modes (151)
engine/memory/      conversation memory (191)
engine/transcript/  raw LLM conversation persistence (249)
engine/compaction/  context compaction + summarizer (431 + 335)
engine/skill/       skill loading (331)
engine/plan/        the planning todo store
engine/mcp/         MCP client (257)
```

`engine/llm/boundary.go` (147) is the inline **untrusted-output nonce boundary** (ARTEX's ADR-001,
read it for the exact nonce framing when we implement ours). We drive **local CLIs** (`claude -p` /
`codex exec`), so we *skip* `engine/llm/*` (API adapters) and keep agentcore + tool + hook +
permission + compaction + skill + the boundary.

## 2. What AntiFox adds over ARTEX (the delivery + learning half we want)

| Area | What it is | Relevance to us |
| --- | --- | --- |
| **Evidence-driven delivery** | Each exploitation step's request / response / expected-outcome / verification is recorded as **structured data in place** while the agent works, not reconstructed after. A finding is a **kill chain** (entry point → preconditions → each step in plain language + its real request). Every step auto-linked to its captured packet by time-window + step order. | This is the finding model our harness should produce: evidence-gated, reproducible, reviewer-ready. |
| **Self-learning via knowledge RAG** | `knowledge/` — a **two-tier (global + per-task) pgvector** retrieval base with keyword fallback. | The "self-learns as it does more" mechanism (details §3). |
| **Human-grade reports** | AI narrative + **python-docx** → delivery-grade `.docx` (cover / TOC / per-vuln tables with structured reproduction), trilingual. `report/` is 2.3k lines. | The deliverable half; our `report.py` is the toy cousin. |
| Deeper vuln mgmt | AI enrichment → structured CVSS / impact / fix / reproduction; 4 severities; batch enrichment. | Finding schema. |
| Multi-user RBAC, selfupdate, trilingual i18n | permission-matrix roles; one-click GitHub-release self-update (SHA256 verify / atomic swap / rollback). | Nice-to-have, not core. |

## 3. The self-learning mechanism, precisely (`knowledge/`, 556 lines)

`knowledge/service.go` + `chunk.go` + `embed.go` + `extract.go`. It is a clean RAG, **not** (in this
package) an automatic learn-from-experience loop:

- **Ingestion** (`IndexDoc`): a knowledge *document* → `ChunkText` (700 chars, 80 overlap) →
  `EmbedTexts` (batched 16, embedding input = category+title+chunk) → store chunks with vectors
  (`ReplaceKnowledgeChunks`). Documents come from **uploads** — `extract.go` pulls text from
  `.md/.txt/.csv/.json` (raw, GBK→UTF-8 safe) and `.docx/.pdf` (via a sandboxed python subprocess,
  30s timeout against zip-bomb/parser-DoS). So the base is **curated docs**, not auto-mined runs.
- **Retrieval** (`Search(query, taskID, topK)`): if pgvector + embedder + key are ready, embed the
  query and `SearchKnowledgeVector` across **global + the task's own** scope → "semantic"; any
  failure (no pgvector / embed error) **falls through to keyword search**. Graceful degradation —
  the feature never hard-blocks a run.
- **Observability**: `SearchAndLog` records every retrieval (task, agent, query, scope, mode, topK,
  hit count, doc ids). Agents reach it via `agent/tools_knowledge.go` (82 lines).

**For true self-learning we combine two mechanisms seen across the two codebases:**
1. **Retrieval** at planning time — AntiFox's pgvector RAG (above), injected like the planner's other
   data (framed as untrusted data).
2. **Write-back from experience** — ARTEX's **RSI lessons / outcome records**: a `lessonsBlock`
   rendered from task *outcome* records, framed with a data envelope (`frameLessonsBlock`) and
   appended to the planner/worker system prompt ("never editable through the prompt UI"). That is
   the "learn from what worked / dead-ended" half.
   → **Our design (pass 4):** after a task, extract its lessons (what class on what surface
   produced/failed, with evidence) into the knowledge base; retrieve relevant ones at planning time.
   Both must be framed as **data, not instructions** (same nonce-boundary discipline).

## 4. The skills library (26 — reuse directly)

`skills/`: api-recon, api-security-testing, business-logic-testing, cloud-security-audit,
command-injection-testing, container-security-testing, csrf-testing, deserialization-testing,
file-upload-testing, idor-testing, incident-response, ldap-injection-testing,
mobile-app-security-testing, network-penetration-testing, playwright-cli, report-generation,
scopesentry, secure-code-review, security-automation, security-awareness-training,
sql-injection-testing, ssrf-testing, vulnerability-assessment, xpath-injection-testing, xss-testing,
xxe-testing.

For **web2 HackerOne** the directly-relevant set: `api-recon`, `api-security-testing`,
`business-logic-testing`, `idor-testing`, `ssrf-testing`, `xss-testing`, `sql-injection-testing`,
`csrf-testing`, `file-upload-testing`, `xxe-testing`, `command-injection-testing`,
`deserialization-testing` + `report-generation`. These map onto / extend our existing
`.claude/skills/` (idor, ssrf, auth-jwt) and ARTEX's `api-security`/`api-recon`. Same YAML-frontmatter
+ Markdown format; loaded from a skill dir. (Pass 3b: read 3–4 in full to confirm the gate/evidence
discipline matches ARTEX's, then pick the set we adopt.)

## 5. Where AntiFox and our target diverge (keep in mind)

- **LLM access:** AntiFox is API-key based (`ANTHROPIC_API_KEY`/`OPENAI_API_KEY` or UI config). We
  drive **local CLIs on a subscription, no API keys** — so `engine/llm/*` is reference-only; our
  provider layer is a subprocess adapter around `claude -p` / `codex exec`.
- **Report rendering:** AntiFox shells to `python-docx`. We can keep that (python is already here) or
  render Markdown → the operator exports. Decide in pass 4.
- **Scale:** AntiFox/ARTEX are full products (Postgres, Next.js, RBAC, S3). Our first Go cut should be
  the **spine** (dual-graph in Postgres or SQLite, the engine loop, the gates, one observation
  dashboard), not the whole feature set.

## 6. Still to read (pass 3b, before the design)

- `engine/agentcore/agentcore.go` (515) — the actual loop we translate; and `engine/llm/boundary.go`
  (147) — the untrusted nonce boundary implementation.
- `engine/hook/`, `engine/permission/`, `engine/compaction/` — the control + context layer.
- `agent/tools_knowledge.go` + the db knowledge layer — whether/how the agent writes knowledge back.
- `report/` — the evidence-driven kill-chain + docx pipeline (our delivery model).
- A diff of AntiFox's `agent/planner.go` / `worker.go` (leaner) against ARTEX's to see what the fork
  simplified — our template should start from the leaner one.
- 3–4 skills in full.

Then **pass 4: our Go design doc** — synthesize ARTEX (depth) + AntiFox (delivery + self-contained
engine + RAG) into: the schema subset, the role loop, the CLI-subprocess engine adapter, the gates
(goal/target/egress/untrusted-boundary), the observation dashboard, and the self-learning loop.
