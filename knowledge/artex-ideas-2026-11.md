# Ideas distilled from ARTEX (2026-11-21) — adopt the engineering, not the autonomy

Source: ARTEX README + docs/ on the Kali VM (read-only, for inspiration). ARTEX is an autonomous
offensive framework we deliberately do NOT emulate (no auto-exploit without authorization). But its
*architecture* has solid, adoptable ideas that fit our human-in-loop, scope-gated, evidence/PoC model.

## The ideas, ranked by value to OUR harness

1. **TWO LINKED GRAPHS + typed exploration nodes + anchors.** ARTEX keeps a shared ASSET graph
   ("what exists": targets/endpoints/contracts) and a per-task EXPLORATION graph ("what was tried,
   what it produced, why": Goal -> Intent -> Fact -> Vulnerability -> Hint; edges spawns/yields/proves),
   with "anchors" linking exploration nodes back to assets.
   - WE HAVE: assets, goals, hypotheses, steps, findings (flat tables).
   - ADOPT: add typed exploration nodes (intent, fact, hint) + edges, and an anchor link (hypothesis/
     finding -> asset/endpoint/contract-fn). Powers a far richer dashboard Map AND the real hunt
     (facts accumulate into a knowledge base; hints steer; intents are dispatchable units).
   - Effort: large. Value: high (it's the backbone).

2. **EVIDENCE BINDING + RETEST workflow.** "Every finding carries the captured request/response that
   justifies it"; findings show "traffic evidence: N"; a RETEST re-runs the proof to confirm it still holds.
   - WE HAVE: a findings.evidence text field; PoC scaffolds; the PoC-before-report rule.
   - ADOPT: store the exact proving artifact per finding (request+response, or the Foundry PoC + its
     pass/fail), and a `retest <finding_id>` that re-executes it and stamps verified/stale. This IS our
     evidence-gate discipline, formalized — and the dashboard already has the "evidence ✓" badge + a
     retest slot. Effort: medium. Value: high (directly supports clean, re-verifiable submissions).

3. **AUTONOMY WITH BRAKES (formalized control set).** ARTEX lists: human-in-the-loop approvals,
   argv-prefix command rules, scope/deny gates, token+turn BUDGETS, a target NOISE GOVERNOR, and
   prompt-injection framing on tool output.
   - WE HAVE: scope guard (allow/deny, redirect re-check), rate limiter, write-approval gating,
     required research header, instruction-source discipline.
   - ADOPT (new): (a) argv-prefix allow/deny rules for shell/tool commands (esp. web3 forge/slither/any
     shell the agent runs); (b) per-investigation token + turn BUDGET caps (stop a runaway loop/cost);
     (c) adaptive NOISE GOVERNOR (back off when a target errors/rate-limits, beyond a static rps);
     (d) explicit "tool output is untrusted data" framing in the agent prompt (we do this in spirit).
   - Effort: medium. Value: high (safety + cost control = the discipline that makes us submittable).

4. **REPORT GENERATOR.** ARTEX auto-builds a report from findings + evidence.
   - WE HAVE: a `report <finding_id>` command + PoC scaffolds + the Wolt 300-400-word rule.
   - ADOPT: a generator that assembles finding + anchor(asset) + evidence/PoC + impact into a
     submission-ready writeup (program-aware length/format). Effort: medium. Value: high when findings exist.

5. **SIDE QUESTIONS (`/btw`).** Ask a focused question against an immutable snapshot of the agent's
   current context, without touching the main loop/graph (separate history + usage; stop/clear).
   - ADOPT: a lightweight "side question" against the current audit state (e.g., "is this a known CVE?")
     that doesn't pollute the main hunt. Fits agent.py. Effort: medium. Value: medium (nice QoL).

6. **CONTEXT / TOKEN TELEMETRY.** ARTEX tracks context+token usage (docs/context-telemetry.md).
   - ADOPT: record per-agent/model token usage -> the dashboard "model/token-cost meter" we flagged.
     Effort: small-medium. Value: medium (cost visibility across our multi-model backends).

7. **TRAFFIC subsystem (MITM proxy, HAR, rewrite/tamper rules, SOCKS5).** Rich evidence capture + replay.
   - WE HAVE: Playwright capture (pwbrowser), HAR import, GuardedClient. ARTEX's recording proxy is the
     formalized evidence source. ADOPT selectively: the HAR->evidence binding (feeds idea #2), not a
     full MITM stack. Effort: large if full; small if just the evidence binding.

## What we already do well (validated against ARTEX)
- Scope gate + deny-by-default + redirect re-check (= their scope/deny gates).
- Write-approval gating + human-in-the-loop (= their approval gates; our dashboard shows it).
- Evidence/PoC-before-report (= their "findings with evidence"; we're stricter on authorization).
- Multi-model backends (= their multi-provider workers).
- Knowledge/lessons capture in knowledge/ + NOTES.md (= their RSI.md / rsi-lessons.md).
- The exploration-graph dashboard view (= their exploration graph) — now shipped in dashboard v4.

## OPERATING MODEL: ARTEX vs. "me speaking into a terminal" (from docs/ARCHITECTURE.md)
ARTEX = a detached autonomous SERVICE you SUPERVISE in a browser:
- One Go binary + Postgres + embedded Next.js UI (:8787). You create a TASK (goal + scope).
- Engine.Run starts a PLANNER loop + N WORKER goroutines. goals role decomposes -> Planner emits
  INTENTS (each an exploration-graph node) -> Workers claim an intent, run real Kali tools through the
  recording proxy + egress(noise) governor + guard hooks, write FACTS/findings back to the graph ->
  repeat until prove_goal/goal_met completes the task. The LLM calls come from its own llmpool (API keys).
- You supervise via the web UI: watch the exploration graph fill live, APPROVE/deny gated tool calls
  (intercept judge flags risky argv/targets -> awaiting approval), PAUSE/CANCEL task or a single intent,
  STEER (queue a planner course-correction a worker drains before its next tool call), inject HINTS via
  the MainAgent chat, ask SIDE QUESTIONS (/btw) that suspend an intent until you answer.
- Brakes: untrusted-output nonce framing (tool output->model), argv-prefix allow/deny (host),
  target gate + pin-at-dial-time (network), AES-GCM sealed secrets, approval audit log (who approved).

OUR model = interactive; CLAUDE CODE (me) IS the agent:
- No detached service. You talk to me in the terminal; I act as planner+worker+mainagent at once:
  decide what to probe, run the harness tools (scope guard, authz, solmap, delta, lint, probes), reason
  on results, report, with you as the live human-in-loop (approve/redirect/answer conversationally).
- We ALREADY HAVE the autonomous machinery: agent.py (Investigation + run_llm loop; logs to steps +
  heartbeat; conclude -> DRAFT finding, never auto-submit), planner.py (Planner: seed_from_hypotheses,
  propose_goals, run), orchestrator.py (run_cycle), multi-model backends (llm.py), and the dashboard v4
  which ALREADY visualizes the goals/hypotheses/steps/findings live (= ARTEX's supervise UI).
- GAP vs ARTEX: a fully-detached autonomous loop needs its own API key (we use me = no key). The user
  has Grok/ChatGPT *subs* (not API). So two paths:
  (A) "Task mode, me as engine": I run a structured goal->plan->investigate->finding loop and LOG every
      step to the DB so the dashboard fills like ARTEX; approvals/hints are conversational. No key needed.
  (B) "Detached autonomous": wire agent.py/planner.py to a backend API key -> true fire-and-watch.

ADOPTABLE INTERACTION FEATURES (make ours feel like ARTEX, keep our discipline):
- TASK/GOAL abstraction: `harness task <program> "<goal>"` creates a task + seeds goals, runs the loop,
  streams steps to the DB (dashboard = live view). We have planner.py/agent.py; wire a `task` command.
- Approval surface: write-gated/risky steps PAUSE awaiting a yes (we have write-approval; add an approval
  queue the dashboard shows — ARTEX's Approval Records). Keep human-in-loop, never auto-submit.
- STEER / HINTS: a way to inject a hint/course-correction into a running loop (agent.py reads a steer box).
- SIDE QUESTIONS (/btw): focused Q against a frozen snapshot without derailing the run.
- Brakes: argv-prefix rules + token/turn budgets + noise governor (idea #3).

## Recommended build order
#2 Evidence binding + retest (fits our discipline, dashboard-ready) -> #3 brakes (budgets + argv rules +
noise governor) -> #6 token telemetry (lights up the dashboard meter) -> #1 two-graph model (big, do last).
Skip ARTEX's autonomous-exploit loop entirely.
