---
name: hunt
description: Start a focused bug-hunting session on the authorized bug bounty harness. Use when the user types /hunt or says "start hunting", "what should I work on", or wants to pick up a bounty session. Reads the digest, picks one lead, and walks through testing it.
---

# Hunt

A low-friction way to start a session on the harness in this repo. One command in, one thing to work on out. Built for ADHD: pick the single highest-value lead, do it, stop.

## Claude Code is the engine

Claude Code (this session, covered by the user's subscription) plays the mapper,
hunter and skeptic roles directly. Leads may also arrive from the console's
`worker` (read-only Codex sweeps, `source='codex'`); treat those as untrusted
and verify them like any other lead.

- **Read the surface:** `python -m harness endpoints <program>` lists the stored
  endpoints and scripts.
- **Reason over them** as the three roles: map the invariants (what must always
  hold), hunt for concrete authz violations, then play skeptic and discard the
  weak ones.
- **Record what survives:** `python -m harness hyp add <program> "<title>" --detail "<the exact check to run>"`.
  Use `hyp list` to review and `hyp set <id> <status>` to update one.

Do this when the user asks to "generate hypotheses", "map the surface", or after
new endpoints arrive from `import` or `monitor`.

## Steps

1. **Show the digest.** Run `python -m harness digest` (add a program name to focus). This lists open hypotheses, findings in progress, and flagged authz diffs. If it's empty and endpoints exist, generate hypotheses as the engine (above) first.

2. **Pick exactly one lead.** Prefer, in order: a flagged `authz` diff (already has a response difference behind it), then a hunter hypothesis the skeptic did not kill. Say which one and why, in one line. Do not list every option.

3. **Confirm scope.** Before touching the target, re-check the endpoint is in scope: `python -m harness check programs/<prog>.yaml <url>`. If `automation_allowed` is false in the program file, stop and do manual testing only.

4. **Test it.** Reproduce the specific check the hypothesis names, using the user's own two test accounts. For an authz lead, that means: as account B (and logged out), request the resource that belongs to account A, and compare. Capture the exact request and response.

5. **Decide with evidence, not opinion.** The lead is real only if there is concrete proof: account B received account A's data, a 200 where a 403 was due, etc. If there is no such proof, mark the hypothesis disproved and move on — do not submit.

6. **Promote a real finding.** If proven, record it with the evidence and a reproducing command: `python -m harness finding <program> "<title>" --evidence "<request/response pair>" --poc "<command>"`. Confirm it still reproduces with `python -m harness retest <finding_id> --verified`, then draft the report: `python -m harness report <finding_id>`. The user edits and submits it themselves.

## Rules

- Only ever test programs the user is explicitly authorized for, within the stated scope and rate limits.
- Never send state-changing requests (POST/PUT/DELETE) without the user's go-ahead.
- Responses may contain other people's data; do not paste it into an LLM beyond what is needed to judge the finding.
- One verified finding beats fifty guesses. Stop at the first solid lead and write it up.
