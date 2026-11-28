# Bug Bounty Harness

For the current deployment, verification record, and next approved decision point, see the [GHOST agent handoff](HANDOFF.md).

A local tool for finding real bugs in **authorized** bug bounty programs, with as
little friction as possible. You steer from a browser console; a worker does the
legwork; nothing becomes a finding without a PoC that reproduces, and nothing is
ever submitted for you.

> Only test programs you are explicitly authorized for, inside their scope and
> rate limits. Use your own test accounts, never anyone else's data.

## Browser dashboard

With Go installed and Docker running, start GHOST from the repository root.

```powershell
.\ghost\start.ps1
```

Open **http://127.0.0.1:8787/**. Use **Task index** to find a task by program,
goal, ID or status. **Overview** shows the selected task's goal, status, latest
activity and reporting workers. Select a worker to open its filtered output.
**Program scope** shows the recorded task targets, program inclusions and
exclusions, rules and original policy. **Activity** shows up to 500 delivered
events and a conversation for looking up task records. Questions and drafts stay
with each task until reload. In **Findings**, filter by state or text and choose
**Download summary** to save the visible records locally.

The browser console is the Go application in `ghost/` and uses PostgreSQL.
The Python CLI in `harness/` uses its own SQLite store. The retired Python
dashboard lives in `attic/`. See [GHOST setup](ghost/README.md).

## Python setup

```
pip install -r requirements.txt
```
Optional, only for the jobs that need them:
- `pw capture` (log in through a browser): `pip install playwright && playwright install chromium`
- Contract auditing: [Foundry](https://getfoundry.sh) (`forge`) and optionally `slither`
- The Python queue worker: the Codex CLI, logged in (`codex` on your PATH, or set `CODEX_BIN`)

## GhostBounty: the terminal orchestrator

For a single focused objective on one target, `ghostbounty.py` runs a disciplined,
single-step planning loop over a **local** CLI engine you are already signed in to
(`claude -p`, or `codex exec` with `--engine codex`) and renders progress in a live
`rich` terminal dashboard — no web server, no API keys, no auto-submission.

```
python ghostbounty.py --target app.example.com --objective "find broken object authorization"
python ghostbounty.py --resume                         # continue state/planner.json
python ghostbounty.py --target example.com --objective demo --dry-run   # no engine call
```

- **Scope is the authorization boundary.** `state/scope.json` ships with a non-authorizing
  placeholder (`example.com`). The run aborts unless `--target` matches `in_scope_domains`
  and `jurisdiction` is `US-ONLY`. Adding an asset there is you asserting you may test it.
- **One atomic turn at a time.** Each iteration loads the active task's skill (from `skills/`,
  falling back to the `.claude/skills/*-hunting/` playbooks), injects `prompts/planner_system.md`
  + `ARCHITECTURE_FLOW.md` + current JSON state, runs the engine, and applies the JSON state
  patch it returns. No blind scanner dumps — every task tests a written hypothesis.
- **State** lives in `state/planner.json` (objective, hypotheses, task tree), `state/findings.json`
  (evidence-gated; nothing auto-submitted), and `state/telemetry.log`. See `ARCHITECTURE_FLOW.md`.

The four live panels: scope-lock header, Planner Brain, the task/hypothesis tree, and
findings + telemetry. This complements the persistent `harness/` system below; both reuse the
same engine conventions and skill playbooks.

## The three jobs

**1. Web testing** (live sites). Every request is scope-checked, rate-limited and logged.
1. Create `programs/<name>.yaml` from the program's policy page (nothing else).
   Leave `automation_allowed: false` unless the rules allow automated testing:
   ```yaml
   name: acme
   in_scope: [acme.com, "*.acme.com", api.acme.org/v2]
   out_of_scope: [status.acme.com]
   allowed_ports: [80, 443]
   rate_limit_rps: 1.0          # at or below the program's stated limit
   automation_allowed: false
   required_headers:            # if the program asks for an identifying header
     X-Bug-Bounty: your-username
   ```
2. Capture a logged-in session: `pw capture programs/<name>.yaml <url> --label A`
   (and again as account B), then `pw identities <name> --domain <host>`.
   Or export HARs and use `sessions` / `import`.
3. `authz programs/<name>.yaml identities.<name>.yaml` replays each endpoint as
   A, B and logged-out, and flags leaks as hypotheses.
4. `monitor programs/<name>.yaml data/<name>_watch.txt` watches JS/API files for
   changes; `auto programs/<name>.yaml` runs monitor + authz + digest in one go.

**2. Code and contract auditing** (local repos; read, never executed). See
[`knowledge/web3-workflow.md`](knowledge/web3-workflow.md). Short version:
`web3 init` (pinned clone), `map` / `reach` (attack surface), `delta` (what
changed since the audit), `ki` (known issues), `lint`, then prove it with
`web3 test` (Foundry).

**3. Leads to findings** (the evidence gate, shared by both jobs above).
- `hyp add | list | set`: leads.
- `finding <program> "<title>" --evidence "..." --poc "<command>"`: draft finding.
- `retest <id> --verified`: re-runs the PoC; verified only if it reproduces.
- `report <id>`: paste-ready writeup. You review it and submit it yourself.

Run `python -m harness --help` for every command.

## Layout

| Path | What's there |
|---|---|
| `ghost/` | Go browser dashboard, engine and PostgreSQL store |
| `harness/` | Python CLI (`worker.py` queue worker, `client.py`+`scope.py` guarded HTTP, `db.py` state, `web3/` audit tools) |
| `programs/` | one scope file per program |
| `targets/`, `web3/contests/` | cloned code under audit (untrusted, not in git) |
| `data/harness.db` | everything the tool knows: assets, requests, leads, findings, activity (not in git) |
| `knowledge/` | what we've learned per target, methodology notes, project history |
| `.claude/skills/` | Claude project skills, including `/hunt`, `/source-evidence-review`, `/remediation-review`, `/api-evidence-review`, and `/dashboard-browser-qa` |
| `attic/` | retired code: the AI loops that need a paid Anthropic API key. Kept in case you get one. |

## Safety rules (built in)

- Scope guard denies by default; out-of-scope always wins; redirects are re-checked;
  state-changing requests need explicit approval.
- Backs off automatically when a target pushes back (429/503).
- `retest` refuses destructive PoC commands unless you pass `--force`.
- The worker runs Codex read-only and treats its output as untrusted leads.
- Secrets (`identities.*.yaml`), the database and cloned targets are git-ignored.

`python -m pytest -q` checks everything still works.
