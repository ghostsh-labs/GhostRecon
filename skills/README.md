# GhostBounty skills

Each turn, the orchestrator loads the active task's `skill` and injects it into the engine
prompt. A skill name is resolved against these locations, first hit wins:

1. `skills/<name>.md`                      (orchestration skills, this directory)
2. `.claude/skills/<name>/SKILL.md`        (the repo's Claude playbooks)
3. `.claude/skills/<name>-hunting/SKILL.md`(e.g. `idor` → `idor-hunting`, `ssrf`, `auth-jwt`)

So `idor`, `ssrf`, and `auth-jwt` reuse the existing hunting playbooks without duplication,
while `recon` and `triage` below are specific to the planning loop. If a skill name resolves to
nothing, the orchestrator injects a short generic note and tells the planner the skill file was
missing.
