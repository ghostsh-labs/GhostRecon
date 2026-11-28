# GHOST (Go)

Authorized bug-bounty orchestrator harness. Go backend + Postgres/pgvector, driven by
your local `claude` / `codex` CLIs (no API keys). Watch the flow in a dashboard; never
auto-submits. Design spec: `../knowledge/artex-review/04-ghost-go-design.md`.

The dashboard at **http://127.0.0.1:8787/** shows task briefs, recorded worker output,
findings and a read-only task conversation. It receives activity over Server-Sent Events.

## Prerequisites (install once)
```powershell
winget install GoLang.Go
winget install Docker.DockerDesktop     # Windows: needs WSL2 -> `wsl --install` (admin) + reboot, then launch Docker once
```
On Linux (e.g. a Kali VM) Docker is native — no WSL2 step.

## Run it (one command)
```powershell
.\start.ps1      # Windows: compose up Postgres+pgvector, build, run
./start.sh       # Linux/macOS
```
That brings up the database (`docker compose up -d`), builds, and runs GHOST, which creates the
`vector` extension and all tables itself on first connect. `GHOST_PG_DSN` overrides the default DSN
(`postgres://postgres:ghost@127.0.0.1:5432/ghost?sslmode=disable`). The DB keeps running after you
Ctrl-C GHOST; stop it with `docker compose down` (add `-v` to wipe its data).

## Or step by step
```bash
docker compose up -d        # Postgres+pgvector (healthcheck'd)
go mod tidy                 # first time: fetch pgx + deps
go test ./intake/           # the goal-gate (no DB needed)
go run ./cmd/ghost          # connects, applies the schema, serves the dashboard
```

## Layout
```
cmd/ghost/      entry point (flags, wiring, graceful drain)
db/             pgx pool + schema.sql (the dual-graph)  ·  intake/ writes here
intake/         goal-gate: confirm a task is legit + in-scope BEFORE any LLM token (pre-LLM, deterministic)
engine/         planner and worker iterations
agent/          local CLI integration
server/         localhost HTTP API, event stream and embedded browser dashboard
```
