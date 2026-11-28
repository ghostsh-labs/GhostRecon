# GHOST on Kali: read this first

This is how to run GHOST on your own Kali machine. It isn't a package: you get
one binary, one compose file and two helper scripts.

GHOST is a single executable. The dashboard (HTML/JS/CSS), the schema and
migrations 001–007 are compiled into it, so the binary is the only GHOST file the
Kali machine needs. Everything else here is the database and the CLIs it calls.

## 1. Prerequisites on Kali

| What | Version | Needed for |
|---|---|---|
| Docker Engine + Compose | any current (`docker.io` from Kali repos) | Postgres + pgvector |
| Claude Code CLI | current | every planner/worker step (`claude --print`) |
| Go | **1.25 or newer** (`go.mod` says `go 1.25.0`; built and tested here with 1.27.4) | only if you build on Kali; not needed to run a binary you copied |
| Ollama + `nomic-embed-text:v1.5` | current | only for `-dedup`, which is **off**; skip for now |
| Codex CLI | optional | only if you pick the Codex engine instead of Claude |

```sh
# Docker + Compose
sudo apt update
sudo apt install -y docker.io docker-compose
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"      # then log out and back in
docker compose version || docker-compose version   # use whichever one answers

# Claude Code CLI (as the same user that will run ./ghost)
curl -fsSL https://claude.ai/install.sh | bash
claude                                # first run asks you to sign in; or type /login inside it
claude --print "say ok"               # must print a reply; GHOST calls the CLI exactly like this

# Go: only if you want to build on Kali
sudo apt install -y golang-go && go version   # must say go1.25 or newer; otherwise use the tarball from go.dev/dl

# Ollama: only when you turn -dedup on later
curl -fsSL https://ollama.com/install.sh | sh
ollama pull nomic-embed-text:v1.5
```

GHOST finds `claude` on `PATH`. If it lives somewhere else, set
`GHOST_CLAUDE_BIN=/full/path/to/claude` (and `GHOST_CODEX_BIN` for Codex).

## 2. Get the binary

**Option A: build on Windows, copy one file** (what was tested):

```sh
# on Windows, in Git Bash, from the ghost/ folder
sh build.sh                # -> dist/ghost-linux-amd64 (static ELF, CGO off)
sha256sum dist/ghost-linux-amd64
```

Copy `dist/ghost-linux-amd64`, `docker-compose.yml` and `scripts/` to Kali, e.g. into
`~/ghost/`. Check the SHA-256 on Kali matches, then `chmod +x ghost-linux-amd64`.

**Option B: build on Kali** (needs Go 1.25+ and the repo):

```sh
cd ghost && sh build.sh native     # -> dist/ghost
```

The build command either way is
`CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o dist/ghost-linux-amd64 ./cmd/ghost`.

## 3. Database: pick fresh or carry your data over

Start Postgres + pgvector (from the folder holding `docker-compose.yml`):

```sh
docker compose up -d                       # container ghost-pg on 127.0.0.1:5432 only
until [ "$(docker inspect -f '{{.State.Health.Status}}' ghost-pg)" = healthy ]; do sleep 2; done
```

**Fresh start:** do nothing else. On first run GHOST creates the `vector`
extension, the tables and applies migrations 001–007 itself.

**Carry the Windows data over.** Do this before the first `./ghost` run on Kali:

```sh
# on Windows (Git Bash, ghost/ folder). Stop GHOST first for a clean snapshot.
sh scripts/db-dump.sh ghost-transfer.dump   # prints the sha256; write it down

# copy ghost-transfer.dump to Kali, then on Kali:
sh scripts/db-restore.sh ghost-transfer.dump <sha256-from-windows>
```

`db-restore.sh` checks the SHA-256 and refuses if the target database already has
tasks (set `GHOST_RESTORE_FORCE=1` to overwrite on purpose). It prints the restored
migration ledger, which should list 001–007.

Raw commands, if you'd rather not use the scripts:

```sh
# Windows
docker exec ghost-pg pg_dump -U postgres -d ghost -Fc -f /tmp/g.dump
docker cp ghost-pg:/tmp/g.dump ghost-transfer.dump
# Kali
docker cp ghost-transfer.dump ghost-pg:/tmp/g.dump
docker exec ghost-pg pg_restore -U postgres -d ghost --clean --if-exists --no-owner --exit-on-error /tmp/g.dump
```

(In Git Bash on Windows, prefix the `docker exec` and `docker cp` lines with
`MSYS_NO_PATHCONV=1`, or `/tmp` gets rewritten into a Windows path.)

## 4. Run it

```sh
./ghost-linux-amd64          # reasoning-only (default). No -live, no -dedup.
```

Then open **http://127.0.0.1:8787** in a browser on the Kali machine. Expected log lines:

```
[db] connected; dual-graph schema applied; migration 001_finding_review verified
[http] observation dashboard on http://127.0.0.1:8787
```

Ctrl-C stops GHOST; the database keeps running (`docker compose stop` to stop it).
Useful flags: `-addr` (default `127.0.0.1:8787`), `-dsn` or env `GHOST_PG_DSN`
(default `postgres://postgres:ghost@127.0.0.1:5432/ghost?sslmode=disable`).
`-live` makes real gated HTTP requests, so only use it deliberately and with the
program's researcher header saved first.

## 5. Verify on Kali (2 minutes)

```sh
file ghost-linux-amd64                     # ELF 64-bit LSB executable, x86-64, statically linked
docker exec ghost-pg psql -U postgres -d ghost -Atc "SELECT name FROM schema_migrations ORDER BY name"
#   (after the first run) 001_finding_review … 007_fact_evidence: seven rows
curl -s http://127.0.0.1:8787/api/tasks    # [] on a fresh DB, your tasks after a restore
curl -sI http://127.0.0.1:8787/ | grep -i cache-control   # no-cache, no-store, must-revalidate
claude --print "say ok"                    # the CLI the agents use is signed in
```

Then create a small task in the dashboard and press Run once in reasoning-only
mode. Activity should show planner/worker events. If it shows a "claude sign-in
failed" error instead, run `claude` again as this same user and sign in.

## Notes

- Everything listens on localhost only (GHOST on 127.0.0.1:8787, Postgres on 127.0.0.1:5432).
- The dedup calibration view reads `dedup/testdata/calibration_pairs.json` relative to
  the working directory. It's only used with `-dedup`; pass `-calibration-file` if you need it.
- `start.sh` (build from source + run) still works on Kali if you prefer it.
- Scripts are run with `sh …` so a lost executable bit after copying doesn't matter.
