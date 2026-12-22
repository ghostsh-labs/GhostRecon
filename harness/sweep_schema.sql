-- Recon sweep store: one SQLite file per case (cases/<slug>/sweep.sqlite, or
-- state/sweep.sqlite for the single workspace). Python writes it; the Go dashboard
-- reads it for run status, the live activity stream and transcript inspection.
-- Evidence itself stays in planner.json; nothing here is read back by the planner.

CREATE TABLE IF NOT EXISTS sweep_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    heartbeat_at TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('running', 'completed', 'stopped', 'failed', 'interrupted')),
    stop_reason TEXT NOT NULL DEFAULT '',
    mode TEXT NOT NULL CHECK (mode IN ('passive', 'active')),
    seed_kind TEXT NOT NULL,
    seed_value TEXT NOT NULL,
    goal TEXT NOT NULL DEFAULT '',
    engine TEXT NOT NULL,
    max_rounds INTEGER NOT NULL,
    max_tool_calls INTEGER NOT NULL,
    rounds INTEGER NOT NULL DEFAULT 0,
    tool_calls INTEGER NOT NULL DEFAULT 0,
    new_artifacts INTEGER NOT NULL DEFAULT 0,
    new_exposures INTEGER NOT NULL DEFAULT 0,
    pid INTEGER NOT NULL DEFAULT 0,
    parent_run_id INTEGER REFERENCES sweep_runs(id),
    config_json TEXT NOT NULL DEFAULT '{}'
);

-- Append-only activity stream. worker: system | planner | worker | analyzer | reviewer | strategist.
-- kind: round | intent | tool | evidence | blocked | warning | error | analysis | text | stop.
CREATE TABLE IF NOT EXISTS sweep_activity (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES sweep_runs(id),
    at TEXT NOT NULL,
    round INTEGER NOT NULL DEFAULT 0,
    worker TEXT NOT NULL,
    kind TEXT NOT NULL,
    summary TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    tool TEXT NOT NULL DEFAULT '',
    target TEXT NOT NULL DEFAULT '',
    artifact_ids TEXT NOT NULL DEFAULT '[]',
    invocation_id INTEGER,
    is_error INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS sweep_activity_run ON sweep_activity(run_id, id);

-- One row per dispatched (tool, target). Completed rows are the cross-run dedup set.
CREATE TABLE IF NOT EXISTS sweep_tool_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES sweep_runs(id),
    round INTEGER NOT NULL,
    tool TEXT NOT NULL,
    target TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('running', 'completed', 'failed', 'skipped')),
    started_at TEXT NOT NULL,
    finished_at TEXT,
    new_artifacts INTEGER NOT NULL DEFAULT 0,
    message TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS sweep_tool_runs_key ON sweep_tool_runs(tool, target, status);
CREATE INDEX IF NOT EXISTS sweep_tool_runs_status ON sweep_tool_runs(run_id, status);

-- Engine transcripts: the exact text sent to the CLI and its reply, credential-masked.
-- Changing this table needs a matching step in SweepStore.migrate (stores created earlier keep the old CHECK).
CREATE TABLE IF NOT EXISTS invocation_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER REFERENCES sweep_runs(id),
    round INTEGER NOT NULL DEFAULT 0,
    role TEXT NOT NULL CHECK (role IN ('planner', 'strategist', 'auditor', 'analyzer', 'reviewer', 'ask')),
    engine TEXT NOT NULL,
    prompt_text TEXT NOT NULL,
    response_text TEXT NOT NULL DEFAULT '',
    error_text TEXT NOT NULL DEFAULT '',
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS invocation_records_run ON invocation_records(run_id, id);

-- Structured HTTP receipt ledger for active target requests (auth/secret headers masked, body capped).
CREATE TABLE IF NOT EXISTS http_exchanges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    method TEXT NOT NULL,
    url TEXT NOT NULL,
    status INTEGER NOT NULL DEFAULT 0,
    error_text TEXT NOT NULL DEFAULT '',
    request_headers TEXT NOT NULL DEFAULT '',
    response_headers TEXT NOT NULL DEFAULT '',
    body_preview TEXT NOT NULL DEFAULT '',
    body_truncated INTEGER NOT NULL DEFAULT 0,
    response_bytes INTEGER NOT NULL DEFAULT 0,
    response_sha256 TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS http_exchanges_url ON http_exchanges(url, id);

-- Per-round durable sweep checkpoints for crash recovery and --resume.
CREATE TABLE IF NOT EXISTS sweep_checkpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES sweep_runs(id),
    round INTEGER NOT NULL,
    phase TEXT NOT NULL DEFAULT '',
    state_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS sweep_checkpoints_run ON sweep_checkpoints(run_id, round, id);

-- Persisted deterministic / LLM coverage audits.
CREATE TABLE IF NOT EXISTS sweep_audits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER REFERENCES sweep_runs(id),
    created_at TEXT NOT NULL,
    completeness_pct INTEGER NOT NULL DEFAULT 0,
    audit_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS sweep_audits_run ON sweep_audits(run_id, id);
