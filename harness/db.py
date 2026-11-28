"""SQLite state store: what exists, what was sent, what was tried, what was found."""
from __future__ import annotations

import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS scope_tasks (
    id INTEGER PRIMARY KEY,
    request_id TEXT NOT NULL UNIQUE,
    program TEXT NOT NULL,
    policy TEXT NOT NULL,
    brief_revision INTEGER,
    created TEXT NOT NULL DEFAULT (datetime('now')),
    finished TEXT,
    status TEXT NOT NULL DEFAULT 'queued',
    output TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS scope_task_pulses (
    task_id INTEGER PRIMARY KEY REFERENCES scope_tasks(id),
    seen TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS program_briefs (
    program TEXT PRIMARY KEY,
    policy TEXT NOT NULL,
    stage TEXT NOT NULL,
    revision INTEGER NOT NULL,
    updated TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS brief_assets (
    program TEXT PRIMARY KEY,
    included TEXT NOT NULL,
    excluded TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS review_runs (
    id INTEGER PRIMARY KEY,
    program TEXT NOT NULL,
    objective TEXT NOT NULL,
    model TEXT NOT NULL,
    created TEXT NOT NULL DEFAULT (datetime('now')),
    results TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS desk_plans (
    id INTEGER PRIMARY KEY,
    program TEXT NOT NULL,
    brief_revision INTEGER NOT NULL,
    objective TEXT NOT NULL,
    model TEXT NOT NULL,
    tools TEXT NOT NULL,
    results TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'ready',
    version INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY,
    program TEXT NOT NULL,
    kind TEXT NOT NULL,             -- host | js | endpoint | schema
    value TEXT NOT NULL,
    content_hash TEXT,              -- for change monitoring
    first_seen TEXT NOT NULL DEFAULT (datetime('now')),
    last_seen TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE (program, kind, value)
);
CREATE TABLE IF NOT EXISTS requests (
    id INTEGER PRIMARY KEY,
    program TEXT NOT NULL,
    ts TEXT NOT NULL DEFAULT (datetime('now')),
    method TEXT NOT NULL,
    url TEXT NOT NULL,
    identity TEXT,                  -- which test account (A, B, anon)
    status INTEGER,
    blocked_reason TEXT,            -- set if the guard refused it
    response_hash TEXT,
    response_len INTEGER
);
CREATE TABLE IF NOT EXISTS hypotheses (
    id INTEGER PRIMARY KEY,
    program TEXT NOT NULL,
    created TEXT NOT NULL DEFAULT (datetime('now')),
    title TEXT NOT NULL,
    detail TEXT,
    source TEXT,                    -- mapper | hunter | manual
    status TEXT NOT NULL DEFAULT 'open'  -- open | testing | disproved | confirmed
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY,
    program TEXT NOT NULL,
    hypothesis_id INTEGER REFERENCES hypotheses(id),
    created TEXT NOT NULL DEFAULT (datetime('now')),
    title TEXT NOT NULL,
    severity TEXT,
    evidence TEXT NOT NULL,         -- concrete proof required, never LLM opinion
    status TEXT NOT NULL DEFAULT 'draft'  -- draft | verified | submitted | dup | invalid | paid
);
CREATE TABLE IF NOT EXISTS goals (
    id INTEGER PRIMARY KEY,
    program TEXT NOT NULL,
    title TEXT NOT NULL,
    hypothesis_id INTEGER,
    priority INTEGER DEFAULT 5,      -- lower = sooner
    status TEXT DEFAULT 'pending',   -- pending | active | proven | disproven | exhausted
    verdict TEXT,
    created TEXT NOT NULL DEFAULT (datetime('now')),
    updated TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS steps (
    id INTEGER PRIMARY KEY,
    program TEXT NOT NULL,
    hypothesis_id INTEGER,
    agent TEXT,
    ts TEXT NOT NULL DEFAULT (datetime('now')),
    action TEXT NOT NULL,           -- send | compare | inject | note | conclude
    detail TEXT,                    -- what was attempted (method+url, etc.)
    result TEXT,                    -- short result summary
    signal TEXT                     -- any signal/verdict produced
);
CREATE TABLE IF NOT EXISTS agents (
    name TEXT PRIMARY KEY,          -- a worker/run identity, e.g. "recon-1", "authz-vercel"
    program TEXT,
    role TEXT,                      -- recon | authz | inject | monitor | llm | ...
    status TEXT DEFAULT 'idle',     -- idle | running | done | error
    task TEXT,                      -- short human description of current step
    model TEXT,                     -- which LLM is driving it (claude / grok / ...)
    started TEXT DEFAULT (datetime('now')),
    updated TEXT DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS controls (
    id INTEGER PRIMARY KEY,
    program TEXT,
    ts TEXT NOT NULL DEFAULT (datetime('now')),
    kind TEXT NOT NULL,             -- request (to Claude) | action (immediate) | codex
    command TEXT NOT NULL,          -- the instruction, or the action name
    detail TEXT,                    -- params / free-text notes
    status TEXT NOT NULL DEFAULT 'pending',  -- pending | working | done | error
    result TEXT                     -- what was done (filled by the worker)
);
"""


def connect(path: str | Path = "data/harness.db") -> sqlite3.Connection:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    _migrate(conn)
    return conn


def _migrate(conn) -> None:
    """Idempotent column adds (CREATE TABLE IF NOT EXISTS never alters an existing
    table, so new columns are added here)."""
    for table, col, decl in [("findings", "poc", "TEXT")]:  # the reproducing PoC command
        try:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")
            conn.commit()
        except sqlite3.OperationalError:
            pass  # column already exists


def upsert_asset(conn, program: str, kind: str, value: str, content_hash: str | None = None) -> str:
    """Record an asset. Returns 'new', 'changed' or 'same' (drives change alerts)."""
    row = conn.execute(
        "SELECT content_hash FROM assets WHERE program=? AND kind=? AND value=?",
        (program, kind, value),
    ).fetchone()
    if row is None:
        conn.execute(
            "INSERT INTO assets (program, kind, value, content_hash) VALUES (?,?,?,?)",
            (program, kind, value, content_hash),
        )
        result = "new"
    else:
        result = "changed" if content_hash and row["content_hash"] != content_hash else "same"
        conn.execute(
            "UPDATE assets SET last_seen=datetime('now'), content_hash=COALESCE(?, content_hash) "
            "WHERE program=? AND kind=? AND value=?",
            (content_hash, program, kind, value),
        )
    conn.commit()
    return result


def log_request(conn, program, method, url, identity=None, status=None,
                blocked_reason=None, response_hash=None, response_len=None) -> int:
    cur = conn.execute(
        "INSERT INTO requests (program, method, url, identity, status, blocked_reason, "
        "response_hash, response_len) VALUES (?,?,?,?,?,?,?,?)",
        (program, method, url, identity, status, blocked_reason, response_hash, response_len),
    )
    conn.commit()
    return cur.lastrowid


def heartbeat(conn, name, program=None, role=None, status="running", task=None, model=None):
    """Register/update an agent's status. Multiple concurrent runs each call this
    so the dashboard can show who is doing what, live."""
    conn.execute(
        "INSERT INTO agents (name, program, role, status, task, model) VALUES (?,?,?,?,?,?) "
        "ON CONFLICT(name) DO UPDATE SET "
        "program=COALESCE(excluded.program, program), "
        "role=COALESCE(excluded.role, role), status=excluded.status, "
        "task=COALESCE(excluded.task, task), model=COALESCE(excluded.model, model), "
        "updated=datetime('now')",
        (name, program, role, status, task, model))
    conn.commit()


def add_goal(conn, program, title, hypothesis_id=None, priority=5) -> int:
    cur = conn.execute(
        "INSERT INTO goals (program, title, hypothesis_id, priority) VALUES (?,?,?,?)",
        (program, title, hypothesis_id, priority))
    conn.commit()
    return cur.lastrowid


def set_goal_status(conn, goal_id, status, verdict=None):
    conn.execute("UPDATE goals SET status=?, verdict=COALESCE(?, verdict), "
                 "updated=datetime('now') WHERE id=?", (status, verdict, goal_id))
    conn.commit()


def next_pending_goal(conn, program):
    return conn.execute(
        "SELECT * FROM goals WHERE program=? AND status='pending' "
        "ORDER BY priority, id LIMIT 1", (program,)).fetchone()


def add_hypothesis(conn, program, title, detail=None, source="manual") -> int:
    cur = conn.execute(
        "INSERT INTO hypotheses (program, title, detail, source) VALUES (?,?,?,?)",
        (program, title, detail, source),
    )
    conn.commit()
    return cur.lastrowid


def log_step(conn, program, agent, action, detail=None, result=None,
             signal=None, hypothesis_id=None) -> int:
    """Append one action to the live step log (what the dashboard streams)."""
    cur = conn.execute(
        "INSERT INTO steps (program, hypothesis_id, agent, action, detail, result, signal) "
        "VALUES (?,?,?,?,?,?,?)",
        (program, hypothesis_id, agent, action, detail, result, signal))
    conn.commit()
    return cur.lastrowid


def add_control(conn, program, kind, command, detail=None, status="pending") -> int:
    """Record an intent from the operator console: a request to Claude, an
    immediate action, or a queued Codex job. The worker reads the
    pending ones, acts, and sets the status + result."""
    cur = conn.execute(
        "INSERT INTO controls (program, kind, command, detail, status) VALUES (?,?,?,?,?)",
        (program, kind, command, detail, status))
    conn.commit()
    return cur.lastrowid


def list_controls(conn, program=None, status=None, limit=30):
    q, cond, p = "SELECT * FROM controls", [], []
    if program:
        cond.append("program=?"); p.append(program)
    if status:
        cond.append("status=?"); p.append(status)
    if cond:
        q += " WHERE " + " AND ".join(cond)
    q += " ORDER BY id DESC LIMIT ?"; p.append(limit)
    return conn.execute(q, p).fetchall()


def set_control_status(conn, control_id, status, result=None):
    conn.execute("UPDATE controls SET status=?, result=COALESCE(?, result) WHERE id=?",
                 (status, result, control_id))
    conn.commit()


def add_finding(conn, program, title, evidence, severity=None,
                hypothesis_id=None, status="draft", poc=None) -> int:
    """Record a DRAFT finding. `evidence` is required - concrete proof, never an
    opinion - the schema-level version of our PoC-before-report rule. `poc` is an
    optional reproducing command that `retest` can re-run to confirm the finding."""
    cur = conn.execute(
        "INSERT INTO findings (program, hypothesis_id, title, severity, evidence, status, poc) "
        "VALUES (?,?,?,?,?,?,?)",
        (program, hypothesis_id, title, severity, evidence, status, poc))
    conn.commit()
    return cur.lastrowid
