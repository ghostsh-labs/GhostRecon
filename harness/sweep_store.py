"""SQLite store for recon sweeps: runs, activity stream, tool dispatches and transcripts."""

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

from .secrets import scrub

SCHEMA = Path(__file__).with_name("sweep_schema.sql")
FILENAME = "sweep.sqlite"
TEXT_CAP = 200_000  # per transcript field; a reply larger than this is cut, never stored whole


def now():
    return datetime.now(timezone.utc).isoformat()


def masked(text, cap=TEXT_CAP):
    text = scrub(text if isinstance(text, str) else str(text))
    return text if len(text) <= cap else text[:cap] + f"\n[... {len(text) - cap} characters cut ...]"


class SweepStore:
    """One connection shared by the sweep's threads, serialized by a lock. WAL lets the
    dashboard read while workers write."""

    def __init__(self, directory):
        self.path = Path(directory) / FILENAME
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.db = sqlite3.connect(self.path, timeout=10, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        with self.lock:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA busy_timeout=10000")
            self.db.executescript(SCHEMA.read_text(encoding="utf-8"))
            self.migrate()

    def migrate(self):
        """Bring a store created by an older GhostRecon up to the current schema, keeping every row.

        SQLite cannot change a CHECK constraint in place, so the transcript table is rebuilt in one transaction
        when its role list predates the reviewer."""
        query = "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'invocation_records'"
        if "'reviewer'" in self.db.execute(query).fetchone()[0]:
            return
        current = SCHEMA.read_text(encoding="utf-8")
        create = current[current.index("CREATE TABLE IF NOT EXISTS invocation_records"):]
        create = create[:create.index(");") + 1]
        columns = "id, run_id, round, role, engine, prompt_text, response_text, error_text, started_at, finished_at"
        self.db.execute("BEGIN IMMEDIATE")
        try:
            if "'reviewer'" not in self.db.execute(query).fetchone()[0]:  # another process may have just done it
                for statement in ("ALTER TABLE invocation_records RENAME TO invocation_records_before_reviewer",
                                  create,
                                  f"INSERT INTO invocation_records ({columns}) SELECT {columns} "
                                  "FROM invocation_records_before_reviewer",
                                  "DROP TABLE invocation_records_before_reviewer",
                                  "CREATE INDEX IF NOT EXISTS invocation_records_run ON invocation_records(run_id, id)"):
                    self.db.execute(statement)
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def close(self):
        with self.lock:
            self.db.close()

    def write(self, sql, params=()):
        with self.lock:
            return self.db.execute(sql, params).lastrowid

    def rows(self, sql, params=()):
        with self.lock:
            return [dict(row) for row in self.db.execute(sql, params).fetchall()]

    # Runs -----------------------------------------------------------------------------

    def start_run(self, *, mode, seed_kind, seed_value, goal, engine, max_rounds, max_tool_calls, pid):
        stamp = now()
        return self.write(
            "INSERT INTO sweep_runs (started_at, heartbeat_at, state, mode, seed_kind, seed_value, goal, engine,"
            " max_rounds, max_tool_calls, pid) VALUES (?, ?, 'running', ?, ?, ?, ?, ?, ?, ?, ?)",
            (stamp, stamp, mode, seed_kind, seed_value, masked(goal, 2000), engine, max_rounds, max_tool_calls, pid))

    def heartbeat(self, run_id, **counters):
        assignments = ", ".join(f"{key} = ?" for key in counters)
        self.write(f"UPDATE sweep_runs SET heartbeat_at = ?{', ' + assignments if assignments else ''} WHERE id = ?",
                   (now(), *counters.values(), run_id))

    def finish_run(self, run_id, state, reason, **counters):
        assignments = "".join(f", {key} = ?" for key in counters)
        stamp = now()
        self.write(f"UPDATE sweep_runs SET state = ?, stop_reason = ?, finished_at = ?, heartbeat_at = ?{assignments}"
                   " WHERE id = ?", (state, masked(reason, 2000), stamp, stamp, *counters.values(), run_id))

    def run(self, run_id):
        found = self.rows("SELECT * FROM sweep_runs WHERE id = ?", (run_id,))
        return found[0] if found else None

    def latest_run(self):
        found = self.rows("SELECT * FROM sweep_runs ORDER BY id DESC LIMIT 1")
        return found[0] if found else None

    def health(self, run_id):
        counts = dict.fromkeys(("completed", "failed", "skipped", "running"), 0)
        for row in self.rows("SELECT status, count(*) AS n FROM sweep_tool_runs WHERE run_id = ? GROUP BY status",
                             (run_id,)):
            counts[row["status"]] = row["n"]
        counts["invalid_replies"] = self.rows(
            "SELECT count(*) AS n FROM sweep_activity WHERE run_id = ? AND kind = 'invalid_reply'", (run_id,))[0]["n"]
        counts["engine_errors"] = self.rows(
            "SELECT count(*) AS n FROM invocation_records WHERE run_id = ? AND error_text != ''", (run_id,))[0]["n"]
        state = self.run(run_id)["state"]
        counts["degraded"] = (state in ("failed", "stopped") or (state != "running" and counts["running"] > 0)
                              or any(counts[k] for k in ("failed", "skipped", "invalid_replies", "engine_errors")))
        return counts

    # Activity -------------------------------------------------------------------------

    def activity(self, run_id, worker, kind, summary, *, round_=0, detail="", tool="", target="",
                 artifacts=(), invocation=None, error=False):
        return self.write(
            "INSERT INTO sweep_activity (run_id, at, round, worker, kind, summary, detail, tool, target, artifact_ids,"
            " invocation_id, is_error) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (run_id, now(), round_, worker, kind, masked(summary, 600), masked(detail, 8000), tool, masked(target, 300),
             json.dumps(list(artifacts)[:50]), invocation, int(error)))

    def activity_since(self, after=0, limit=200):
        return self.rows("SELECT * FROM sweep_activity WHERE id > ? ORDER BY id LIMIT ?", (after, limit))

    # Tool dispatches ------------------------------------------------------------------

    def start_tool(self, run_id, round_, tool, target):
        return self.write("INSERT INTO sweep_tool_runs (run_id, round, tool, target, status, started_at)"
                          " VALUES (?, ?, ?, ?, 'running', ?)", (run_id, round_, tool, target, now()))

    def finish_tool(self, tool_run, status, new_artifacts=0, message=""):
        self.write("UPDATE sweep_tool_runs SET status = ?, finished_at = ?, new_artifacts = ?, message = ? WHERE id = ?",
                   (status, now(), new_artifacts, masked(message, 600), tool_run))

    def failures(self):
        """Every failed dispatch, oldest first: the sweep decides which ones may be retried."""
        return self.rows("SELECT run_id, round, tool, target, message, finished_at FROM sweep_tool_runs"
                         " WHERE status = 'failed' ORDER BY id")

    def completed_pairs(self):
        return {(row["tool"], row["target"]) for row in
                self.rows("SELECT DISTINCT tool, target FROM sweep_tool_runs WHERE status = 'completed'")}

    # Transcripts ----------------------------------------------------------------------

    def record_invocation(self, *, run_id, round_, role, engine, prompt, response, error, started, finished):
        return self.write(
            "INSERT INTO invocation_records (run_id, round, role, engine, prompt_text, response_text, error_text,"
            " started_at, finished_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (run_id, round_, role, engine, masked(prompt), masked(response), masked(error, 4000), started, finished))

    def invocations(self, *, run_id=None, limit=50):
        if run_id is None:
            return self.rows("SELECT * FROM invocation_records WHERE role != 'ask' ORDER BY id DESC LIMIT ?", (limit,))
        return self.rows("SELECT * FROM invocation_records WHERE run_id = ? AND role != 'ask' ORDER BY id DESC LIMIT ?",
                         (run_id, limit))

    def invocation(self, invocation_id):
        found = self.rows("SELECT * FROM invocation_records WHERE id = ?", (invocation_id,))
        return found[0] if found else None

    # HTTP Exchange Receipts -----------------------------------------------------------

    def record_exchange(self, *, method, url, status=0, error="", request_headers="", response_headers="",
                        body_preview="", body_truncated=False, response_bytes=0, response_sha256=""):
        return self.write(
            "INSERT INTO http_exchanges (at, method, url, status, error_text, request_headers, response_headers,"
            " body_preview, body_truncated, response_bytes, response_sha256)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (now(), str(method)[:16], masked(url, 600), int(status), masked(error, 600),
             masked(request_headers, 4000), masked(response_headers, 4000),
             masked(body_preview, 2048), int(bool(body_truncated)), int(response_bytes), str(response_sha256)[:64]))

    def exchanges(self, limit=100):
        limit = max(1, min(int(limit), 500))
        return self.rows("SELECT * FROM http_exchanges ORDER BY id DESC LIMIT ?", (limit,))

    def fetched_urls(self):
        return {row["url"] for row in self.rows("SELECT DISTINCT url FROM http_exchanges WHERE status > 0")}
