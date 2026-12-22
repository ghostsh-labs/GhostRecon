"""SQLite store for recon sweeps: runs, activity stream, tool dispatches and transcripts."""

import json
import os
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

from .secrets import scrub

SCHEMA = Path(__file__).with_name("sweep_schema.sql")
FILENAME = "sweep.sqlite"
TEXT_CAP = 200_000  # per transcript field; a reply larger than this is cut, never stored whole
STALE_HEARTBEAT_SECONDS = 120


def now():
    return datetime.now(timezone.utc).isoformat()


def _seconds_since(stamp):
    try:
        return (datetime.now(timezone.utc) - datetime.fromisoformat(str(stamp))).total_seconds()
    except (TypeError, ValueError):
        return float("inf")


def _pid_alive(pid):
    """Best-effort check whether an OS process with ``pid`` is still alive."""
    max_pid = 0xFFFFFFFF if os.name == "nt" else 0x7FFFFFFF
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0 or pid > max_pid:
        return False
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        try:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
            kernel32.OpenProcess.restype = ctypes.c_void_p
            kernel32.GetExitCodeProcess.argtypes = (ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD))
            kernel32.GetExitCodeProcess.restype = wintypes.BOOL
            kernel32.CloseHandle.argtypes = (ctypes.c_void_p,)
            kernel32.CloseHandle.restype = wintypes.BOOL

            handle = kernel32.OpenProcess(0x1000, False, pid)
            if not handle:
                return ctypes.get_last_error() == 5  # ERROR_ACCESS_DENIED => process exists
            try:
                code = wintypes.DWORD(0)
                ok = kernel32.GetExitCodeProcess(handle, ctypes.byref(code))
                return bool(ok and code.value == 259)  # STILL_ACTIVE
            finally:
                kernel32.CloseHandle(handle)
        except (OverflowError, OSError, ValueError):
            return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except (OverflowError, OSError, ValueError):
        return False
    return True


def _table_ddl(schema_text, table_name):
    marker = f"CREATE TABLE IF NOT EXISTS {table_name}"
    start = schema_text.index(marker)
    end = schema_text.index(");", start) + 1
    return schema_text[start:end]


def _scrub_json_value(value):
    """Recursively mask credentials in JSON-compatible values without breaking JSON syntax."""
    if isinstance(value, str):
        return scrub(value)
    if isinstance(value, list):
        return [_scrub_json_value(item) for item in value]
    if isinstance(value, dict):
        return {scrub(str(k)): _scrub_json_value(v) for k, v in value.items()}
    return value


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

        SQLite cannot change a CHECK constraint in place, so invocation_records and sweep_runs are
        rebuilt transactionally when created by an older release (pre-reviewer or pre-Wave-3)."""
        current = SCHEMA.read_text(encoding="utf-8")

        # 1. invocation_records: ensure 'reviewer', 'strategist', and 'auditor' roles are permitted.
        inv_query = "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'invocation_records'"
        inv_sql = self.db.execute(inv_query).fetchone()[0]
        if any(role not in inv_sql for role in ("'reviewer'", "'strategist'", "'auditor'")):
            create_inv = _table_ddl(current, "invocation_records")
            columns = "id, run_id, round, role, engine, prompt_text, response_text, error_text, started_at, finished_at"
            self.db.execute("PRAGMA foreign_keys = OFF")
            self.db.execute("PRAGMA legacy_alter_table = ON")
            try:
                self.db.execute("BEGIN IMMEDIATE")
                try:
                    inv_sql = self.db.execute(inv_query).fetchone()[0]
                    if any(role not in inv_sql for role in ("'reviewer'", "'strategist'", "'auditor'")):
                        for statement in (
                            "ALTER TABLE invocation_records RENAME TO invocation_records_before_migration",
                            create_inv,
                            f"INSERT INTO invocation_records ({columns}) SELECT {columns} "
                            "FROM invocation_records_before_migration",
                            "DROP TABLE invocation_records_before_migration",
                            "CREATE INDEX IF NOT EXISTS invocation_records_run ON invocation_records(run_id, id)",
                        ):
                            self.db.execute(statement)
                    self.db.execute("COMMIT")
                except BaseException:
                    self.db.execute("ROLLBACK")
                    raise
            finally:
                self.db.execute("PRAGMA legacy_alter_table = OFF")
                self.db.execute("PRAGMA foreign_keys = ON")

        # 2. sweep_runs: ensure 'interrupted' state and parent_run_id / config_json columns exist.
        runs_query = "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'sweep_runs'"
        runs_sql = self.db.execute(runs_query).fetchone()[0]
        runs_cols = {row[1] for row in self.db.execute("PRAGMA table_info(sweep_runs)").fetchall()}
        needs_runs = ("'interrupted'" not in runs_sql
                      or "parent_run_id" not in runs_cols
                      or "config_json" not in runs_cols)
        if needs_runs:
            create_runs = _table_ddl(current, "sweep_runs")
            base_cols = (
                "id, started_at, finished_at, heartbeat_at, state, stop_reason, mode, seed_kind, seed_value, "
                "goal, engine, max_rounds, max_tool_calls, rounds, tool_calls, new_artifacts, new_exposures, pid"
            )
            self.db.execute("PRAGMA foreign_keys = OFF")
            self.db.execute("PRAGMA legacy_alter_table = ON")
            try:
                self.db.execute("BEGIN IMMEDIATE")
                try:
                    runs_sql = self.db.execute(runs_query).fetchone()[0]
                    runs_cols = {row[1] for row in self.db.execute("PRAGMA table_info(sweep_runs)").fetchall()}
                    if ("'interrupted'" not in runs_sql
                            or "parent_run_id" not in runs_cols
                            or "config_json" not in runs_cols):
                        parent_expr = "parent_run_id" if "parent_run_id" in runs_cols else "NULL"
                        config_expr = "config_json" if "config_json" in runs_cols else "'{}'"
                        for statement in (
                            "ALTER TABLE sweep_runs RENAME TO sweep_runs_before_wave3",
                            create_runs,
                            f"INSERT INTO sweep_runs ({base_cols}, parent_run_id, config_json) "
                            f"SELECT {base_cols}, {parent_expr}, {config_expr} FROM sweep_runs_before_wave3",
                            "DROP TABLE sweep_runs_before_wave3",
                        ):
                            self.db.execute(statement)
                    self.db.execute("COMMIT")
                except BaseException:
                    self.db.execute("ROLLBACK")
                    raise
            finally:
                self.db.execute("PRAGMA legacy_alter_table = OFF")
                self.db.execute("PRAGMA foreign_keys = ON")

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

    def start_run(self, *, mode, seed_kind, seed_value, goal, engine, max_rounds, max_tool_calls, pid,
                  parent_run_id=None, config_json="{}"):
        stamp = now()
        parsed_cfg = None
        if isinstance(config_json, dict):
            parsed_cfg = config_json
        elif isinstance(config_json, str):
            raw_cfg = config_json.strip()
            if not raw_cfg:
                parsed_cfg = {}
            else:
                try:
                    parsed_cfg = json.loads(raw_cfg)
                except (TypeError, ValueError, json.JSONDecodeError):
                    parsed_cfg = None
        if parsed_cfg is not None:
            config_text = json.dumps(_scrub_json_value(parsed_cfg), ensure_ascii=True)
            if len(config_text) > 16_000:
                config_text = json.dumps({"truncated": True}, ensure_ascii=True)
        else:
            config_text = masked(str(config_json or "{}"), 16_000)
        return self.write(
            "INSERT INTO sweep_runs (started_at, heartbeat_at, state, mode, seed_kind, seed_value, goal, engine,"
            " max_rounds, max_tool_calls, pid, parent_run_id, config_json)"
            " VALUES (?, ?, 'running', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (stamp, stamp, mode, seed_kind, seed_value, masked(goal, 2000), engine, max_rounds, max_tool_calls, pid,
             parent_run_id, config_text))

    def reconcile_interrupted(self, current_pid=None):
        """Detect dead-PID (or stale-heartbeat) 'running' sweeps and mark them 'interrupted'."""
        recovered = []
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                candidates = self.db.execute(
                    "SELECT id, pid, heartbeat_at FROM sweep_runs WHERE state = 'running' ORDER BY id"
                ).fetchall()
                for row in candidates:
                    try:
                        pid = int(row["pid"] or 0)
                    except (TypeError, ValueError):
                        pid = 0
                    if current_pid is not None and pid == current_pid:
                        continue
                    is_dead = (not _pid_alive(pid)) if pid > 0 else (_seconds_since(row["heartbeat_at"]) > STALE_HEARTBEAT_SECONDS)
                    if not is_dead:
                        continue
                    stamp = now()
                    self.db.execute(
                        "UPDATE sweep_runs SET state = 'interrupted',"
                        " stop_reason = 'Process terminated unexpectedly (recovered)',"
                        " finished_at = ?, heartbeat_at = ? WHERE id = ? AND state = 'running'",
                        (stamp, stamp, row["id"]),
                    )
                    self.db.execute(
                        "UPDATE sweep_tool_runs SET status = 'skipped', finished_at = ?,"
                        " message = 'interrupted before completion' WHERE run_id = ? AND status = 'running'",
                        (stamp, row["id"]),
                    )
                    recovered.append(row["id"])
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
        return recovered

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

    def runs(self, limit=20):
        limit = max(1, min(int(limit), 200))
        return self.rows(
            "SELECT r.*, COALESCE((SELECT c.phase FROM sweep_checkpoints c"
            " WHERE c.run_id = r.id ORDER BY c.id DESC LIMIT 1), '') AS phase"
            " FROM sweep_runs r ORDER BY r.id DESC LIMIT ?",
            (limit,),
        )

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
        counts["degraded"] = (state in ("failed", "stopped", "interrupted")
                              or (state != "running" and counts["running"] > 0)
                              or any(counts[k] for k in ("failed", "skipped", "invalid_replies", "engine_errors")))
        return counts

    # Checkpoints & Audits -------------------------------------------------------------

    def save_checkpoint(self, run_id, round_, phase, state_dict):
        payload = json.dumps(_scrub_json_value(state_dict or {}), ensure_ascii=True)
        if len(payload) > TEXT_CAP:
            payload = json.dumps({"truncated": True}, ensure_ascii=True)
        return self.write(
            "INSERT INTO sweep_checkpoints (run_id, round, phase, state_json, created_at) VALUES (?, ?, ?, ?, ?)",
            (run_id, int(round_), str(phase or "")[:64], payload, now()),
        )

    def latest_checkpoint(self, run_id=None):
        if run_id is not None:
            found = self.rows("SELECT * FROM sweep_checkpoints WHERE run_id = ? ORDER BY id DESC LIMIT 1", (run_id,))
        else:
            found = self.rows("SELECT * FROM sweep_checkpoints ORDER BY id DESC LIMIT 1")
        if not found:
            return None
        row = found[0]
        try:
            state = json.loads(row["state_json"]) if row["state_json"] else {}
        except (TypeError, ValueError, json.JSONDecodeError):
            state = {}
        if not isinstance(state, dict):
            state = {}
        return {
            **state,
            "id": row["id"],
            "run_id": row["run_id"],
            "round": row["round"],
            "phase": row["phase"],
            "created_at": row["created_at"],
            "state": state,
        }

    def save_audit(self, run_id, completeness_pct, audit):
        payload = json.dumps(_scrub_json_value(audit or {}), ensure_ascii=True)
        if len(payload) > TEXT_CAP:
            payload = json.dumps({"truncated": True}, ensure_ascii=True)
        return self.write(
            "INSERT INTO sweep_audits (run_id, created_at, completeness_pct, audit_json) VALUES (?, ?, ?, ?)",
            (run_id, now(), int(completeness_pct or 0), payload),
        )

    def latest_audit(self, run_id=None):
        if run_id is not None:
            found = self.rows("SELECT * FROM sweep_audits WHERE run_id = ? ORDER BY id DESC LIMIT 1", (run_id,))
        else:
            found = self.rows("SELECT * FROM sweep_audits ORDER BY id DESC LIMIT 1")
        if not found:
            return None
        row = found[0]
        try:
            audit_data = json.loads(row["audit_json"]) if row["audit_json"] else {}
        except (TypeError, ValueError, json.JSONDecodeError):
            audit_data = {}
        return {
            "id": row["id"],
            "run_id": row["run_id"],
            "created_at": row["created_at"],
            "completeness_pct": row["completeness_pct"],
            "audit": audit_data,
        }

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
