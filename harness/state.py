
"""Atomic, serialized access to the local intelligence graph."""

import json
import os
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime, timezone

from . import vault
from .secrets import digest


STATES = ("unverified", "confirmed_exposure", "remediated", "false_positive")
PLANNER = {"version": 1, "seeds": {}, "pivots": {}, "artifacts": {}, "objectives": {}, "intent_updates": {}, "tasks": {},
           "reasoning_checkpoint": {}, "latest_run": {}}
OPTIONAL_PLANNER = {"objectives", "intent_updates", "tasks", "reasoning_checkpoint", "latest_run"}
FINDINGS = {"version": 1, "findings": {}}


def encoded(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True).encode("ascii")


def load(path, template):
    if not path.exists():
        return {key: {} if isinstance(value, dict) else value for key, value in template.items()}
    data = json.loads(path.read_text(encoding="utf-8"))
    optional = OPTIONAL_PLANNER if template is PLANNER else set()
    if (not isinstance(data, dict) or data.get("version") != 1
            or not (template.keys() - optional <= data.keys() <= template.keys())):
        raise ValueError("Incompatible GhostRecon state schema")
    for key in optional - data.keys():
        data[key] = {}
    if any(not isinstance(data[key], dict) for key in template if key != "version"):
        raise ValueError("Invalid GhostRecon state collection")
    return data


def save(path, data):
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".ghostrecon-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(encoded(data) + b"\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


@contextmanager
def lock(directory):
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / ".lock").open("a+b") as handle:
        if os.name == "nt":
            import msvcrt

            # Generous: sweep workers queue behind built-in collectors that fetch while holding the lock.
            deadline = time.monotonic() + 300
            while True:
                handle.seek(0)
                try:
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    if time.monotonic() > deadline:
                        raise ValueError("Investigation state is busy") from None
                    time.sleep(0.1)
        else:
            import fcntl

            fcntl.flock(handle, fcntl.LOCK_EX)
        yield


class Investigation:
    def __init__(self, directory, *, named=False):
        self.directory = directory
        self.planner_path = directory / "planner.json"
        self.findings_path = directory / ("exposures.json" if named else "findings.json")
        self.changed = False
        self.run_id = None
        self.vault_updates = {}
        self.planner = load(self.planner_path, PLANNER)
        self.findings = load(self.findings_path, FINDINGS)

    def snapshot(self):
        return {"planner": self.planner, "findings": self.findings["findings"]}

    def remember_secret(self, secret_hash, reveal):
        """Buffer a plaintext credential reveal for the local case vault (never for visitor session cookies)."""
        if (not secret_hash or not isinstance(reveal, dict) or not reveal.get("value")
                or reveal.get("secret_type") == "session_cookie"):
            return
        timestamp = datetime.now(timezone.utc).isoformat()
        existing = self.vault_updates.get(secret_hash)
        if existing:
            existing.update({key: value for key, value in reveal.items() if value or key not in existing})
            existing["last_seen"] = timestamp
        else:
            self.vault_updates[secret_hash] = {**reveal, "first_seen": timestamp, "last_seen": timestamp}

    def record(self, collection, row):
        # The real value for the operator's reveal travels on a transient key. Strip it before the artifact's
        # content-addressed id is computed and before it is stored, so identity and planner.json stay masked; the
        # value is buffered and flushed to the local case vault on save().
        reveal = row.pop("_reveal", None) if isinstance(row, dict) else None
        if reveal and isinstance(row, dict) and row.get("secret_value_hash"):
            self.remember_secret(row["secret_value_hash"], reveal)
        uid = digest(encoded(row))
        if collection != "artifacts":
            self.planner[collection][uid] = row
            return uid
        # Run metadata never participates in a content-addressed evidence ID.
        timestamp = datetime.now(timezone.utc).isoformat()
        artifact = self.planner[collection].setdefault(uid, {**row, "first_seen": timestamp, "last_seen": timestamp, "run_id": self.run_id})
        if self.run_id:
            artifact.setdefault("first_seen", timestamp)
            artifact.update(last_seen=timestamp, run_id=self.run_id)
        return uid

    def finding(self, artifact, category):
        uid = digest(encoded([artifact, category]))
        timestamp = datetime.now(timezone.utc).isoformat()
        row = self.findings["findings"].setdefault(uid, {
            "artifact": artifact, "category": category, "status": "unverified",
            "ir_escalated": False, "history": [], "first_seen": timestamp, "last_seen": timestamp, "run_id": self.run_id,
        })
        source_run = self.run_id or self.planner["artifacts"].get(artifact, {}).get("run_id")
        if source_run:
            row.setdefault("first_seen", timestamp)
            row.update(last_seen=timestamp, run_id=source_run)
        return uid

    def triage(self, uid, status, escalate):
        row = self.findings["findings"].get(uid)
        if row is None:
            raise ValueError("Unknown finding")
        artifact = self.planner["artifacts"].get(row["artifact"], {})
        if status == "confirmed_exposure" and artifact.get("confidence") != "confirmed":
            raise ValueError("Exposure confirmation requires a recorded observation")
        if escalate and status != "confirmed_exposure":
            raise ValueError("IR escalation requires confirmed exposure")
        row["status"] = status
        row["ir_escalated"] = escalate
        row["history"].append({"status": status, "ir_escalated": escalate,
                               "at": datetime.now(timezone.utc).isoformat()})
        save(self.findings_path, self.findings)
        self.changed = True

    def save(self):
        # Publish evidence first so a failed second replace cannot leave dangling findings.
        save(self.planner_path, self.planner)
        save(self.findings_path, self.findings)
        if self.vault_updates:
            vault.merge(self.directory, self.vault_updates)
            self.vault_updates = {}
        self.changed = True
