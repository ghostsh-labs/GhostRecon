
"""Atomic, serialized access to the local intelligence graph."""

import json
import os
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime, timezone

from .secrets import digest


STATES = ("unverified", "confirmed_exposure", "remediated", "false_positive")
PLANNER = {"version": 1, "seeds": {}, "pivots": {}, "artifacts": {}, "objectives": {}, "intent_updates": {}, "tasks": {},
           "reasoning_checkpoint": {}}
OPTIONAL_PLANNER = {"objectives", "intent_updates", "tasks", "reasoning_checkpoint"}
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

            deadline = time.monotonic() + 60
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
        self.planner_path = directory / "planner.json"
        self.findings_path = directory / ("exposures.json" if named else "findings.json")
        self.changed = False
        self.planner = load(self.planner_path, PLANNER)
        self.findings = load(self.findings_path, FINDINGS)

    def snapshot(self):
        return {"planner": self.planner, "findings": self.findings["findings"]}

    def record(self, collection, row):
        uid = digest(encoded(row))
        if collection == "artifacts" and row.get("confidence") == "confirmed":
            # Keep content IDs and dates stable across repeated observations.
            previous = self.planner[collection].get(uid)
            if previous is None:
                self.planner[collection][uid] = {**row, "first_seen": datetime.now(timezone.utc).isoformat()}
        else:
            self.planner[collection][uid] = row
        return uid

    def finding(self, artifact, category):
        uid = digest(encoded([artifact, category]))
        self.findings["findings"].setdefault(uid, {
            "artifact": artifact, "category": category, "status": "unverified",
            "ir_escalated": False, "history": [],
        })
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
        self.changed = True
