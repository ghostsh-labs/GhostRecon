
"""Track the latest successful collection without mutating evidence identities."""

from uuid import uuid4

from .secrets import digest
from .state import encoded


def evidence_slot(row):
    facts = row.get("facts")
    if row.get("confidence") == "inferred":
        return (row.get("pivot"), row.get("relationship"), encoded(facts))
    prefix = (row.get("pivot"), row.get("source_platform"), row.get("secret_type"))
    if row.get("secret_type"):
        return (*prefix, row.get("repo_or_url"), row.get("file_path"), row.get("masked_preview"))
    if isinstance(facts, dict):
        for field in ("metadata_path", "record_type", "inventory"):
            if field in facts:
                return (*prefix, field, facts[field])
        return (*prefix, tuple(sorted(facts)))
    return prefix


def classify(previous, observed, slot):
    slots = {}
    for uid, row in sorted(previous.items(), key=lambda pair: (pair[1].get("last_seen", ""), pair[0])):
        slots[slot(row)] = uid
    added, changed = [], {}
    for uid, row in observed.items():
        old = slots.get(slot(row))
        if uid in previous:
            prior = previous[uid]
            replaced = (old is not None and old != uid and prior.get("run_id")
                        and previous[old].get("run_id") != prior["run_id"])
            if replaced:
                changed[uid] = old
            elif any(row.get(key) != prior.get(key) for key in ("status", "ir_escalated")):
                changed[uid] = uid
            continue
        if old is None:
            added.append(uid)
        else:
            changed[uid] = old
    return {"added": sorted(added), "changed": changed}


def fingerprint(alerts):
    return {row["id"]: digest(encoded(row)) for row in alerts}


class Collection:
    def __init__(self, db, stamp):
        self.id = uuid4().hex
        self.started = stamp
        self.artifacts = {uid: dict(row) for uid, row in db.planner["artifacts"].items()}
        self.exposures = {uid: dict(row) for uid, row in db.findings["findings"].items()}

    def finish(self, db, now, alerts):
        artifacts = db.planner["artifacts"]
        exposures = db.findings["findings"]
        artifact_delta = classify(self.artifacts, {k: v for k, v in artifacts.items() if v.get("run_id") == self.id},
                                  evidence_slot)

        def exposure_slot(row):
            source = artifacts[row["artifact"]]
            return row["category"], evidence_slot(source)

        exposure_delta = classify(self.exposures, {k: v for k, v in exposures.items() if v.get("run_id") == self.id},
                                  exposure_slot)
        for records, old, delta in ((artifacts, self.artifacts, artifact_delta), (exposures, self.exposures, exposure_delta)):
            fresh = (set(delta["added"]) | set(delta["changed"])) - old.keys()
            for uid, row in records.items():
                if uid in fresh or "is_new" in row:
                    row["is_new"] = uid in fresh
        previous = db.planner["latest_run"]
        db.planner["latest_run"] = {
            "id": self.id, "started_at": self.started, "finished_at": now,
            "artifacts": artifact_delta, "exposures": exposure_delta,
            "exposure_checkpoint": {uid: exposure_revision(row) for uid, row in exposures.items()},
            "overlap_baseline": previous.get("overlap_checkpoint", {}), "overlap_checkpoint": fingerprint(alerts),
        }


def exposure_revision(row):
    return [row["status"], row["ir_escalated"], len(row.get("history", []))]


def describe(db, alerts):
    run = db.planner["latest_run"]
    output = {"run_id": run.get("id"), "finished_at": run.get("finished_at")}
    for key, records in (("artifacts", db.planner["artifacts"]), ("exposures", db.findings["findings"])):
        delta = run.get(key, {})
        added = set(delta.get("added", []))
        changed = dict(delta.get("changed", {}))
        if key == "exposures" and "exposure_checkpoint" in run:
            checkpoint = run["exposure_checkpoint"]
            for uid, row in records.items():
                if uid not in checkpoint:
                    added.add(uid)
                elif uid not in added and exposure_revision(row) != checkpoint[uid]:
                    changed.setdefault(uid, uid)
        output[key] = {
            "added": [{"id": uid, **records[uid]} for uid in sorted(added) if uid in records],
            "changed": [{"id": uid, "previous_id": old, **records[uid]}
                        for uid, old in sorted(changed.items()) if uid in records],
        }
    before = run.get("overlap_baseline", {})
    output["overlaps"] = {
        "added": [row for row in alerts if row["id"] not in before],
        "changed": [row for row in alerts if row["id"] in before and digest(encoded(row)) != before[row["id"]]],
    }
    return output
