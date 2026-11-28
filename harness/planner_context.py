
"""Build a bounded graph projection for one planner turn."""

from collections import Counter

from .ioc_export import HASH, indicators, normalize
from .secrets import scrub

MAX_ARTIFACTS = 8
MAX_PER_COLLECTOR = 2
MAX_EXAMPLES = 3
MAX_PIVOTS = 10
MAX_SEEDS = 12


def counts(db):
    planner = db.planner
    return {
        "seeds": len(planner["seeds"]),
        "pivots": len(planner["pivots"]),
        "confirmed": sum(item["confidence"] == "confirmed" for item in planner["artifacts"].values()),
        "inferred": sum(item["confidence"] == "inferred" for item in planner["artifacts"].values()),
        "findings": len(db.findings["findings"]),
        "queued": sum(item["status"] == "queued" for item in planner["tasks"].values()),
    }


def summaries(source, facts):
    by_kind = {}
    for kind, value, _ in indicators(source, facts):
        item = normalize(kind, value)
        if item is None or item[0] not in {"domain", "ip", "asn", "cidr", "tls_certificate_sha256", "tls_spki_sha256"}:
            continue
        by_kind.setdefault(item[0], set()).add(item[1])
    return {kind: {"count": len(values), "sample": sorted(values)[:MAX_EXAMPLES]}
            for kind, values in sorted(by_kind.items())}


def project(db, focus=None):
    planner = db.planner
    totals = counts(db)
    checkpoint = planner["reasoning_checkpoint"]
    delta = {key: value - checkpoint.get(key, 0) for key, value in totals.items()}

    artifacts = {}
    per_source = Counter()
    recent = sorted(planner["artifacts"].items(), key=lambda item: (item[1].get("first_seen", ""), item[0]),
                    reverse=True)
    for uid, artifact in recent:
        evidence = artifact.get("sha256_of_evidence", "")
        if artifact["confidence"] != "confirmed" or not HASH.fullmatch(evidence):
            continue
        edge = artifact["pivot"]
        source = planner["pivots"][edge]["source"]
        if per_source[source] >= MAX_PER_COLLECTOR:
            continue
        artifacts[uid] = {
            "pivot": edge,
            "confidence": "confirmed",
            "source": source,
            "evidence_sha256": evidence,
            "summary": summaries(source, artifact.get("facts")),
        }
        per_source[source] += 1
        if len(artifacts) == MAX_ARTIFACTS:
            break

    pivot_ids = dict.fromkeys([*(item["pivot"] for item in artifacts.values()), *planner["pivots"]])
    pivots = {uid: {key: planner["pivots"][uid][key] for key in ("seed", "source", "mode")}
              for uid in list(pivot_ids)[:MAX_PIVOTS]}
    preferred = [focus] if focus in planner["seeds"] else []
    seed_ids = dict.fromkeys([*preferred, *(item["seed"] for item in pivots.values()), *planner["seeds"]])
    seeds = {uid: {"kind": planner["seeds"][uid]["kind"], "value": scrub(planner["seeds"][uid]["value"])[:253]}
             for uid in list(seed_ids)[:MAX_SEEDS]}
    objectives = {uid: {key: scrub(row[key])[:120] for key in ("preset", "objective", "skill")}
                  for uid, row in list(planner["objectives"].items())[-5:]}
    return {"totals": totals, "delta": delta,
            "planner": {"seeds": seeds, "pivots": pivots, "artifacts": artifacts, "objectives": objectives}}
