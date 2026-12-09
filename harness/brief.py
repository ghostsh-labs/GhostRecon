
"""Render a self-contained Markdown intelligence brief from the masked graph."""

import html
import json

from . import priority
from .secrets import scrub

CATEGORY = {"leaked_credential": "Leaked credential", "exposed_service": "Exposed service",
            "dangling_dns": "Dangling DNS (possible takeover)", "exposed_storage": "Exposed storage",
            "shadow_it": "Shadow IT", "infrastructure_link": "Infrastructure link",
            "weak_email_posture": "Weak email posture", "vulnerable_software": "Known-vulnerable version"}


def category_label(value):
    return CATEGORY.get(value, " ".join(str(value or "").split("_")))


def asset_label(planner, artifact):
    facts = artifact.get("facts") if isinstance(artifact.get("facts"), dict) else {}
    for key in ("host", "url", "ip"):
        if isinstance(facts.get(key), str) and facts[key]:
            return facts[key]
    if artifact.get("repo_or_url"):
        return artifact["repo_or_url"]
    pivot = planner["pivots"].get(artifact.get("pivot")) if isinstance(artifact.get("pivot"), str) else None
    seed = planner["seeds"].get(pivot["seed"]) if pivot else None
    return seed["value"] if seed else "unknown asset"


def what(finding, artifact):
    label = category_label(finding.get("category"))
    facts = artifact.get("facts") if isinstance(artifact.get("facts"), dict) else {}
    if finding.get("category") == "vulnerable_software" and isinstance(facts.get("product"), str):
        return f"{label}: {facts['product']} {facts.get('version', '')}".strip()
    if finding.get("category") == "exposed_service" and isinstance(facts.get("path"), str) and facts["path"] not in ("", "/"):
        return f"{label}: {facts['path']}"
    return label


def remediation(planner, findings):
    """The fix-list section: findings in the order an outsider reaches them, most reachable first."""
    entries = priority.ordered(findings, planner["artifacts"])
    lines = ["## Remediation priority", "",
             "Findings in the order an outsider reaches them — most reachable first. This ranks what the case "
             "already recorded so the most exposed items are fixed first; it maps no one's actions and tests "
             "nothing.", ""]
    if not entries:
        lines.append("No open findings to prioritise.")
        return lines
    reachable = [entry for entry in entries if entry["immediate"]]
    lines.append(f"- **Reachable immediately:** {len(reachable)} confirmed finding(s) need no credential and no "
                 "further step." if reachable else "- **Reachable immediately:** none — every open finding "
                 "needs a credential, a precondition, or is still a lead to check.")
    lines.append("")
    confirmed = [entry for entry in entries if entry["tier"] in priority.RISKS]
    leads = [entry for entry in entries if entry["tier"] not in priority.RISKS]
    if confirmed:
        lines.extend(table(("#", "Tier", "Asset", "Finding", "Why it ranks here")))
        for index, entry in enumerate(confirmed, 1):
            lines.append(row(index, entry["tier"].upper(), asset_label(planner, entry["artifact"]),
                             what(entry["finding"], entry["artifact"]), entry["reason"]))
    else:
        lines.append("No confirmed exposures ranked.")
    if leads:
        lines.extend(["", "Leads still to check, in the same order:", ""])
        for entry in leads:
            lines.append(f"- {cell(category_label(entry['finding'].get('category')))} on "
                         f"{cell(asset_label(planner, entry['artifact']))} — {cell(entry['reason'])}")
    return lines


def cell(value):
    value = html.escape(scrub(str(value)), quote=False)
    return "".join(f"&#{ord(char)};" if char in "\\|[]\x60*_~!" else char
                   for char in " ".join(value.split()))


def table(headings):
    return ["| " + " | ".join(headings) + " |", "| " + " | ".join("---" for _ in headings) + " |"]


def row(*values):
    return "| " + " | ".join(cell(value) for value in values) + " |"


def label(value):
    # Mermaid entity codes escape label delimiters, HTML and Markdown fence characters.
    chars = '"<>#&[]{}|\x60'
    return "".join(f"#{ord(char)};" if char in chars else char
                   for char in " ".join(scrub(str(value)).split()))[:160]


def graph(planner, findings):
    nodes = {}
    lines = ["\x60\x60\x60mermaid", "graph TD"]
    for collection in ("seeds", "pivots", "artifacts", "findings"):
        records = findings if collection == "findings" else planner[collection]
        for uid, record in records.items():
            node = "n" + str(len(nodes) + 1)
            nodes[collection, uid] = node
            if collection == "seeds":
                title = f"{record['kind']} {record['value']}"
            elif collection == "pivots":
                intent = planner["intent_updates"].get(uid)
                title = f"{record['source']} ({intent or record['mode']})"
            elif collection == "artifacts":
                title = f"{record['confidence']} {record.get('secret_type') or record.get('source_platform', 'correlation')}"
            else:
                title = record["category"] + " (" + record["status"] + ")"
            lines.append(f'    {node}["{label(title)}"]')

    def connect(left, right, arrow):
        if left in nodes and right in nodes:
            lines.append(f"    {nodes[left]} {arrow} {nodes[right]}")

    for uid, item in planner["pivots"].items():
        connect(("seeds", item["seed"]), ("pivots", uid), "-->")
    for uid, item in planner["artifacts"].items():
        connect(("pivots", item["pivot"]), ("artifacts", uid), "-->")
        if "related" in item:
            connect(("artifacts", item["related"]), ("artifacts", uid), "-.->")
    for uid, item in findings.items():
        connect(("artifacts", item["artifact"]), ("findings", uid), "-->")
    if not nodes:
        lines.append('    empty["No observations recorded"]')
    lines.append("\x60\x60\x60")
    return lines


def render(state, scope):
    planner, findings = state["planner"], state["findings"]
    artifacts = planner["artifacts"]
    modes = ", ".join(sorted({pivot["mode"].upper() for pivot in planner["pivots"].values()}))
    lines = ["# Intelligence brief", "", "## Scope and mode", "",
             "- Investigation **" + cell(scope.investigation) + "**",
             "- Default mode **PASSIVE**",
             "- Recorded modes **" + (modes or "No collection yet") + "**",
             "- Active allow list **" + (", ".join(cell(rule.value) for rule in scope.allow) or "empty") + "**",
             "- Exclusions **" + (", ".join(cell(rule.value) for rule in scope.exclude) or "empty") + "**",
             "", *remediation(planner, findings),
             "", "## Confirmed artifacts", ""]
    confirmed = [(uid, item) for uid, item in artifacts.items() if item["confidence"] == "confirmed"]
    if confirmed:
        lines.extend(table(("Artifact", "Source", "Observation", "Evidence SHA-256")))
        for uid, item in confirmed:
            facts = item.get("facts")
            summary = json.dumps(facts, ensure_ascii=False) if facts is not None else item.get("secret_type", "")
            lines.append(row(uid[:12], item["source_platform"], summary, item["sha256_of_evidence"]))
    else:
        lines.append("No confirmed observations.")

    lines.extend(["", "## Inferred pivots", ""])
    inferred = [(uid, item) for uid, item in artifacts.items() if item["confidence"] == "inferred"]
    if inferred:
        lines.extend(table(("Artifact", "Pivot", "Relationship", "Related artifact")))
        for uid, item in inferred:
            pivot = item["pivot"]
            intent = planner["intent_updates"].get(pivot) or planner["pivots"][pivot]["intent"]
            lines.append(row(uid[:12], intent, item.get("relationship", "analyst correlation"), item["related"][:12]))
    else:
        lines.append("No inferred relationships recorded.")

    lines.extend(["", "## Masked credential and exposure triage", ""])
    if findings:
        lines.extend(table(("Finding", "Category", "Masked preview", "Repository and file", "Commit",
                            "Status", "IR escalated", "Artifact")))
        for uid, finding in findings.items():
            artifact = artifacts.get(finding["artifact"], {})
            location = " / ".join(filter(None, (artifact.get("repo_or_url"), artifact.get("file_path"))))
            lines.append(row(uid[:12], finding["category"], artifact.get("masked_preview", ""), location,
                             artifact.get("commit_sha", ""), finding["status"],
                             "yes" if finding["ir_escalated"] else "no", finding["artifact"][:12]))
    else:
        lines.append("No exposures in triage.")
    lines.extend(["", "## Entity relationships", "", *graph(planner, findings)])
    return "\n".join(lines)
