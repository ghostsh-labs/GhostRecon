
"""Render a self-contained Markdown intelligence brief from the masked graph."""

import html
import json

from .secrets import scrub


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
