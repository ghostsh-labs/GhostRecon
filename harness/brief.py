
"""Render a self-contained Markdown intelligence brief from the masked graph."""

import html
import json

from . import correlate, priority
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


def exposure_chains(state):
    """Render deterministic compound exposure chains and blast-radius scores."""
    report = correlate.correlate(state)
    chains = report.get("chains") or []
    lines = ["## Compound exposure chains & blast radius", ""]
    if not chains:
        lines.append("No multi-hop exposure chains identified.")
        return lines
    top_fix = report.get("highest_leverage_fix")
    if isinstance(top_fix, dict):
        lines.append(
            f"- **Highest-leverage fix:** {cell(top_fix.get('remediation', ''))} "
            f"(severs {top_fix.get('severs_chains', 0)} chain(s), max severity "
            f"{cell(str(top_fix.get('max_severity', '')).upper())}, fix key `{cell(top_fix.get('fix_key', ''))}`)"
        )
        lines.append("")
    lines.extend(table(("#", "Severity", "Score", "Chain", "Affected assets", "Hops (Evidence SHA-256)", "Remediation")))
    for index, chain in enumerate(chains, 1):
        assets = chain.get("affected_assets") or []
        shown_assets = ", ".join(assets[:6]) + (f" (+{len(assets) - 6} more)" if len(assets) > 6 else "")
        hops_parts = []
        for hop in chain.get("hops") or []:
            sha = str(hop.get("evidence_sha256") or "")[:12]
            part = f"{hop.get('step', '')}. {hop.get('summary', '')}" + (f" ({sha})" if sha else "")
            hops_parts.append(part)
        lines.append(row(
            index,
            str(chain.get("severity", "")).upper(),
            f"{chain.get('blast_radius_score', 0)}/100",
            chain.get("title", ""),
            shown_assets,
            "; ".join(hops_parts),
            chain.get("remediation", ""),
        ))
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


MAX_DETAILED_NODES = 60
MAX_SUMMARY_ASSETS = 30
MAX_SUMMARY_FINDINGS = 40


def _summarized_graph(planner, findings):
    """Host-centric asset and risk summary for large cases so Mermaid renderers stay fast and legible."""
    artifacts = planner["artifacts"]
    ordered = priority.ordered(findings, artifacts)
    lines = ["\x60\x60\x60mermaid", "graph TD"]
    asset_nodes = {}
    finding_nodes = {}

    def asset_node(name):
        if name not in asset_nodes:
            uid = f"a{len(asset_nodes) + 1}"
            asset_nodes[name] = uid
            lines.append(f'    {uid}["{label(name)}"]')
        return asset_nodes[name]

    shown_findings = ordered[:MAX_SUMMARY_FINDINGS]
    for entry in shown_findings:
        asset = asset_label(planner, entry["artifact"])
        if len(asset_nodes) >= MAX_SUMMARY_ASSETS and asset not in asset_nodes:
            continue
        anode = asset_node(asset)
        fnode = f"f{len(finding_nodes) + 1}"
        finding_nodes[entry["id"]] = fnode
        title = f"{entry['tier'].upper()} {what(entry['finding'], entry['artifact'])} ({entry['finding']['status']})"
        lines.append(f'    {fnode}["{label(title)}"]')
        lines.append(f"    {anode} --> {fnode}")

    if len(asset_nodes) < MAX_SUMMARY_ASSETS:
        counts = {}
        for art in artifacts.values():
            if art.get("confidence") == "confirmed":
                name = asset_label(planner, art)
                counts[name] = counts.get(name, 0) + 1
        for name, count in sorted(counts.items(), key=lambda pair: (-pair[1], pair[0])):
            if len(asset_nodes) >= MAX_SUMMARY_ASSETS:
                break
            if name not in asset_nodes:
                uid = f"a{len(asset_nodes) + 1}"
                asset_nodes[name] = uid
                lines.append(f'    {uid}["{label(f"{name} ({count} obs)")}"]')

    omitted_artifacts = max(0, len(artifacts) - len(asset_nodes))
    omitted_findings = max(0, len(ordered) - len(finding_nodes))
    if omitted_artifacts or omitted_findings:
        note = f"Summarized view: +{omitted_artifacts} artifact(s), +{omitted_findings} finding(s) omitted"
        lines.append(f'    summary["{label(note)}"]')
    if not asset_nodes:
        lines.append('    empty["No observations recorded"]')
    lines.append("\x60\x60\x60")
    return lines


def graph(planner, findings):
    total = len(planner["seeds"]) + len(planner["pivots"]) + len(planner["artifacts"]) + len(findings)
    if total > MAX_DETAILED_NODES:
        return _summarized_graph(planner, findings)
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
             "", *exposure_chains(state),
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


def finding_report(db, finding_id, *, case_name="", exchanges=()):
    """Render a standalone, proof-first Markdown report for a single finding (credential-masked)."""
    finding = db.findings.get("findings", {}).get(finding_id)
    if not isinstance(finding, dict):
        raise ValueError(f"Finding not found: {finding_id}")
    planner = db.planner
    art_id = finding.get("artifact", "")
    artifact = planner.get("artifacts", {}).get(art_id, {})
    facts = artifact.get("facts") if isinstance(artifact.get("facts"), dict) else {}
    tier = priority.tier(finding, artifact).upper()
    title = what(finding, artifact)
    asset = asset_label(planner, artifact)
    pivot = planner.get("pivots", {}).get(artifact.get("pivot", ""), {})
    source = pivot.get("source") or artifact.get("source_platform") or "unknown"
    sha = artifact.get("sha256_of_evidence", "")

    lines = [f"# [{tier}] {title}", ""]
    if case_name:
        lines.append(f"- **Case:** `{scrub(case_name)}`")
    lines.append(f"- **Finding ID:** `{finding_id[:16]}`")
    lines.append(f"- **Asset:** `{scrub(asset)}`")
    lines.append(f"- **Status:** `{finding.get('status', 'unverified')}` (confidence: `{artifact.get('confidence', 'unknown')}`)")
    lines.append(f"- **Detection Source:** `{scrub(str(source))}`")
    if sha:
        lines.append(f"- **Evidence SHA-256:** `{sha}`")
    if artifact.get("first_seen"):
        lines.append(f"- **First Seen (UTC):** {artifact['first_seen']}")
    if finding.get("ir_escalated"):
        lines.append("- **IR Escalated:** Yes")

    lines.extend(["", "## Summary & Assessment", ""])
    note = facts.get("note")
    if isinstance(note, str) and note.strip():
        lines.append(scrub(note.strip()))
    else:
        lines.append(f"{title} observed on `{scrub(asset)}` via `{scrub(str(source))}`.")

    review = finding.get("review")
    if isinstance(review, dict):
        lines.extend(["", "## Reviewer Verdict", ""])
        lines.append(f"- **Verdict:** `{review.get('verdict', 'unreviewed')}` | **Impact:** `{review.get('impact', 'unknown')}`")
        pre = review.get("preconditions") or []
        lines.append("- **Preconditions:** " + (", ".join(scrub(str(p)) for p in pre) if pre else "None"))
        if review.get("reason"):
            lines.append(f"- **Reasoning:** {scrub(str(review['reason']))}")

    lines.extend(["", "## Recorded Evidence (Credential-Masked)", ""])
    if artifact.get("masked_preview"):
        lines.append(f"- **Masked Preview:** `{scrub(str(artifact['masked_preview']))}`")
    if artifact.get("repo_or_url"):
        loc = f"{artifact['repo_or_url']}" + (f" ({artifact['file_path']})" if artifact.get("file_path") else "")
        lines.append(f"- **Location:** `{scrub(loc)}`")
    if facts:
        compact = json.dumps(facts, indent=2, ensure_ascii=True)[:3000]
        lines.extend(["```json", scrub(compact), "```"])

    matched_receipt = None
    for ex in exchanges or ():
        if sha and ex.get("response_sha256") == sha:
            matched_receipt = ex
            break
        if asset and asset != "unknown asset" and asset in str(ex.get("url", "")):
            matched_receipt = matched_receipt or ex
    if matched_receipt:
        lines.extend([
            "",
            "<details><summary>HTTP Receipt (auth/secret headers masked)</summary>",
            "",
            "```http",
            f"{matched_receipt.get('method', 'GET')} {matched_receipt.get('url', '')}",
            f"HTTP {matched_receipt.get('status', 0)} ({matched_receipt.get('response_bytes', 0)} bytes, sha256={matched_receipt.get('response_sha256', '')[:16]})",
        ])
        if matched_receipt.get("response_headers"):
            lines.append(scrub(str(matched_receipt["response_headers"]))[:1500])
        if matched_receipt.get("body_preview"):
            lines.extend(["", scrub(str(matched_receipt["body_preview"]))[:1200]])
        lines.extend(["```", "</details>"])

    lines.extend([
        "",
        "## Remediation Checklist",
        "",
        "1. Verify ownership and confirm whether this exposure is intentional or public-safe.",
        "2. Rotate or revoke any exposed credentials and restrict public access if unintended.",
        "3. Re-run GhostRecon verification to confirm remediation and mark the finding `remediated`.",
        "",
        "---",
        "*Generated locally by GhostRecon with credentials masked.*",
        "",
    ])
    return "\n".join(lines)
