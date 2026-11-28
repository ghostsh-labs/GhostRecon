"""Finding workflow.

A hypothesis becomes a finding only with concrete evidence attached (a stored
request pair, a response diff, or a PoC transcript). A finding can't be marked
'verified' without evidence. Then it drafts a report skeleton for you to edit.

This is deliberately strict: it's the gate that keeps AI guesses out of your
submissions.
"""
from __future__ import annotations

from dataclasses import dataclass


class EvidenceError(Exception):
    pass


def promote(conn, hypothesis_id: int, title: str, severity: str, evidence: str) -> int:
    """Turn a hypothesis into a draft finding. Evidence is mandatory and non-empty."""
    if not evidence or not evidence.strip():
        raise EvidenceError("a finding needs concrete evidence; none supplied")
    row = conn.execute("SELECT program FROM hypotheses WHERE id=?", (hypothesis_id,)).fetchone()
    if row is None:
        raise ValueError(f"no hypothesis #{hypothesis_id}")
    cur = conn.execute(
        "INSERT INTO findings (program, hypothesis_id, title, severity, evidence, status) "
        "VALUES (?,?,?,?,?,'draft')",
        (row["program"], hypothesis_id, title, severity, evidence))
    conn.execute("UPDATE hypotheses SET status='confirmed' WHERE id=?", (hypothesis_id,))
    conn.commit()
    return cur.lastrowid


def mark_verified(conn, finding_id: int) -> None:
    """Allowed only if the finding has evidence on record."""
    row = conn.execute("SELECT evidence FROM findings WHERE id=?", (finding_id,)).fetchone()
    if row is None:
        raise ValueError(f"no finding #{finding_id}")
    if not (row["evidence"] or "").strip():
        raise EvidenceError("cannot verify a finding with no evidence")
    conn.execute("UPDATE findings SET status='verified' WHERE id=?", (finding_id,))
    conn.commit()


REPORT_TEMPLATE = """# {title}

**Program:** {program}  |  **Severity:** {severity}  |  **Status:** {status}
> {retest_line}

## Summary
{summary}

## Steps to reproduce
{repro}

## Proof of concept
{poc_block}

**Evidence**
{evidence}

## Impact
{impact}

## Remediation
<suggested fix>

---
_Draft. Re-confirm the PoC reproduces (`python -m harness retest {fid}`), tighten the prose
(~300-400 words is a good target for most programs), and **submit manually** — the harness
never auto-submits._
"""

_IMPACT_HINT = {
    "critical": "An unauthenticated/low-privileged attacker can <...>, leading to <total loss / full account or fund compromise>. Affected: <all users / the protocol>.",
    "high": "An attacker can <...> without proper authorization, affecting <other users' data / funds>. ",
    "medium": "An attacker can <...> under <these conditions>, with <limited but real> impact on <...>.",
    "low": "<Limited impact>; describe the concrete effect and who is affected.",
    "info": "<Informational>; note the weakness and why it matters as a multiplier.",
}


def draft_report(conn, finding_id: int) -> str:
    f = conn.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
    if f is None:
        raise ValueError(f"no finding #{finding_id}")
    cols = f.keys()
    sev = (f["severity"] or "TBD").lower()

    # latest retest result for this finding (logged by `retest` as a 'retest' step)
    rt = conn.execute(
        "SELECT ts, signal FROM steps WHERE program=? AND action='retest' AND detail LIKE ? "
        "ORDER BY id DESC LIMIT 1", (f["program"], f"#{finding_id} %")).fetchone()
    if rt is None:
        retest_line = f"PoC NOT yet re-confirmed — run `python -m harness retest {finding_id}` before submitting."
    elif rt["signal"]:
        retest_line = f"PoC last retested {rt['ts']}: **DID NOT reproduce (stale/fixed)** — re-verify."
    else:
        retest_line = f"PoC re-confirmed reproducing at {rt['ts']}."

    # reproduction steps from the investigation trail (skip retest noise)
    repro = "1. <authenticated as account A, ...>\n2. <...>"
    if f["hypothesis_id"]:
        steps = conn.execute(
            "SELECT action, detail, result FROM steps WHERE hypothesis_id=? AND action!='retest' "
            "ORDER BY id", (f["hypothesis_id"],)).fetchall()
        if steps:
            repro = "\n".join(
                f"{i}. **{s['action']}** — {s['detail'] or ''}"
                + (f"  -> {s['result']}" if s["result"] else "")
                for i, s in enumerate(steps, 1))

    poc = f["poc"] if "poc" in cols else None
    poc_block = (f"```\n{poc}\n```\n\nRe-run: `python -m harness retest {finding_id}`."
                 if poc else "<attach the runnable PoC / request-response pair that proves this>")

    ev = (f["evidence"] or "").strip()
    first = ev.splitlines()[0] if ev else ""
    summary = f"{f['title']}." + (f" {first}" if first else " <one-paragraph description of the issue and its impact>")

    return REPORT_TEMPLATE.format(
        title=f["title"], program=f["program"], severity=(f["severity"] or "TBD"),
        status=f["status"], retest_line=retest_line, summary=summary, repro=repro,
        poc_block=poc_block, evidence=ev or "<evidence>", impact=_IMPACT_HINT.get(sev, _IMPACT_HINT["medium"]),
        fid=finding_id)
