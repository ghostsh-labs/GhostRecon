"""Daily digest: the top few things worth your attention, so a session starts
with a short list instead of a wall of output. Built for low startup friction.
"""
from __future__ import annotations


def build(conn, program: str | None = None, limit: int = 3) -> str:
    where, params = ("WHERE program=?", [program]) if program else ("", [])
    lines: list[str] = []

    # 1. Open hypotheses the skeptic hasn't killed, newest first.
    hyps = conn.execute(
        f"SELECT id, program, title FROM hypotheses "
        f"{where + (' AND' if where else 'WHERE')} status='open' "
        "ORDER BY id DESC LIMIT ?", params + [limit]).fetchall()
    if hyps:
        lines.append("Top open hypotheses to test:")
        for h in hyps:
            lines.append(f"  #{h['id']} [{h['program']}] {h['title']}")

    # 2. Draft findings waiting to be verified and submitted.
    finds = conn.execute(
        f"SELECT id, program, title, status FROM findings "
        f"{where + (' AND' if where else 'WHERE')} status IN ('draft','verified') "
        "ORDER BY id DESC LIMIT ?", params + [limit]).fetchall()
    if finds:
        lines.append("\nFindings in progress:")
        for f in finds:
            lines.append(f"  #{f['id']} [{f['program']}] ({f['status']}) {f['title']}")

    # 3. Count of flagged authz results not yet turned into findings.
    flagged = conn.execute(
        f"SELECT COUNT(*) n FROM hypotheses "
        f"{where + (' AND' if where else 'WHERE')} source='authz' AND status='open'",
        params).fetchone()["n"]
    if flagged:
        lines.append(f"\n{flagged} authz diff(s) flagged and waiting for review.")

    if not lines:
        return ("Nothing queued. Import a HAR, run `authz`, or run the monitor "
                "to generate leads.")
    return "\n".join(lines)
