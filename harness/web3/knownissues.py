"""Known-issues store + dedupe check.

Competition programs publish a list of known issues + prior-audit findings that
are INELIGIBLE (a report overlapping one is a wasted/void submission). This keeps
that list per contest and scores a candidate hypothesis against it, so we catch an
overlap BEFORE spending time or submitting.

Store: web3/known-issues/<contest>.json  (git-friendly, editable).
Ingest accepts that JSON or a line/markdown list where each entry starts with an
ID like `KI-02` or `P-01` (table rows `| KI-02 | Title | Desc |` work too).

Scoring is lexical overlap (significant-token recall + Jaccard), deliberately
simple — it surfaces LEADS to read, never an automatic "this is a dup" verdict.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

KI_DIR = Path("web3/known-issues")
_ID = re.compile(r"\b((?:KI|P|M|F)-\d+)\b")
_WORD = re.compile(r"[a-z0-9]+")
_STOP = set(
    "the a an and or of to in is are be for with without that this it its as by on at from can "
    "may not no only if then else when where which who whom whose into onto off out over under "
    "but so than too very s t can will just don should now also any all each other some such only "
    "own same more most less was were been being have has had do does did but issue bug report "
    "reported covers entry describes behavior within stated scope does not exclude".split()
)


def _toks(s: str) -> set:
    return {w for w in _WORD.findall((s or "").lower()) if len(w) > 2 and w not in _STOP}


def parse_known_issues(text: str) -> list[dict]:
    """Flexible parse: a new issue begins on any line whose first real token is an
    ID (optionally behind markdown `|`/`-`/`*`); following lines append to it."""
    issues: list[dict] = []
    cur = None
    for raw in text.splitlines():
        s = raw.strip().lstrip("|-*> \t")
        if not s:
            continue
        m = _ID.match(s)
        if m:
            rest = s[m.end():].lstrip(" :|—-\t")
            # markdown table: cells split by |
            if "|" in rest:
                cells = [c.strip() for c in rest.split("|") if c.strip()]
                title = cells[0] if cells else ""
                desc = " ".join(cells[1:])
            else:
                # "Title — desc" or "Title: desc" or just a blob
                parts = re.split(r"\s[—:]\s", rest, maxsplit=1)
                title = parts[0].strip()
                desc = parts[1].strip() if len(parts) > 1 else ""
            cur = {"id": m.group(1), "title": title, "desc": desc}
            issues.append(cur)
        elif cur is not None:
            cur["desc"] = (cur["desc"] + " " + s).strip()
    return issues


def _path(contest: str) -> Path:
    return KI_DIR / f"{contest}.json"


def load(contest: str) -> list[dict]:
    p = _path(contest)
    if not p.exists():
        return []
    return json.loads(p.read_text(encoding="utf-8"))


def save(contest: str, issues: list[dict]) -> Path:
    KI_DIR.mkdir(parents=True, exist_ok=True)
    p = _path(contest)
    p.write_text(json.dumps(issues, indent=1), encoding="utf-8")
    return p


def ingest_file(contest: str, src_file: str) -> list[dict]:
    text = Path(src_file).read_text(encoding="utf-8")
    if src_file.endswith(".json"):
        issues = json.loads(text)
    else:
        issues = parse_known_issues(text)
    save(contest, issues)
    return issues


def match(query: str, issues: list[dict], top: int = 5) -> list[dict]:
    """Rank known issues by lexical overlap with the query hypothesis."""
    q = _toks(query)
    out = []
    for it in issues:
        k = _toks(" ".join([it.get("id", ""), it.get("title", ""), it.get("desc", "")]))
        if not q or not k:
            continue
        inter = q & k
        if not inter:
            continue
        recall = len(inter) / len(q)              # fraction of the query covered
        jacc = len(inter) / len(q | k)
        score = round(0.7 * recall + 0.3 * jacc, 3)
        out.append({"id": it.get("id"), "title": it.get("title", ""),
                    "score": score, "shared": sorted(inter)})
    out.sort(key=lambda x: -x["score"])
    return out[:top]


def verdict(score: float) -> str:
    if score >= 0.5:
        return "LIKELY OVERLAP — treat as known/ineligible until you prove it's distinct"
    if score >= 0.3:
        return "POSSIBLE overlap — read the cited KI before investing"
    return "looks novel vs. known issues (still verify against the live scope page)"
