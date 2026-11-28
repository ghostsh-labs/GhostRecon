"""Solidity footgun linter — fast pattern sweep for known bug classes.

Lead generator, not a judge: each hit is a shape worth reading, ranked by how
often that shape is a real bug. Comment-stripped so matches are real code.
High-signal rules only (keep noise low): the classes we kept checking by hand
on Base Everest (hash-collision encodePacked, narrowing-cast truncation like the
pathLen int64 bug, unchecked low-level calls, tx.origin, strict balance/time
equality, unguarded ecrecover, selfdestruct, delegatecall).
"""
from __future__ import annotations

import re
from pathlib import Path

from .solmap import _strip_comments, SKIP_DIRS

# (name, severity, compiled regex, note). Applied per-line to comment-stripped source.
_RULES = [
    ("tx-origin", "high", re.compile(r"\btx\.origin\b"),
     "tx.origin for auth is phishable; use msg.sender"),
    ("selfdestruct", "high", re.compile(r"\b(selfdestruct|suicide)\s*\("),
     "selfdestruct — contract/funds destruction path"),
    ("ecrecover-raw", "high", re.compile(r"\becrecover\s*\("),
     "raw ecrecover — check for ==address(0) (malleability/zero-addr); prefer OZ ECDSA"),
    ("unchecked-send", "high", re.compile(r"\.(send)\s*\("),
     ".send() return often ignored (silent failure)"),
    ("low-level-call-unchecked", "medium",
     re.compile(r"(?<![\w.])\.call\s*[\({]"),
     "low-level .call — confirm the success bool is checked"),
    ("strict-balance-eq", "medium",
     re.compile(r"(balanceOf\s*\([^)]*\)\s*==|==\s*\w*\.?balance\b|\bbalance\s*==)"),
     "strict balance equality — forced-ETH/token transfers break it"),
    ("strict-timestamp-eq", "medium", re.compile(r"block\.(timestamp|number)\s*==|==\s*block\.(timestamp|number)"),
     "strict equality on block.timestamp/number"),
    ("delegatecall", "medium", re.compile(r"\.delegatecall\s*\("),
     "delegatecall — storage/context hijack surface"),
    ("divide-before-multiply", "low", re.compile(r"/\s*[\w.\[\]]+\s*\*"),
     "division before multiplication — precision loss"),
    ("narrowing-int-cast", "low", re.compile(r"\b(u?int(?:8|16|24|32|40|48|56|64|72|80|96|104|112|128|160|192|224))\s*\("),
     "narrowing int cast — silent truncation/overflow (cf. pathLen int64 bug)"),
]

# encodePacked with >=2 args anywhere is a potential hash-collision surface when
# >=2 of them are dynamic (bytes/string/array). Handled multiline below.
_ENCODE_PACKED = re.compile(r"abi\.encodePacked\s*\((.*?)\)", re.S)


def _split_args(s: str) -> list[str]:
    """Top-level comma split (ignores commas inside nested ()/[])."""
    args, depth, cur = [], 0, ""
    for ch in s:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        if ch == "," and depth == 0:
            args.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        args.append(cur.strip())
    return args


def lint_text(text: str) -> list[dict]:
    stripped = _strip_comments(text)
    lines = stripped.split("\n")
    hits = []
    for i, line in enumerate(lines, 1):
        for name, sev, rx, note in _RULES:
            if rx.search(line):
                hits.append({"line": i, "rule": name, "sev": sev,
                             "note": note, "code": line.strip()[:100]})
    # encodePacked multi-arg (multiline): flag when >=2 args (collision review)
    for m in _ENCODE_PACKED.finditer(stripped):
        args = _split_args(m.group(1))
        if len(args) >= 2:
            line_no = stripped[:m.start()].count("\n") + 1
            hits.append({"line": line_no, "rule": "encodePacked-multiarg", "sev": "medium",
                         "note": f"abi.encodePacked({len(args)} args) — hash collision if >=2 are dynamic (bytes/string/array)",
                         "code": ("abi.encodePacked(" + m.group(1)[:80]).replace("\n", " ")})
    return hits


_SEV_ORDER = {"high": 0, "medium": 1, "low": 2}


def lint_repo(src_dir: str | Path, min_sev: str = "low") -> list[dict]:
    src = Path(src_dir)
    cutoff = _SEV_ORDER[min_sev]
    out = []
    for p in sorted(src.rglob("*.sol")):
        if any(part.lower() in SKIP_DIRS for part in p.parts):
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        rel = p.relative_to(src).as_posix()
        for h in lint_text(text):
            if _SEV_ORDER[h["sev"]] <= cutoff:
                out.append({"file": rel, **h})
    out.sort(key=lambda h: (_SEV_ORDER[h["sev"]], h["file"], h["line"]))
    return out
