"""Upstream delta-diff: isolate what a FORK changed vs its upstream.

Base is an Optimism (OP-Stack) fork. ~95% of a fork's contracts are upstream code
that's already been audited to death; the bugs live in what the fork CHANGED or
ADDED. This diffs our in-scope source tree against an upstream clone and buckets
every .sol into:

  NEW        - only in ours (fork-native, e.g. Base's dual-proof system) -> audit fully
  CHANGED    - in both, body differs -> the fork touched it -> high priority; we list
               which FUNCTIONS differ
  UNCHANGED  - identical (comments/whitespace ignored) -> upstream, deprioritize

Matching is by file basename (fork layouts drift); normalization strips comments
and whitespace so cosmetic diffs don't show as changes.
"""
from __future__ import annotations

import re
from pathlib import Path

from .solmap import _strip_comments, SKIP_DIRS
from .reach import parse_contracts, _match_body

_FUNC_HDR = re.compile(r"\bfunction\s+(\w+)\s*\(([^)]*)\)[^{;]*(\{|;)")
_WS = re.compile(r"\s+")


def _norm(text: str) -> str:
    return _WS.sub(" ", _strip_comments(text)).strip()


def _index(src_dir: str | Path) -> dict:
    src = Path(src_dir)
    out = {}
    for p in sorted(src.rglob("*.sol")):
        if any(part.lower() in SKIP_DIRS for part in p.parts):
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        out.setdefault(p.name, []).append((p.relative_to(src).as_posix(), text))
    return out


def _functions(text: str) -> dict:
    """name -> normalized body, across all contracts in the file."""
    fns = {}
    for c in parse_contracts(text):
        for f in c.functions:
            fns[f"{c.name}.{f.name}"] = _norm(f.body)
    return fns


def _changed_functions(ours: str, up: str) -> dict:
    a, b = _functions(ours), _functions(up)
    added = sorted(set(a) - set(b))
    removed = sorted(set(b) - set(a))
    modified = sorted(k for k in (set(a) & set(b)) if a[k] != b[k])
    return {"added": added, "removed": removed, "modified": modified}


def diff_trees(ours_dir: str | Path, upstream_dir: str | Path) -> dict:
    ours, up = _index(ours_dir), _index(upstream_dir)
    # Guard: an empty tree (e.g. a failed/partial clone) would make every file
    # look NEW — a false "unaudited surface". Refuse rather than mislead.
    if not ours:
        return {"error": f"no .sol under {ours_dir} (empty/failed clone?)",
                "new": [], "changed": [], "unchanged": [],
                "counts": {"new": 0, "changed": 0, "unchanged": 0}}
    if not up:
        return {"error": f"no .sol under {upstream_dir} (empty/failed clone?)",
                "new": [], "changed": [], "unchanged": [],
                "counts": {"new": 0, "changed": 0, "unchanged": 0}}
    new, changed, unchanged = [], [], []
    for name, entries in sorted(ours.items()):
        rel, text = entries[0]
        if name not in up:
            new.append(rel)
            continue
        up_text = up[name][0][1]
        if _norm(text) == _norm(up_text):
            unchanged.append(rel)
        else:
            changed.append({"file": rel, "upstream": up[name][0][0],
                            **_changed_functions(text, up_text)})
    return {"new": new, "changed": changed, "unchanged": unchanged,
            "counts": {"new": len(new), "changed": len(changed), "unchanged": len(unchanged)}}
