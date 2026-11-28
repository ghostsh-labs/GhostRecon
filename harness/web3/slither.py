"""Slither static-analysis bridge for the web3 track.

Runs Slither over a contest repo and turns its detector hits into hypotheses -
a fast first pass that flags reentrancy, access-control, arithmetic and many
other classes before manual review. Like all tooling here: detector hits are
LEADS; the gate is still a runnable Foundry PoC that proves impact.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass

# Slither impact levels worth surfacing (skip Informational/Optimization noise)
KEEP = {"High", "Medium", "Low"}


def have_slither() -> bool:
    return shutil.which("slither") is not None


@dataclass
class SlitherHit:
    check: str
    impact: str
    confidence: str
    description: str


def analyze(repo: str, timeout: int = 600) -> list[SlitherHit]:
    """Run slither <repo> --json - and parse detector results."""
    try:
        p = subprocess.run(["slither", repo, "--json", "-"], cwd=repo,
                           capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        raise RuntimeError("slither not found - pip install slither-analyzer")
    except subprocess.TimeoutExpired:
        return []
    # slither prints JSON to stdout even on 'failure' exit (findings => nonzero)
    out = p.stdout.strip()
    if not out:
        return []
    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        return []
    if not data.get("success") and not data.get("results"):
        return []
    hits = []
    for d in (data.get("results") or {}).get("detectors", []):
        if d.get("impact") not in KEEP:
            continue
        desc = (d.get("description") or "").strip().replace("\n", " ")[:300]
        hits.append(SlitherHit(d.get("check", "?"), d.get("impact", "?"),
                               d.get("confidence", "?"), desc))
    # High/Medium first
    order = {"High": 0, "Medium": 1, "Low": 2}
    hits.sort(key=lambda h: order.get(h.impact, 9))
    return hits
