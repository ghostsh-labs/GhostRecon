"""Workspace setup for a contest/audit.

Clones the contest repo into a QUARANTINED directory (web3/contests/<name>),
kept separate from our own code. The repo is untrusted data: we never run its
scripts or import from it - only `forge build/test` (the tool the user audits
with) operates on it. Mapping just reads the .sol text.
"""
from __future__ import annotations

import subprocess
from pathlib import Path

CONTESTS_DIR = Path("web3/contests")


def init_contest(name: str, git_url: str | None = None,
                 base_dir: str | Path = CONTESTS_DIR, depth: int = 1,
                 commit: str | None = None) -> dict:
    """Clone a contest repo into a quarantined dir.

    If `commit` is given, pin to that exact revision via a shallow fetch of just
    that commit (reproducible, matches the 'competition commit'). Otherwise a
    plain shallow clone of the default branch.
    """
    base = Path(base_dir)
    base.mkdir(parents=True, exist_ok=True)
    dest = base / name
    if dest.exists():
        return {"name": name, "path": str(dest), "cloned": False,
                "note": "already exists - not re-cloning"}
    if not git_url:
        dest.mkdir(parents=True, exist_ok=True)
        return {"name": name, "path": str(dest), "cloned": False,
                "note": "empty dir created; drop the contest code here"}

    def _run(args, **kw):
        return subprocess.run(args, capture_output=True, text=True,
                              timeout=600, **kw)

    if commit:
        # Fast path: shallow-fetch exactly one commit (works when the server
        # advertises it / allows reachable-SHA1 wants, e.g. a full 40-char SHA).
        dest.mkdir(parents=True, exist_ok=True)
        fast = [
            ["git", "-C", str(dest), "init", "-q"],
            ["git", "-C", str(dest), "remote", "add", "origin", git_url],
            ["git", "-C", str(dest), "fetch", "--depth", "1", "origin", commit],
            ["git", "-C", str(dest), "checkout", "-q", "FETCH_HEAD"],
        ]
        ok = all(_run(s).returncode == 0 for s in fast)
        if ok:
            return {"name": name, "path": str(dest), "cloned": True, "commit": commit,
                    "note": f"pinned to {commit[:12]} (shallow)"}
        # Fallback: full clone (fetches all refs/history), then checkout the commit.
        # Handles short SHAs and non-advertised commits the shallow fetch can't reach.
        import shutil
        shutil.rmtree(dest, ignore_errors=True)
        c = _run(["git", "clone", "--quiet", git_url, str(dest)])
        if c.returncode != 0:
            return {"name": name, "path": str(dest), "cloned": False, "commit": commit,
                    "note": "full clone failed: " + (c.stderr or c.stdout or "").strip()[-300:]}
        co = _run(["git", "-C", str(dest), "checkout", "-q", commit])
        if co.returncode != 0:
            return {"name": name, "path": str(dest), "cloned": False, "commit": commit,
                    "note": f"checkout {commit} failed: " + (co.stderr or co.stdout or "").strip()[-300:]}
        return {"name": name, "path": str(dest), "cloned": True, "commit": commit,
                "note": f"pinned to {commit[:12]} (full clone + checkout)"}

    p = _run(["git", "clone", "--depth", str(depth), git_url, str(dest)])
    return {"name": name, "path": str(dest), "cloned": p.returncode == 0,
            "note": (p.stderr or p.stdout or "").strip()[-300:]}


def find_src(contest_path: str | Path) -> Path:
    """Best-effort locate the contract source dir (src/ or contracts/)."""
    root = Path(contest_path)
    for cand in ("src", "contracts", "code/src"):
        if (root / cand).is_dir():
            return root / cand
    return root
