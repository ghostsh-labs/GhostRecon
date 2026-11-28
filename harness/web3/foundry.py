"""Foundry (forge) bridge: build and run PoC tests, capture pass/fail as evidence.

A finding is only real when a `forge test` PROVES it - this runs that test in the
contest repo and reports the result. `forge` is the standard build/test tool the
user is auditing with, so running it on the contest code is intended (unlike
running arbitrary scripts from an untrusted repo).
"""
from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

_RESULT = re.compile(r"(\d+)\s+passed[,;]\s+(\d+)\s+failed", re.I)


def have_forge() -> bool:
    return shutil.which("forge") is not None


@dataclass
class ForgeResult:
    ok: bool
    passed: int
    failed: int
    output: str


def _run(args: list[str], repo: str | Path, timeout: int = 600) -> tuple[int, str]:
    try:
        p = subprocess.run(["forge", *args], cwd=str(repo), capture_output=True,
                           text=True, timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except FileNotFoundError:
        return 127, "forge not found - install Foundry (https://getfoundry.sh) and run foundryup"
    except subprocess.TimeoutExpired:
        return 124, f"forge timed out after {timeout}s"


def build(repo: str | Path) -> ForgeResult:
    code, out = _run(["build"], repo)
    return ForgeResult(code == 0, 0, 0, out)


def test(repo: str | Path, match_test: str | None = None,
         match_contract: str | None = None, fork_url: str | None = None,
         timeout: int = 600) -> ForgeResult:
    args = ["test", "-vvv"]
    if match_test:
        args += ["--match-test", match_test]
    if match_contract:
        args += ["--match-contract", match_contract]
    if fork_url:
        args += ["--fork-url", fork_url]
    code, out = _run(args, repo, timeout=timeout)
    m = _RESULT.search(out)
    passed, failed = (int(m.group(1)), int(m.group(2))) if m else (0, 0)
    return ForgeResult(code == 0 and failed == 0, passed, failed, out)


def write_poc(repo: str | Path, filename: str, solidity: str) -> Path:
    """Drop a PoC test into the repo's test/ dir (your own file, not repo code)."""
    test_dir = Path(repo) / "test"
    test_dir.mkdir(parents=True, exist_ok=True)
    path = test_dir / filename
    path.write_text(solidity, encoding="utf-8")
    return path
