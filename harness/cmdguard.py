"""Command guard - a safety filter for shell the harness executes.

Right now the only place the harness runs a shell command is `retest`, which
re-runs a finding's stored PoC. A PoC should be read-only and in-scope (a GET,
a forge test, a probe script); it should never need to delete files, escalate,
write to disk, open a reverse shell or push code. This denies those by default,
and can optionally require every simple command's argv-prefix to be on an
allowlist (ARTEX-style). It inspects inside pipelines and command lists, not
just the leading command.
"""
from __future__ import annotations

import re
import shlex

# Clearly destructive / dangerous shapes. A stored PoC never needs these.
_DENY = [
    (re.compile(r"\brm\s+-\w*[rf]"), "recursive/forced delete (rm -rf)"),
    (re.compile(r"\bmkfs\b"), "filesystem format"),
    (re.compile(r"\bdd\b[^\n]*\b(if|of)="), "raw dd read/write"),
    (re.compile(r":\s*\(\s*\)\s*\{\s*:"), "fork bomb"),
    (re.compile(r"\b(shutdown|reboot|halt|poweroff|init\s+0)\b"), "power/shutdown"),
    (re.compile(r"\b(sudo|doas)\b"), "privilege escalation"),
    (re.compile(r">\s*/dev/(sd|nvme|disk|mem)"), "raw device write"),
    (re.compile(r">\s*/etc/"), "overwrite under /etc"),
    (re.compile(r"\bchmod\s+(-R\s+)?0*777\s+/"), "chmod 777 on a root path"),
    (re.compile(r"\|\s*(sudo\s+)?(sh|bash|zsh)\b"), "pipe-to-shell (curl|sh)"),
    (re.compile(r"\bcrontab\b"), "crontab change"),
    (re.compile(r"\bgit\s+push\b"), "git push (outward-facing)"),
    (re.compile(r"\b(nc|ncat|netcat)\b[^\n]*\s-\w*e"), "netcat reverse shell"),
    (re.compile(r"\bmysqldump\b|\bpg_dump\b"), "database dump"),
    (re.compile(r"\bshred\b|\bwipe\b"), "secure wipe"),
]

_SPLIT = re.compile(r"[;\n]|\|\||\||&&|&")


def split_simple(cmd: str) -> list[str]:
    """Approximate split across ; | && || & and newlines into simple commands."""
    return [c.strip() for c in _SPLIT.split(cmd) if c.strip()]


def argv_prefix(simple_cmd: str) -> str:
    """The program (+ its first sub-token) of a simple command, ignoring leading
    `VAR=val` env prefixes. e.g. `PYTHONPATH=. python -m harness` -> `python -m`."""
    try:
        parts = shlex.split(simple_cmd)
    except ValueError:
        parts = simple_cmd.split()
    i = 0
    while i < len(parts) and "=" in parts[i] and not parts[i].startswith(("-", "/")):
        i += 1
    parts = parts[i:]
    if not parts:
        return ""
    return parts[0] if len(parts) == 1 else f"{parts[0]} {parts[1]}"


def check_command(cmd: str, allow: list[str] | None = None) -> tuple[bool, str]:
    """Return (ok, reason). Deny patterns are checked against the whole command
    (so pipelines are caught); the allowlist (if given) is checked per simple
    command's argv-prefix."""
    if not cmd or not cmd.strip():
        return False, "empty command"
    for rx, why in _DENY:
        if rx.search(cmd):
            return False, f"destructive pattern: {why}"
    if allow is not None:
        for part in split_simple(cmd):
            pref = argv_prefix(part)
            if pref and not any(pref == a or pref.startswith(a + " ") or part.startswith(a) for a in allow):
                return False, f"argv-prefix not allowed: '{pref}'"
    return True, "ok"
