
"""Scan one operator-supplied local Git checkout and capture evidence in memory."""

import json
import os
from pathlib import Path
import re
import shutil
import subprocess

from ..recon import MAX_BYTES
from ..secrets import credential_rows, digest, project_credentials, scrub

GITHUB = re.compile(r"https://github\.com/[A-Za-z0-9-]+/[A-Za-z0-9_.-]+", re.ASCII)


def environment():
    allowed = {"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "SYSTEMDRIVE", "LANG"}
    env = {key: value for key, value in os.environ.items() if key.upper() in allowed}
    return {**env, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_ALLOW_PROTOCOL": "", "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0",
            "GIT_OPTIONAL_LOCKS": "0", "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "core.fsmonitor", "GIT_CONFIG_VALUE_0": "false"}


def capture(command, cwd, timeout):
    return subprocess.run(command, cwd=cwd, env=environment(), stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout, check=False)


def scan(target, checkout=None):
    is_url = bool(GITHUB.fullmatch(target))
    if (is_url and not checkout) or (checkout and not is_url):
        raise ValueError("For a GitHub URL supply its authorized local checkout")
    local = checkout or target
    if local.startswith(("//", "\\\\")) or "://" in local:
        raise ValueError("Use an authorized local Git checkout")
    root = Path(local).resolve(strict=True)
    if not root.is_dir() or not (root / ".git").exists():
        raise ValueError("Select the root of a local Git checkout")
    if is_url:
        git = shutil.which("git")
        if not git:
            raise ValueError("Git is required to confirm the checkout origin")
        result = capture([git, "config", "--local", "--get", "remote.origin.url"], root, 5)
        origin = result.stdout.decode("utf-8").strip()
        if result.returncode != 0 or not GITHUB.fullmatch(origin) or (
                origin.lower().removesuffix(".git") != target.lower().removesuffix(".git")):
            raise ValueError("Checkout origin does not match the GitHub URL")
    scanner = shutil.which("gitleaks")
    if not scanner:
        raise ValueError("Gitleaks is required for scan-repo")
    result = capture([scanner, "git", "--no-banner", "--no-color", "--report-format=json",
                      "--report-path=-", "--exit-code=3", "--max-target-megabytes=1",
                      "--log-opts=--all --no-ext-diff --no-textconv", "."], root, 60)
    if result.returncode not in (0, 3) or len(result.stdout) > MAX_BYTES:
        raise ValueError("Gitleaks failed or exceeded the evidence limit")
    raw = result.stdout
    data = json.loads(raw)
    if data is None and result.returncode == 0:
        data = []
    if not isinstance(data, list):
        raise ValueError("Invalid Gitleaks output")
    hits = credential_rows("", data)
    if (result.returncode == 3) != bool(hits):
        raise ValueError("Inconsistent Gitleaks result")
    platform = "github" if is_url else "local"
    locator = target if is_url else root.name
    label = scrub(locator, [value for _, value, _ in hits])
    return label, platform, digest(raw), list(project_credentials(hits, platform, locator))
