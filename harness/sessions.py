"""Session capture -> identities file.

Turns HARs you export while logged in as each test account into the
identities.<program>.yaml the authz differ / planner consume. No requests made
here - it only reads your captured traffic and writes a local config.

Flow:
  1. Log in as account A, browse the app, export A.har. Repeat for B.
  2. sessions_to_identities("A.har", {"B": "B.har"}) -> identities dict.
  3. write_identities(path, dict).
"""
from __future__ import annotations

from pathlib import Path
from urllib.parse import urlsplit

import yaml

from .importer import AUTH_HEADERS, parse_har

# Headers that authenticate a session; we carry these per identity.
SESSION_HEADERS = {"cookie", "authorization", "x-csrf-token", "x-xsrf-token"}


def session_headers(har_path: str | Path, host: str | None = None) -> dict:
    """Pull the richest set of session/auth headers seen in a HAR, optionally
    restricted to one host. Returns {Header-Name: value}."""
    best: dict[str, str] = {}
    for req in parse_har(har_path):
        if host and urlsplit(req.url).hostname != host:
            continue
        got = {k: v for k, v in req.headers.items()
               if k.lower() in SESSION_HEADERS and v}
        # prefer the request that carries the most auth headers (fullest session)
        if len(got) > len(best):
            best = got
    return best


def sessions_to_identities(owner_har: str | Path, others: dict[str, str | Path],
                           host: str | None = None, owner_markers: list | None = None,
                           id_map: dict | None = None, include_anon: bool = True) -> dict:
    """Build the identities config dict. `others` maps label -> har path."""
    owner = session_headers(owner_har, host)
    if not owner:
        raise ValueError(f"no session headers found in {owner_har}"
                         + (f" for host {host}" if host else ""))
    cfg = {
        "owner": {"label": "owner", "headers": owner},
        "others": [{"label": lbl, "headers": session_headers(h, host)}
                   for lbl, h in others.items()],
        "include_anon": include_anon,
    }
    if owner_markers:
        cfg["owner_markers"] = list(owner_markers)
    if id_map:
        cfg["id_map"] = dict(id_map)
    return cfg


def write_identities(path: str | Path, cfg: dict) -> None:
    Path(path).write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")
