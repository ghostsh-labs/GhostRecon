"""Change monitor.

Re-fetches tracked assets (JS bundles, API schema docs, pages) through the
guarded client, records a content hash, and reports what is new or changed.
When a JS file changes, it pulls URL-ish paths out of it and stores them as
endpoints so the authz differ and the hunter have fresh surface to work on.

Nothing here leaves scope: every fetch goes through GuardedClient.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from . import db
from .client import GuardedClient

# Path-like strings inside JS: "/api/v2/users", `/v1/orgs/${id}` etc.
_PATH = re.compile(r"""['"`](/(?:api/|v\d|[\w\-]+/)[\w\-/.${}:]*)['"`]""")
# Things that look like leaked secrets; reported, never logged in full.
_SECRETISH = re.compile(
    r"(?i)(api[_-]?key|secret|token|authorization|aws_access|bearer)\s*[:=]\s*['\"][^'\"]{8,}")


@dataclass
class Change:
    url: str
    state: str                 # new | changed | same
    new_endpoints: list[str]
    secret_hits: int


def extract_endpoints(base_url: str, js: str) -> list[str]:
    found = set()
    for m in _PATH.finditer(js):
        found.add(m.group(1))
    return sorted(found)


def monitor(conn, client: GuardedClient, urls: list[str]) -> list[Change]:
    program = client.scope.name
    changes: list[Change] = []
    for url in urls:
        resp = client.get(url, identity="monitor")
        body = resp.content
        h = hashlib.sha256(body).hexdigest()
        state = db.upsert_asset(conn, program, _kind(url), url, content_hash=h)
        new_eps: list[str] = []
        secrets = 0
        if state in ("new", "changed") and _looks_like_js(url, resp):
            text = body.decode("utf-8", "replace")
            secrets = len(_SECRETISH.findall(text))
            for ep in extract_endpoints(url, text):
                full = _join(url, ep)
                if client.scope.allows(full):
                    if db.upsert_asset(conn, program, "endpoint", f"GET {full}") == "new":
                        new_eps.append(full)
        changes.append(Change(url, state, new_eps, secrets))
    return changes


def _kind(url: str) -> str:
    return "js" if url.endswith(".js") else "page"


def _looks_like_js(url: str, resp) -> bool:
    return url.endswith(".js") or "javascript" in resp.headers.get("content-type", "")


def _join(base: str, path: str) -> str:
    from urllib.parse import urljoin
    # Drop template expressions so the scope check sees a concrete host/path.
    return urljoin(base, path.split("${")[0].split(":")[0])
