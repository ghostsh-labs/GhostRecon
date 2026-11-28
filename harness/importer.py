"""Import a HAR file the user exported from their own browser session.

You browse the authorized app normally while signed in as a test account,
export the traffic as HAR, and this loads each request as an asset/endpoint
so the authz differ can replay it. Nothing is sent here; this only reads a file.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from . import db
from .scope import Scope

# Headers that identify the caller; stripped when we re-send as another identity.
AUTH_HEADERS = {"authorization", "cookie", "x-csrf-token", "x-xsrf-token"}
# Noise we never want to carry across identities.
DROP_HEADERS = {"host", "content-length", "connection", "accept-encoding"}


@dataclass
class CapturedRequest:
    method: str
    url: str
    headers: dict[str, str]
    body: str | None = None
    path_template: str = ""        # /v2/users/{id} style, for grouping
    auth_headers: dict[str, str] = field(default_factory=dict)

    @property
    def safe_headers(self) -> dict[str, str]:
        """Headers with auth and noise removed."""
        return {k: v for k, v in self.headers.items()
                if k.lower() not in AUTH_HEADERS and k.lower() not in DROP_HEADERS}


_ID_SEG = re.compile(r"^(\d+|[0-9a-fA-F-]{8,}|[A-Za-z0-9_-]{16,})$")


def templatize(path: str) -> str:
    """Replace id-looking path segments with {id} so requests group together."""
    parts = []
    for seg in path.split("/"):
        parts.append("{id}" if seg and _ID_SEG.match(seg) else seg)
    return "/".join(parts)


def parse_har(path: str | Path) -> list[CapturedRequest]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    out: list[CapturedRequest] = []
    for entry in data.get("log", {}).get("entries", []):
        req = entry.get("request", {})
        url = req.get("url", "")
        if not url:
            continue
        headers = {}
        for h in req.get("headers", []):
            name = h.get("name", "")
            if name.startswith(":"):      # HTTP/2 pseudo-headers
                continue
            headers[name] = h.get("value", "")
        body = (req.get("postData") or {}).get("text")
        auth = {k: v for k, v in headers.items() if k.lower() in AUTH_HEADERS}
        out.append(CapturedRequest(
            method=req.get("method", "GET").upper(),
            url=url,
            headers=headers,
            body=body,
            path_template=templatize(urlsplit(url).path),
            auth_headers=auth,
        ))
    return out


def dedupe(requests: list[CapturedRequest]) -> list[CapturedRequest]:
    """One request per (method, path_template, sorted query keys)."""
    seen, out = set(), []
    for r in requests:
        q = urlsplit(r.url)
        key = (r.method, r.path_template, frozenset(p.split("=")[0] for p in q.query.split("&") if p))
        if key not in seen:
            seen.add(key)
            out.append(r)
    return out


def import_har(conn, scope: Scope, path: str | Path) -> dict:
    """Load a HAR into the state store. In-scope endpoints only. Returns a summary."""
    requests = dedupe(parse_har(path))
    kept, skipped = 0, 0
    for r in requests:
        if not scope.allows(r.url):
            skipped += 1
            continue
        db.upsert_asset(conn, scope.name, "endpoint", f"{r.method} {r.url}")
        kept += 1
    return {"total": len(requests), "in_scope": kept, "out_of_scope": skipped}
