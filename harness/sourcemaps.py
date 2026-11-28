"""Source-map deep mining.

Minified JS often ships (or leaks) a .js.map containing the ORIGINAL source in
`sourcesContent`. Recovering it exposes real endpoints, feature flags, internal
module names, and sometimes secrets that regex over minified code misses.

Passive: one guarded GET for the JS, one for the map. All in-scope, rate-limited.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from urllib.parse import urljoin

from . import checks
from .client import GuardedClient
from .monitor import _PATH  # path-like string matcher

_MAP_COMMENT = re.compile(r"//[#@]\s*sourceMappingURL=(\S+)")


@dataclass
class SourcemapResult:
    js_url: str
    map_url: str | None = None
    available: bool = False
    sources: list = field(default_factory=list)      # original file names
    endpoints: list = field(default_factory=list)    # path-like strings found
    secrets: list = field(default_factory=list)       # secret-like hits (masked)


def candidate_map_urls(js_url: str, js_body: str) -> list[str]:
    urls = []
    m = _MAP_COMMENT.search(js_body or "")
    if m and not m.group(1).startswith("data:"):
        urls.append(urljoin(js_url, m.group(1)))
    urls.append(js_url + ".map")
    seen, out = set(), []
    for u in urls:
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


def mine_sourcemap(text: str) -> dict:
    data = json.loads(text)
    sources = data.get("sources", []) or []
    contents = data.get("sourcesContent", []) or []
    blob = "\n".join(c for c in contents if c)
    endpoints = sorted({m.group(1) for m in _PATH.finditer(blob)})
    secrets = []
    for sig in checks.analyze_response("sourcemap", 200, {}, blob.encode()):
        if sig.name == "secret":
            secrets.append(sig.evidence)
    return {"sources": sources, "endpoints": endpoints, "secrets": secrets,
            "has_content": bool(blob)}


def discover(client: GuardedClient, js_url: str) -> SourcemapResult:
    res = SourcemapResult(js_url=js_url)
    try:
        js = client.get(js_url, identity="sourcemap")
    except Exception:
        return res
    for cand in candidate_map_urls(js_url, js.text):
        if not client.scope.allows(cand):
            continue
        try:
            r = client.get(cand, identity="sourcemap")
        except Exception:
            continue
        if r.status_code == 200 and r.text.strip().startswith("{"):
            try:
                mined = mine_sourcemap(r.text)
            except Exception:
                continue
            res.map_url, res.available = cand, True
            res.sources = mined["sources"]
            res.endpoints = mined["endpoints"]
            res.secrets = mined["secrets"]
            return res
    return res
