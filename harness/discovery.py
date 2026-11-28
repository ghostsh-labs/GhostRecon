"""Parameter and content discovery - gentle and opt-in.

Finds hidden request parameters and undocumented endpoints, where a lot of
untested surface (and IDOR / mass-assignment / debug bypasses) lives.

REQUEST-HEAVY: this is the one capability that bumps into rate limits and
"no aggressive scanning" rules. Keep the wordlists small, run it only where the
program permits tooling, and lean on the client's rate limiter. Every request is
scope-guarded.
"""
from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .client import GuardedClient

MARKER = "cldd4291"

# small, high-signal defaults (extend per target; keep gentle)
PARAM_WORDS = ["debug", "admin", "test", "preview", "draft", "internal", "role",
               "user_id", "account", "org", "team", "id", "include", "expand",
               "fields", "format", "callback", "redirect", "next", "filter",
               "sort", "limit", "offset", "page", "q", "search", "view", "mode"]
PATH_WORDS = ["admin", "api", "api/v1", "api/v2", "internal", "debug", "config",
              "status", "health", "metrics", "graphql", "swagger", "openapi.json",
              ".well-known/security.txt", "robots.txt", "actuator", "backup",
              "users", "orders", "export", "download", "docs"]

INTERESTING = {200, 201, 204, 301, 302, 307, 401, 403, 405, 500}


@dataclass
class DiscoveryHit:
    kind: str          # param | path
    value: str
    status: int
    note: str


def discover_params(client: GuardedClient, url: str, words=None) -> list[DiscoveryHit]:
    words = words or PARAM_WORDS
    base = client.get(url, identity="disco")
    base_len = len(base.content)
    existing = {k for k, _ in parse_qsl(urlsplit(url).query)}
    hits = []
    for w in words:
        if w in existing:
            continue
        parts = urlsplit(url)
        pairs = parse_qsl(parts.query, keep_blank_values=True) + [(w, MARKER)]
        target = urlunsplit(parts._replace(query=urlencode(pairs)))
        r = client.get(target, identity="disco")
        if MARKER in r.text:
            hits.append(DiscoveryHit("param", w, r.status_code, "value reflected - param is read"))
        elif abs(len(r.content) - base_len) > 64 or r.status_code != base.status_code:
            hits.append(DiscoveryHit("param", w, r.status_code,
                                     f"response changed (len {base_len}->{len(r.content)})"))
    return hits


def discover_content(client: GuardedClient, base_url: str, words=None) -> list[DiscoveryHit]:
    words = words or PATH_WORDS
    root = base_url.rstrip("/")
    # fingerprint a 404 so we don't flag soft-404s
    nf = client.get(f"{root}/cldd-nope-{MARKER}", identity="disco")
    nf_sig = (nf.status_code, len(nf.content))
    hits = []
    for w in words:
        target = f"{root}/{w}"
        if not client.scope.allows(target):
            continue
        r = client.get(target, identity="disco")
        sig = (r.status_code, len(r.content))
        if r.status_code in INTERESTING and sig != nf_sig and r.status_code != nf.status_code:
            hits.append(DiscoveryHit("path", w, r.status_code, f"{len(r.content)}b"))
    return hits
