"""Probe-variant generator: from one captured request, derive the "angles".

Given a request the app really made, produce labelled variants that probe
authorization from different directions. Each variant is still sent through
GuardedClient, so scope and rate limits always apply. Variants are LEADS to
test, never auto-submitted.

Angles:
  - param-expand   : force include*/expand/with* query params to true, so the
                     server returns sub-resources the parent object's check may
                     not re-authorize (e.g. includeWorkspaces=true).
  - surface-swap   : swap API version / prefix segments (/v1/<->/v2/,
                     /rest/<->/api/) to find an endpoint variant that forgot the
                     authz check the canonical one has.
  - id-swap        : substitute another account's object id into this request
                     (classic BOLA) using an id map you supply.
"""
from __future__ import annotations

import re
from dataclasses import replace
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .importer import CapturedRequest

# Query-param names that typically expand the response to include sub-resources.
_EXPAND_KEYS = re.compile(r"(?i)^(include|with|expand|embed|show|full|all)[_a-z]*$")

# Surface swaps: (pattern, replacement) applied both directions.
_SURFACE_SWAPS = [
    (r"/v1/", "/v2/"), (r"/v2/", "/v1/"),
    (r"/v2/", "/v3/"), (r"/v3/", "/v2/"),
    (r"/rest/", "/api/"), (r"/api/", "/rest/"),
]


def _with_url(req: CapturedRequest, url: str) -> CapturedRequest:
    return replace(req, url=url)


def param_expand(req: CapturedRequest) -> list[tuple[str, CapturedRequest]]:
    parts = urlsplit(req.url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    if not pairs:
        return []
    out = []
    # Force every expand-ish param to true at once (max sub-resource pull).
    changed = [(k, "true" if _EXPAND_KEYS.match(k) else v) for k, v in pairs]
    if changed != pairs:
        url = urlunsplit(parts._replace(query=urlencode(changed)))
        out.append(("param-expand:all-true", _with_url(req, url)))
    return out


def surface_swap(req: CapturedRequest) -> list[tuple[str, CapturedRequest]]:
    parts = urlsplit(req.url)
    seen = set()
    out = []
    for pat, repl in _SURFACE_SWAPS:
        if re.search(pat, parts.path):
            newpath = re.sub(pat, repl, parts.path, count=1)
            url = urlunsplit(parts._replace(path=newpath))
            if url not in seen and url != req.url:
                seen.add(url)
                out.append((f"surface-swap:{pat.strip('/')}->{repl.strip('/')}", _with_url(req, url)))
    return out


def id_swap(req: CapturedRequest, id_map: dict[str, str]) -> list[tuple[str, CapturedRequest]]:
    """Replace occurrences of each `old` id with `new` in the URL (and body).
    Use to put account A's object id into account B's authenticated request."""
    out = []
    for old, new in id_map.items():
        if old and old in req.url:
            v = replace(req, url=req.url.replace(old, new))
            out.append((f"id-swap:{old[:8]}->{new[:8]}", v))
        elif old and req.body and old in req.body:
            v = replace(req, body=req.body.replace(old, new))
            out.append((f"id-swap-body:{old[:8]}->{new[:8]}", v))
    return out


def gen_variants(req: CapturedRequest, id_map: dict[str, str] | None = None
                 ) -> list[tuple[str, CapturedRequest]]:
    """All variants for one request. Deduped by resulting URL+body."""
    variants = param_expand(req) + surface_swap(req)
    if id_map:
        variants += id_swap(req, id_map)
    seen, out = set(), []
    for label, v in variants:
        key = (v.method, v.url, v.body)
        if key not in seen:
            seen.add(key)
            out.append((label, v))
    return out
