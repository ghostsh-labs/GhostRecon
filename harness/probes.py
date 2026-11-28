"""Active injection probes - the "curl with weird params" angle.

For a URL with parameters, substitute each parameter with a small set of
NON-DESTRUCTIVE marker payloads and inspect the response for tells:
  - SQL errors            -> possible SQL injection (high value, in scope)
  - the SSTI eval result  -> {{7*7}} rendered as 49 means template injection
  - the raw marker echoed -> reflection (XSS / injection surface)
  - path-traversal tells   -> root:x: etc. in the body

Rules kept deliberately safe:
  - error-based only, NO time-based/sleep payloads (those risk looking like DoS),
  - one request per (param, payload), through GuardedClient (scope + rate limit),
  - everything is a LEAD to verify by hand, never a confirmed bug.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from . import checks
from .client import GuardedClient

MARKER = "cldq8137"   # unique, searchable; prefix for reflection payloads

# payload class -> (payload, what a hit looks like)
PAYLOADS = {
    "sqli": ["'", "\"", "')--", "%27", f"{MARKER}'\""],
    "ssti": ["{{7*7}}", "${7*7}", "#{7*7}"],
    "xss":  [f"{MARKER}<svg/onload=1>", f'"{MARKER}'],
    "traversal": ["../../../../etc/passwd", "....//....//etc/passwd"],
}
_TRAVERSAL_HIT = re.compile(r"root:.*:0:0:")
_PATH_ID = re.compile(r"^(0x[0-9a-fA-F]{6,}|\d{3,}|[0-9a-fA-F-]{16,})$")


@dataclass
class ProbeHit:
    param: str
    cls: str
    payload: str
    signal: str        # sql-error | ssti | reflection | traversal
    status: int
    evidence: str = ""


def _set_query(url: str, key: str, value: str) -> str:
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    pairs = [(k, value if k == key else v) for k, v in pairs]
    return urlunsplit(parts._replace(query=urlencode(pairs)))


def _analyze(url, resp, payload) -> list[str]:
    hits = []
    text = resp.text
    for s in checks.analyze_response(url, resp.status_code, dict(resp.headers),
                                     resp.content, sent_marker=MARKER):
        if s.name in ("sql-error",):
            hits.append("sql-error")
    if "{{7*7}}" == payload and "49" in text and "{{7*7}}" not in text:
        hits.append("ssti")
    if MARKER in text and payload.startswith(MARKER) and "<svg" in payload and "<svg" in text:
        hits.append("reflection")   # unencoded reflection of HTML -> XSS candidate
    if _TRAVERSAL_HIT.search(text):
        hits.append("traversal")
    return hits


def probe_query_params(client: GuardedClient, url: str) -> list[ProbeHit]:
    """Inject into each query parameter of the URL."""
    out: list[ProbeHit] = []
    keys = [k for k, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)]
    for key in keys:
        for cls, payloads in PAYLOADS.items():
            for p in payloads:
                target = _set_query(url, key, p)
                try:
                    r = client.get(target, identity="probe")
                except Exception:
                    continue
                for sig in _analyze(target, r, p):
                    out.append(ProbeHit(key, cls, p, sig, r.status_code,
                                        evidence=r.text[:120].replace("\n", " ")))
    return out


def probe_path_tail(client: GuardedClient, url: str) -> list[ProbeHit]:
    """Inject into the last id-looking path segment (e.g. /addresses/{hash})."""
    parts = urlsplit(url)
    segs = parts.path.split("/")
    if not segs or not _PATH_ID.match(segs[-1]):
        return []
    out: list[ProbeHit] = []
    for cls, payloads in PAYLOADS.items():
        for p in payloads:
            newpath = "/".join(segs[:-1] + [p])
            target = urlunsplit(parts._replace(path=newpath))
            try:
                r = client.get(target, identity="probe")
            except Exception:
                continue
            for sig in _analyze(target, r, p):
                out.append(ProbeHit(segs[-1], cls, p, sig, r.status_code,
                                    evidence=r.text[:120].replace("\n", " ")))
    return out
