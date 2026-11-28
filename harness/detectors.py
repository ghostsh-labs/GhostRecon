"""Focused, safe detectors the agent (or you) can call on demand.

Each returns structured leads, never a confirmed bug. All HTTP goes through
GuardedClient (scope + rate limit). None are destructive.
"""
from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .client import GuardedClient

# --- JWT analysis (passive, no request) ------------------------------------
_JWT = re.compile(r"eyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]*")


def _b64(seg: str) -> dict | None:
    try:
        pad = seg + "=" * (-len(seg) % 4)
        return json.loads(base64.urlsafe_b64decode(pad))
    except Exception:
        return None


def analyze_jwt(token: str) -> list[str]:
    """Flag classic JWT weaknesses from the header/payload. 'alg:none' and an
    empty signature are the high-value ones (signature-bypass)."""
    parts = token.split(".")
    if len(parts) < 2:
        return []
    header, payload = _b64(parts[0]), _b64(parts[1])
    sig = parts[2] if len(parts) > 2 else ""
    out = []
    if header:
        alg = str(header.get("alg", "")).lower()
        if alg == "none":
            out.append("high: alg=none (signature not verified - try forging claims)")
        elif alg.startswith("hs"):
            out.append(f"info: HMAC alg {alg} (test weak/guessable secret, and alg-confusion to RS)")
        if "kid" in header:
            out.append(f"low: 'kid' header present ({header['kid']!r}) - test kid injection/path traversal")
    if not sig:
        out.append("high: empty signature segment")
    if payload and "exp" not in payload:
        out.append("low: no 'exp' claim (token may not expire)")
    return out


def find_and_analyze_jwts(text: str) -> list[tuple[str, list[str]]]:
    out = []
    for m in set(_JWT.findall(text)):
        issues = analyze_jwt(m)
        if issues:
            out.append((m[:20] + "...", issues))
    return out


# --- Active CORS test ------------------------------------------------------
@dataclass
class CorsResult:
    url: str
    origin_sent: str
    acao: str | None
    credentials: bool
    reflected: bool
    verdict: str


def cors_check(client: GuardedClient, url: str,
               attacker_origin: str = "https://attacker.example") -> CorsResult:
    """Send an attacker Origin and see if it is reflected with credentials.
    Reflection + credentials = the exploitable case (not ACAO '*' + creds)."""
    r = client.get(url, identity="cors", headers={"Origin": attacker_origin})
    h = {k.lower(): v for k, v in r.headers.items()}
    acao = h.get("access-control-allow-origin")
    creds = h.get("access-control-allow-credentials", "").lower() == "true"
    reflected = acao == attacker_origin
    if reflected and creds:
        verdict = "high: arbitrary Origin reflected WITH credentials (cross-origin read)"
    elif reflected:
        verdict = "medium: arbitrary Origin reflected (no credentials - lower impact)"
    elif acao == "*" and creds:
        verdict = "low: ACAO '*' + credentials (invalid combo, browsers reject - not exploitable)"
    else:
        verdict = "none: Origin not reflected"
    return CorsResult(url, attacker_origin, acao, creds, reflected, verdict)


# --- Open redirect (active) ------------------------------------------------
_REDIR_PARAMS = re.compile(r"(?i)(return|redirect|next|url|dest|continue|target|goto|r|u)([_a-z]*)?$")
_CANARY = "https://redir-canary.example/pwn"


def open_redirect_check(client: GuardedClient, url: str) -> list[str]:
    """Inject a canary URL into redirect-ish params; flag if the response
    redirects (3xx Location) to the canary host. Program impact rules still apply."""
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    hits = []
    for key, _ in pairs:
        if not _REDIR_PARAMS.match(key):
            continue
        mutated = [(k, _CANARY if k == key else v) for k, v in pairs]
        target = urlunsplit(parts._replace(query=urlencode(mutated)))
        # follow=False so a redirect to the (out-of-scope) canary is observed,
        # not chased (which the scope guard would refuse).
        r = client.request("GET", target, identity="redir", follow=False)
        loc = r.headers.get("location", "")
        if "redir-canary.example" in loc:
            hits.append(f"{key}: redirects to canary ({r.status_code} Location: {loc[:80]})")
    return hits
