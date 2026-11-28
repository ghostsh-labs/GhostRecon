"""Passive response analysis.

Given a response the harness already fetched, surface signals worth a human
look: verbose errors, SQL-error fingerprints, leaked secrets, internal hosts,
CORS misconfig, version disclosure, and reflected input. No requests are made
here - this only reads responses - so it is always safe to run.

Every signal is a LEAD to verify, never a confirmed bug. Many programs treat
version banners / missing headers as out of scope, so those are tagged "info".
"""
from __future__ import annotations

import re
from dataclasses import dataclass

SEV_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


@dataclass
class Signal:
    name: str
    severity: str          # high | medium | low | info
    detail: str
    evidence: str = ""     # short snippet, truncated


# --- fingerprints ----------------------------------------------------------
_SQL_ERR = re.compile(
    r"(SQL syntax|SQLSTATE\[|ORA-\d{5}|You have an error in your SQL|"
    r"unterminated quoted string|PG::\w+Error|SQLite3::|mysqli?_|"
    r"Npgsql\.|System\.Data\.SqlClient|ODBC SQL Server Driver)", re.I)
_STACK = re.compile(
    r"(Traceback \(most recent call last\)|at [\w.$]+\([\w.]+\.java:\d+\)|"
    r"System\.\w*Exception:|goroutine \d+ \[|\.rb:\d+:in [`']|"
    r"\bat /\S+\.(js|ts):\d+:\d+|Fatal error:|Warning: \w+\(\) )")
_SECRET = re.compile(
    r"(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----|"
    r"ghp_[0-9A-Za-z]{30,}|xox[baprs]-[0-9A-Za-z-]{10,}|"
    r"AIza[0-9A-Za-z_\-]{30,}|sk_live_[0-9A-Za-z]{20,})")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")
_INTERNAL = re.compile(
    r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|"
    r"172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|127\.0\.0\.1)\b|"
    r"\b[\w.-]+\.(internal|local|svc\.cluster\.local)\b")
_DISCLOSURE_HEADERS = ("server", "x-powered-by", "x-aspnet-version",
                       "x-aspnetmvc-version", "x-generator", "x-debug", "x-runtime")


def _snip(text: str, m: re.Match, span: int = 60) -> str:
    s = max(0, m.start() - 15)
    return text[s:m.end() + span].replace("\n", " ")[:120]


def analyze_response(url: str, status: int, headers: dict, body: bytes,
                     sent_marker: str | None = None) -> list[Signal]:
    out: list[Signal] = []
    text = body.decode("utf-8", "replace")
    h = {k.lower(): v for k, v in headers.items()}

    if (m := _SQL_ERR.search(text)):
        out.append(Signal("sql-error", "high",
                          "SQL error string in response - possible SQL injection point",
                          _snip(text, m)))
    if (m := _STACK.search(text)):
        out.append(Signal("stack-trace", "medium",
                          "Stack trace / verbose error leaked", _snip(text, m)))
    if (m := _SECRET.search(text)):
        out.append(Signal("secret", "high", "Secret-like token in response body",
                          m.group(0)[:12] + "...(redacted)"))
    for m in _JWT.finditer(text):
        out.append(Signal("jwt", "low", "JWT present in response (inspect alg/claims)",
                          m.group(0)[:16] + "..."))
        break
    if (m := _INTERNAL.search(text)):
        out.append(Signal("internal-host", "low",
                          "Internal IP/hostname disclosed", _snip(text, m)))

    # CORS. Note: ACAO '*' + credentials:true is INVALID - browsers reject it, so
    # it is NOT exploitable. Only a *reflected arbitrary origin* + credentials is.
    # Passive analysis can't confirm reflection, so a specific origin is flagged
    # as "verify" (medium); the wildcard+creds case is informational.
    acao = h.get("access-control-allow-origin")
    acac = h.get("access-control-allow-credentials", "").lower() == "true"
    if acao == "*" and acac:
        out.append(Signal("cors", "low",
                          "ACAO '*' with credentials=true - invalid combo, browsers reject it "
                          "(not exploitable; often out of scope)",
                          "Access-Control-Allow-Origin: *"))
    elif acao and acao not in ("*", "null") and acac:
        out.append(Signal("cors", "medium",
                          f"ACAO is a specific origin with credentials=true: {acao} - "
                          "send an attacker Origin to check if it's reflected (then it's high)",
                          f"Access-Control-Allow-Origin: {acao}"))

    # reflected input (XSS/SSRF/injection surface)
    if sent_marker and sent_marker in text:
        out.append(Signal("reflection", "low",
                          f"Sent marker reflected in response (check for XSS/injection): {sent_marker}",
                          _snip(text, re.search(re.escape(sent_marker), text))))

    # version disclosure (info-level; often out of scope)
    for hk in _DISCLOSURE_HEADERS:
        if hk in h and h[hk]:
            out.append(Signal("version-disclosure", "info",
                              f"{hk}: {h[hk]}", f"{hk}: {h[hk]}"[:80]))
    return out


def rank(signals: list[Signal]) -> list[Signal]:
    return sorted(signals, key=lambda s: SEV_ORDER.get(s.severity, 9))
