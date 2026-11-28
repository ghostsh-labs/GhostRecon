"""Passive subdomain discovery via Certificate Transparency (crt.sh).

Queries crt.sh (NOT the target) for certs issued to *.domain, extracts hostnames,
and filters to what's in scope. For a wildcard program like *.wolt.com this turns
up live in-scope subdomains to test. Optional liveness check goes through the
guarded client (scope-enforced).
"""
from __future__ import annotations

import json

import httpx


def from_crtsh(domain: str, timeout: float = 30.0) -> set[str]:
    """Certificate-transparency subdomains for `domain`. Passive (hits crt.sh)."""
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    out: set[str] = set()
    try:
        with httpx.Client(timeout=timeout, headers={"User-Agent": "ct-lookup"}) as c:
            r = c.get(url)
            r.raise_for_status()
            rows = r.json() if r.text.strip().startswith("[") else json.loads("[" + r.text.replace("}\n{", "},{") + "]")
    except Exception:
        return out
    for row in rows:
        for field in ("name_value", "common_name"):
            val = row.get(field, "")
            for name in val.split("\n"):
                name = name.strip().lstrip("*.").lower()
                if name.endswith(domain) and "@" not in name:
                    out.add(name)
    return out


def in_scope(hosts, scope) -> list[str]:
    """Keep only hosts the scope guard allows (as https root)."""
    return sorted(h for h in hosts if scope.allows(f"https://{h}/"))


def liveness(client, hosts) -> list[tuple[str, int]]:
    """HEAD/GET each host through the guarded client; return (host, status)."""
    out = []
    for h in hosts:
        try:
            r = client.get(f"https://{h}/", identity="subdisco")
            out.append((h, r.status_code))
        except Exception:
            continue
    return out
