"""Playwright capture: you log in, the harness grabs the data.

Flow (you run `pw capture` in YOUR terminal so the login is interactive):
  1. A headed Chromium opens at the start URL.
  2. You sign in and click around (you handle OTP/CAPTCHA/terms - I never do).
  3. You press Enter in the terminal; it snapshots the authenticated session
     (storage_state, cookies included) + a HAR, and harvests endpoints.
  4. The saved session bridges straight into the authz differ via
     `build_identities_from_states` - no manual cookie copying.

Capture is HEADED (you need to see the login). Automated replay/testing after
that is headless. The browser only ever reuses a session YOU established.
"""
from __future__ import annotations

import json
from pathlib import Path

from . import db
from .importer import parse_har


def have_playwright() -> bool:
    try:
        import playwright  # noqa: F401
        return True
    except ImportError:
        return False


def capture(start_url: str, state_out: str, har_out: str | None = None,
            headed: bool = True, program: str | None = None,
            db_path: str | None = None, prompt: bool = True) -> dict:
    """Open a browser, let the user log in + browse, then snapshot the session."""
    from playwright.sync_api import sync_playwright
    har_out = har_out or state_out.replace("_state.json", ".har")
    Path(state_out).parent.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=not headed)
        ctx = browser.new_context(record_har_path=har_out)
        page = ctx.new_page()
        page.goto(start_url, wait_until="domcontentloaded")
        if prompt:
            input("\n  >>> Log in and browse the app in the window. "
                  "Press Enter here when done to capture... ")
        ctx.storage_state(path=state_out)
        ctx.close()        # flushes the HAR to disk
        browser.close()
    summary = {"state": state_out, "har": har_out, "endpoints": 0}
    if program and db_path:
        summary["endpoints"] = harvest_har(har_out, program, db_path)
    return summary


def harvest_har(har_path: str, program: str, db_path: str) -> int:
    conn = db.connect(db_path)
    n = 0
    seen = set()
    for req in parse_har(har_path):
        key = f"{req.method} {req.url.split('?')[0]}"
        if key in seen:
            continue
        seen.add(key)
        db.upsert_asset(conn, program, "endpoint", key)
        n += 1
    return n


def _cookies(state_path: str) -> list[dict]:
    data = json.loads(Path(state_path).read_text(encoding="utf-8"))
    return data.get("cookies", [])


def storage_state_to_cookie_header(state_path: str, domain: str) -> str:
    """Build a Cookie header from the stored cookies that apply to `domain`."""
    parts = []
    for c in _cookies(state_path):
        cd = c.get("domain", "").lstrip(".")
        if cd and (domain == cd or domain.endswith("." + cd) or cd.endswith("." + domain) or cd == domain):
            parts.append(f"{c['name']}={c['value']}")
    return "; ".join(parts)


def build_identities_from_states(owner_state: str, others: dict[str, str],
                                 domain: str, owner_markers=None) -> dict:
    """owner_state + {label: state_path} -> identities config for the authz differ."""
    owner_cookie = storage_state_to_cookie_header(owner_state, domain)
    if not owner_cookie:
        raise ValueError(f"no cookies for {domain} in {owner_state} - did login succeed?")
    cfg = {
        "owner": {"label": "owner", "headers": {"Cookie": owner_cookie}},
        "others": [{"label": lbl, "headers": {"Cookie": storage_state_to_cookie_header(p, domain)}}
                   for lbl, p in others.items()],
        "include_anon": True,
    }
    if owner_markers:
        cfg["owner_markers"] = list(owner_markers)
    return cfg
