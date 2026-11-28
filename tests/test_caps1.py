import json

import httpx
import pytest

from harness import db
from harness.client import GuardedClient
from harness.massassign import probe_mass_assignment
from harness.scope import Rule, Scope
from harness.sessions import session_headers, sessions_to_identities
from harness.sourcemaps import candidate_map_urls, discover, mine_sourcemap


# --- #1 sessions -----------------------------------------------------------
def _har(tmp_path, name, cookie):
    p = tmp_path / name
    p.write_text(json.dumps({"log": {"entries": [
        {"request": {"method": "GET", "url": "https://api.example.com/me",
                     "headers": [{"name": "Cookie", "value": cookie},
                                 {"name": "Accept", "value": "*/*"}]}}]}}), encoding="utf-8")
    return str(p)


def test_session_headers_and_identities(tmp_path):
    a = _har(tmp_path, "a.har", "sess=AAA")
    b = _har(tmp_path, "b.har", "sess=BBB")
    assert session_headers(a) == {"Cookie": "sess=AAA"}
    cfg = sessions_to_identities(a, {"B": b}, owner_markers=["user-1"])
    assert cfg["owner"]["headers"]["Cookie"] == "sess=AAA"
    assert cfg["others"][0]["label"] == "B"
    assert cfg["others"][0]["headers"]["Cookie"] == "sess=BBB"
    assert cfg["owner_markers"] == ["user-1"] and cfg["include_anon"] is True


def test_session_headers_empty_raises(tmp_path):
    empty = tmp_path / "e.har"
    empty.write_text('{"log":{"entries":[]}}', encoding="utf-8")
    with pytest.raises(ValueError):
        sessions_to_identities(str(empty), {})


# --- #2 sourcemaps ---------------------------------------------------------
def test_candidate_map_urls():
    body = "var x=1;\n//# sourceMappingURL=app.js.map"
    urls = candidate_map_urls("https://x.com/static/app.js", body)
    assert "https://x.com/static/app.js.map" in urls


def test_mine_sourcemap_extracts_endpoints_and_secrets():
    smap = json.dumps({
        "sources": ["src/api.ts", "src/secret.ts"],
        "sourcesContent": [
            'export const base = "/api/v2/users"; fetch("/api/v2/orders/"+id);',
            'const KEY="AKIAIOSFODNN7EXAMPLE";']})
    mined = mine_sourcemap(smap)
    assert any("/api/v2/users" in e for e in mined["endpoints"])
    assert mined["secrets"]          # AWS key detected
    assert "src/api.ts" in mined["sources"]


def test_discover_sourcemap(tmp_path):
    scope = Scope(name="t", in_scope=[Rule.parse("x.com")], rate_limit_rps=100000,
                  automation_allowed=True)

    def app(req):
        if req.url.path.endswith(".js.map"):
            return httpx.Response(200, text=json.dumps({
                "sources": ["a.ts"], "sourcesContent": ['fetch("/api/secret/data")']}))
        if req.url.path.endswith(".js"):
            return httpx.Response(200, text="//# sourceMappingURL=app.js.map")
        return httpx.Response(404)

    conn = db.connect(tmp_path / "h.db")
    client = GuardedClient(scope, conn, transport=httpx.MockTransport(app))
    res = discover(client, "https://x.com/app.js")
    assert res.available and any("/api/secret" in e for e in res.endpoints)


# --- #3 mass assignment ----------------------------------------------------
def test_mass_assignment_detects_reflected_field(tmp_path):
    scope = Scope(name="t", in_scope=[Rule.parse("api.example.com")],
                  rate_limit_rps=100000, automation_allowed=True)

    def app(req: httpx.Request):
        body = json.loads(req.content or b"{}")
        # vulnerable: server echoes back whatever it stored, incl. isAdmin
        return httpx.Response(200, json={"id": 1, **body})

    conn = db.connect(tmp_path / "h.db")
    client = GuardedClient(scope, conn, transport=httpx.MockTransport(app))
    hits = probe_mass_assignment(client, "PUT", "https://api.example.com/users/1",
                                 {"name": "me"}, approved=True)
    fields = {h.field for h in hits}
    assert "isAdmin" in fields and all(h.reflected for h in hits)


def test_mass_assignment_needs_write_approval(tmp_path):
    scope = Scope(name="t", in_scope=[Rule.parse("api.example.com")],
                  rate_limit_rps=100000, automation_allowed=True)
    conn = db.connect(tmp_path / "h.db")
    client = GuardedClient(scope, conn, transport=httpx.MockTransport(
        lambda r: httpx.Response(200, json={})))
    from harness.scope import ScopeError
    with pytest.raises(ScopeError):     # PUT without approved -> blocked
        probe_mass_assignment(client, "PUT", "https://api.example.com/users/1",
                              {"name": "me"}, approved=False)
