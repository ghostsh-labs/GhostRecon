"""Integration test: one autonomous cycle against a mock app with a planted
IDOR, driving monitor -> authz(+variants+markers) -> hypotheses -> digest.
We monkeypatch GuardedClient inside the autocycle to use a MockTransport.
"""
import httpx
import pytest

from harness import db, autocycle
from harness.client import GuardedClient
from harness.scope import Scope


def make_app():
    def handler(req: httpx.Request):
        p = req.url.path
        if p.endswith(".js"):
            return httpx.Response(200, headers={"content-type": "application/javascript"},
                                  content=b'fetch("/api/v2/orders/OWNER-123");')
        # IDOR: /api/v2/orders/{id} returns the owner's data to ANY identity
        if p.startswith("/api/v2/orders/"):
            return httpx.Response(200, json={"owner": "OWNER-123", "total": 99})
        return httpx.Response(404)
    return handler


@pytest.fixture
def setup(tmp_path, monkeypatch):
    # program file
    prog = tmp_path / "demo.yaml"
    prog.write_text(
        "name: demo\nin_scope:\n  - api.example.com\n  - app.example.com\n"
        "allowed_ports: [443]\nrate_limit_rps: 10000\nautomation_allowed: true\n",
        encoding="utf-8")
    # watchlist with one JS file
    data = tmp_path / "data"
    data.mkdir()
    (data / "demo_watch.txt").write_text("https://app.example.com/app.js\n", encoding="utf-8")
    # identities file (tmp_path is data.parent)
    (tmp_path / "identities.demo.yaml").write_text(
        "owner:\n  label: A\n  headers: {Cookie: 'sess=A'}\n"
        "others:\n  - label: B\n    headers: {Cookie: 'sess=B'}\n"
        "include_anon: true\n"
        "owner_markers:\n  - 'OWNER-123'\n", encoding="utf-8")

    transport = httpx.MockTransport(make_app())
    orig = GuardedClient.__init__

    def patched(self, scope, conn, transport=None, **kw):
        orig(self, scope, conn, transport=transport or httpx.MockTransport(make_app()), **kw)
    monkeypatch.setattr(GuardedClient, "__init__", patched)
    return str(prog), str(data), tmp_path


def test_full_cycle(setup):
    prog, data_dir, tmp = setup
    conn = db.connect(tmp / "h.db")
    s = autocycle.run_cycle(conn, prog, data_dir=data_dir)
    # monitor harvested the endpoint from the JS
    assert s["new_endpoints"] >= 1
    # authz flagged the IDOR (anon/B got OWNER-123's data)
    assert s["flagged"] >= 1
    # it shows up as a hypothesis and in the digest
    hyps = conn.execute("SELECT title FROM hypotheses WHERE source='authz-auto'").fetchall()
    assert any("orders" in h["title"] for h in hyps)
    assert "demo" in autocycle.format_summary(s)


def test_cycle_respects_automation_flag(tmp_path, monkeypatch):
    prog = tmp_path / "off.yaml"
    prog.write_text("name: off\nin_scope:\n  - api.example.com\nautomation_allowed: false\n",
                    encoding="utf-8")
    conn = db.connect(tmp_path / "h.db")
    s = autocycle.run_cycle(conn, str(prog), data_dir=str(tmp_path / "data"))
    assert any("automation_allowed is false" in x for x in s["skipped"])
    assert s["flagged"] == 0
