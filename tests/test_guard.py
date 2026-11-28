import httpx
import pytest

from harness import db
from harness.client import GuardedClient
from harness.scope import Rule, Scope, ScopeError


@pytest.fixture
def scope():
    return Scope(
        name="t",
        in_scope=[Rule.parse(e) for e in ["example.com", "*.example.com", "api.example.org/v2"]],
        out_of_scope=[Rule.parse(e) for e in ["status.example.com", "www.example.com/careers"]],
        rate_limit_rps=1000,
        automation_allowed=True,
    )


@pytest.mark.parametrize("url", [
    "https://example.com/",
    "https://a.b.example.com/x",
    "https://api.example.org/v2",
    "https://api.example.org/v2/users/1",
    "https://www.example.com/careersx",
])
def test_in_scope(scope, url):
    scope.check(url)


@pytest.mark.parametrize("url", [
    "https://evil.com/",
    "https://example.com.evil.com/",
    "https://notexample.com/",
    "https://status.example.com/",
    "https://www.example.com/careers/jobs",
    "https://api.example.org/v1/users",
    "https://api.example.org/v20",
    "https://user:pw@example.com/",
    "https://example.com:8443/",
    "ftp://example.com/",
    "https://127.0.0.1/",
    "file:///etc/passwd",
])
def test_blocked(scope, url):
    with pytest.raises(ScopeError):
        scope.check(url)


def make_client(scope, tmp_path, handler):
    conn = db.connect(tmp_path / "h.db")
    return GuardedClient(scope, conn, transport=httpx.MockTransport(handler)), conn


def test_redirect_out_of_scope_is_blocked(scope, tmp_path):
    def handler(req):
        return httpx.Response(302, headers={"location": "https://evil.com/steal"})
    client, conn = make_client(scope, tmp_path, handler)
    with pytest.raises(ScopeError):
        client.get("https://example.com/")
    rows = conn.execute("SELECT url, blocked_reason FROM requests ORDER BY id").fetchall()
    assert rows[0]["url"] == "https://example.com/" and rows[0]["blocked_reason"] is None
    assert rows[1]["url"] == "https://evil.com/steal" and rows[1]["blocked_reason"]


def test_post_requires_approval(scope, tmp_path):
    sent = []
    client, _ = make_client(scope, tmp_path, lambda r: sent.append(r) or httpx.Response(200))
    with pytest.raises(ScopeError):
        client.request("POST", "https://example.com/api")
    assert not sent
    client.request("POST", "https://example.com/api", approved=True)
    assert len(sent) == 1


def test_upsert_asset_detects_change(tmp_path):
    conn = db.connect(tmp_path / "h.db")
    assert db.upsert_asset(conn, "t", "js", "https://example.com/app.js", "h1") == "new"
    assert db.upsert_asset(conn, "t", "js", "https://example.com/app.js", "h1") == "same"
    assert db.upsert_asset(conn, "t", "js", "https://example.com/app.js", "h2") == "changed"
