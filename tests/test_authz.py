import json

import httpx
import pytest

from harness import db
from harness.authz import ANON, AuthzDiffer, Identity, classify, digest, normalize
from harness.client import GuardedClient
from harness.importer import CapturedRequest, dedupe, templatize
from harness.scope import Rule, Scope


@pytest.fixture
def scope():
    return Scope(name="t", in_scope=[Rule.parse("api.example.com")],
                 rate_limit_rps=10000, automation_allowed=True)


def cap(method, url, body=None):
    return CapturedRequest(method=method, url=url, headers={}, body=body)


def test_templatize_and_dedupe():
    assert templatize("/v2/users/1001/profile") == "/v2/users/{id}/profile"
    assert templatize("/v2/orgs/9f8e7d6c5b4a3210/x") == "/v2/orgs/{id}/x"
    reqs = [cap("GET", "https://api.example.com/v2/users/1"),
            cap("GET", "https://api.example.com/v2/users/2"),
            cap("GET", "https://api.example.com/v2/users/3")]
    assert len(dedupe(reqs)) == 1   # same template collapses


def test_normalize_zeroes_volatile_fields():
    a = b'{"id":5,"owner":"alice","updated_at":"2026-01-01","nonce":"abc"}'
    b = b'{"id":5,"owner":"alice","updated_at":"2026-09-09","nonce":"zzz"}'
    assert digest(a) == digest(b)
    assert b'"alice"' in normalize(a).encode()


def test_classify_cross_account_leak():
    v, _ = classify("A", {"B": (200, "H"), "anon": (403, "x")}, 200, "H")
    assert v == "cross_account_leak"


def test_classify_properly_denied():
    v, _ = classify("A", {"B": (403, "x"), "anon": (401, "y")}, 200, "H")
    assert v == "properly_denied"


def test_classify_public():
    v, _ = classify("A", {"anon": (200, "H")}, 200, "H")
    assert v == "public_or_leak"


# --- end-to-end against a mock app with a deliberate IDOR -------------------

def idor_app(req: httpx.Request) -> httpx.Response:
    """GET /v2/users/{id} returns that user's record regardless of who asks
    (the bug). GET /v2/billing requires the right cookie (correct behavior)."""
    cookie = req.headers.get("cookie", "")
    if "/v2/users/" in req.url.path:
        return httpx.Response(200, json={"id": req.url.path.split("/")[-1], "ssn": "x"})
    if req.url.path == "/v2/billing":
        if cookie == "sess=alice":
            return httpx.Response(200, json={"card": "alice-card"})
        return httpx.Response(403, json={"error": "denied"})
    return httpx.Response(404)


def make_differ(scope, tmp_path, approve_writes=False):
    conn = db.connect(tmp_path / "h.db")
    client = GuardedClient(scope, conn, transport=httpx.MockTransport(idor_app))
    alice = Identity("alice", {"Cookie": "sess=alice"})
    bob = Identity("bob", {"Cookie": "sess=bob"})
    return AuthzDiffer(client, owner=alice, others=[bob, ANON],
                       approve_writes=approve_writes), conn


def test_detects_idor(scope, tmp_path):
    differ, _ = make_differ(scope, tmp_path)
    res = differ.run_one(cap("GET", "https://api.example.com/v2/users/42"))
    assert res.verdict == "public_or_leak"   # even anon gets alice's view
    assert res.interesting


def test_protected_endpoint_not_flagged(scope, tmp_path):
    differ, _ = make_differ(scope, tmp_path)
    res = differ.run_one(cap("GET", "https://api.example.com/v2/billing"))
    assert res.verdict == "properly_denied"
    assert not res.interesting


def test_writes_skipped_without_approval(scope, tmp_path):
    differ, conn = make_differ(scope, tmp_path, approve_writes=False)
    assert differ.run_one(cap("POST", "https://api.example.com/v2/users/42")) is None
    # nothing was actually sent
    n = conn.execute("SELECT COUNT(*) FROM requests").fetchone()[0]
    assert n == 0
