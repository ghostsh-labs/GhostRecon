import json

import httpx
import pytest

from harness import db
from harness.authflow import (analyze_tokens, decode_jwt, forge_jwt_none,
                              oauth_redirect_variants, tamper_claims)
from harness.client import GuardedClient
from harness.discovery import discover_content, discover_params
from harness.graphql import introspect
from harness.scope import Rule, Scope


@pytest.fixture
def scope():
    return Scope(name="t", in_scope=[Rule.parse("api.example.com"), Rule.parse("x.com")],
                 rate_limit_rps=100000, automation_allowed=True)


def _client(scope, tmp_path, app):
    return GuardedClient(scope, db.connect(tmp_path / "h.db"), transport=httpx.MockTransport(app))


# --- #4 discovery ----------------------------------------------------------
def test_discover_params_reflection(scope, tmp_path):
    def app(req):
        if "debug" in str(req.url):
            return httpx.Response(200, text="reflected cldd4291 here")
        return httpx.Response(200, text="base")
    client = _client(scope, tmp_path, app)
    hits = discover_params(client, "https://api.example.com/page")
    assert any(h.value == "debug" and "reflected" in h.note for h in hits)


def test_discover_content_finds_path(scope, tmp_path):
    def app(req: httpx.Request):
        if req.url.path == "/admin":
            return httpx.Response(403, text="forbidden")
        return httpx.Response(404, text="not found page padding")
    client = _client(scope, tmp_path, app)
    hits = discover_content(client, "https://api.example.com")
    assert any(h.value == "admin" and h.status == 403 for h in hits)


# --- #5 graphql ------------------------------------------------------------
def test_graphql_introspect_and_sensitive(scope, tmp_path):
    def app(req):
        return httpx.Response(200, json={"data": {"__schema": {
            "queryType": {"name": "Q"}, "mutationType": {"name": "M"},
            "types": [
                {"name": "Q", "fields": [{"name": "publicStats", "args": []},
                                         {"name": "userAccount", "args": [{"name": "id"}]}]},
                {"name": "M", "fields": [{"name": "deleteUser", "args": [{"name": "id"}]}]}]}}})
    client = _client(scope, tmp_path, app)
    s = introspect(client, "https://api.example.com/graphql")
    assert s.enabled and s.query_type == "Q"
    names = [n for n, _ in s.queries]
    assert "userAccount" in names
    assert "userAccount" in s.sensitive and "deleteUser" in s.sensitive


# --- #6 authflow -----------------------------------------------------------
def _tok(header, payload):
    import base64
    e = lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")
    return f"{e(header)}.{e(payload)}.sig"


def test_forge_jwt_none_and_tamper():
    t = _tok({"alg": "HS256", "typ": "JWT"}, {"sub": "1", "role": "user"})
    forged = forge_jwt_none(t, {"role": "admin"})
    h, p = decode_jwt(forged)
    assert h["alg"] == "none" and p["role"] == "admin" and forged.endswith(".")
    tampered = tamper_claims(t, {"role": "admin"})
    _, p2 = decode_jwt(tampered)
    assert p2["role"] == "admin" and tampered.endswith(".sig")   # original sig kept


def test_oauth_redirect_variants():
    url = "https://sso.example.com/authorize?client_id=x&redirect_uri=https://app.example.com/cb"
    variants = dict(oauth_redirect_variants(url))
    assert "full-replace" in variants and "attacker.example" in variants["full-replace"]
    assert "at-trick" in variants


def test_analyze_tokens_weak():
    assert analyze_tokens(["100001", "100002", "100003"])   # short, numeric, sequential
    assert not analyze_tokens(["a9F3kL2mQ8xZ1pR7vB4nC6wE0tY5uH2"])  # long random-ish
