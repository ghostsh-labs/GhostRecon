import httpx
import pytest

from harness import db
from harness.client import GuardedClient
from harness.probes import MARKER, probe_path_tail, probe_query_params
from harness.scope import Rule, Scope


@pytest.fixture
def client(tmp_path):
    scope = Scope(name="t", in_scope=[Rule.parse("api.example.com")],
                  rate_limit_rps=100000, automation_allowed=True)

    def app(req: httpx.Request):
        vals = "".join(req.url.params.values())   # decoded param values
        path = req.url.path                         # decoded path
        # SQLi: a single quote in any query value triggers a SQL error
        if "'" in vals:
            return httpx.Response(500, text="You have an error in your SQL syntax near ''")
        # SSTI: {{7*7}} in a path segment renders to 49
        if "{{7*7}}" in path:
            return httpx.Response(200, text="result: 49")
        # reflection: marker echoed unencoded into HTML
        if MARKER in vals:
            return httpx.Response(200, text=f"<p>{vals}</p>")
        return httpx.Response(200, text="{}")

    conn = db.connect(tmp_path / "h.db")
    return GuardedClient(scope, conn, transport=httpx.MockTransport(app))


def test_sqli_detected_in_query(client):
    hits = probe_query_params(client, "https://api.example.com/api?id=1")
    assert any(h.signal == "sql-error" for h in hits)


def test_reflection_detected(client):
    hits = probe_query_params(client, "https://api.example.com/search?q=x")
    assert any(h.signal == "reflection" for h in hits)


def test_ssti_detected_in_path(client):
    hits = probe_path_tail(client, "https://api.example.com/calc/123")
    assert any(h.signal == "ssti" for h in hits)


def test_no_params_no_hits(client):
    assert probe_query_params(client, "https://api.example.com/static") == []
