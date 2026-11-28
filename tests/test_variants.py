import httpx
import pytest

from harness import db
from harness.authz import ANON, AuthzDiffer, Identity, find_markers
from harness.client import GuardedClient
from harness.importer import CapturedRequest
from harness.scope import Rule, Scope
from harness.variants import gen_variants, id_swap, param_expand, surface_swap


def cap(url, method="GET", body=None):
    return CapturedRequest(method=method, url=url, headers={}, body=body)


def test_param_expand_forces_include_params_true():
    req = cap("https://grok.com/rest/app-chat/conversations_v2/abc?includeWorkspaces=false&foo=1")
    out = param_expand(req)
    assert len(out) == 1
    label, v = out[0]
    assert "includeWorkspaces=true" in v.url
    assert "foo=1" in v.url               # untouched


def test_surface_swap_versions_and_prefixes():
    labels = {l for l, _ in surface_swap(cap("https://grok.com/rest/app-deployer/v1/projects"))}
    urls = {v.url for _, v in surface_swap(cap("https://grok.com/rest/app-deployer/v1/projects"))}
    assert any("/v2/" in u for u in urls)
    assert any("/api/" in u for u in urls)


def test_id_swap_url_and_body():
    req = cap("https://grok.com/rest/x/AAAAAAAA-1111", body='{"ref":"AAAAAAAA-1111"}')
    out = dict(id_swap(req, {"AAAAAAAA-1111": "BBBBBBBB-2222"}))
    # URL match takes precedence; produces the swapped URL
    v = list(out.values())[0]
    assert "BBBBBBBB-2222" in v.url


def test_gen_variants_dedupes():
    req = cap("https://grok.com/rest/app-deployer/v1/projects?includeAll=false")
    vs = gen_variants(req, id_map={"zzz": "yyy"})  # id not present -> no id variant
    keys = [(v.method, v.url, v.body) for _, v in vs]
    assert len(keys) == len(set(keys))
    assert any("includeAll=true" in v.url for _, v in vs)


# --- semantic leak detection ------------------------------------------------

def test_find_markers():
    body = b'{"owner":"user-43b99931","title":"hi"}'
    assert find_markers(body, ["user-43b99931", "nope"]) == ["user-43b99931"]
    assert find_markers(body, ["ab"]) == []   # too short, ignored


def test_differ_flags_semantic_leak_when_bodies_differ():
    # B's response is NOT byte-identical to A's, but contains A's user id.
    scope = Scope(name="t", in_scope=[Rule.parse("grok.com")], rate_limit_rps=10000,
                  automation_allowed=True)

    def handler(req):
        # Both identities get 200 but different bodies; B's still leaks A's id.
        if req.headers.get("cookie") == "sess=A":
            return httpx.Response(200, json={"owner": "user-A-43b99931", "msg": "A secret"})
        return httpx.Response(200, json={"owner": "user-A-43b99931", "msg": "different shape"})

    conn = db.connect("tests/_tmp_leak.db" if False else ":memory:")
    conn = db.connect(__import__("tempfile").mktemp(suffix=".db"))
    client = GuardedClient(scope, conn, transport=httpx.MockTransport(handler))
    differ = AuthzDiffer(client, owner=Identity("A", {"Cookie": "sess=A"}),
                         others=[Identity("B", {"Cookie": "sess=B"})],
                         owner_markers=["user-A-43b99931"])
    res = differ.run_one(cap("https://grok.com/rest/app-chat/conversations_v2/x"))
    assert res.verdict == "cross_account_leak"
    assert "user-A-43b99931" in res.note
