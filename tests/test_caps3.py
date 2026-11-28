import json

import httpx
import pytest

from harness import oob, pocs, subdomains
from harness.scope import Rule, Scope
from harness.web3 import slither


# --- subdomains (crt.sh) ---------------------------------------------------
def test_from_crtsh_parses_and_scopes(monkeypatch):
    rows = [{"name_value": "api.wolt.com\n*.wolt.com"}, {"common_name": "shop.wolt.com"},
            {"name_value": "evil.com"}]

    real = httpx.Client
    def fake_client(*a, **k):
        return real(transport=httpx.MockTransport(
            lambda req: httpx.Response(200, json=rows)))
    monkeypatch.setattr(httpx, "Client", fake_client)
    found = subdomains.from_crtsh("wolt.com")
    assert "api.wolt.com" in found and "shop.wolt.com" in found and "evil.com" not in found

    scope = Scope(name="t", in_scope=[Rule.parse("*.wolt.com")], automation_allowed=True)
    scoped = subdomains.in_scope(found, scope)
    assert "api.wolt.com" in scoped


# --- PoC scaffolds ---------------------------------------------------------
def test_poc_scaffolds():
    assert "Authorization: Bearer" in pocs.scaffold("idor", base="https://x", path="v1/orders/7")
    assert "forge test" in pocs.scaffold("foundry", contract="Vault")
    assert "<form" in pocs.scaffold("csrf")
    with pytest.raises(ValueError):
        pocs.scaffold("nope")


# --- OOB payloads ----------------------------------------------------------
def test_oob_payload_and_resolve():
    s = oob.OOBSession("abcd.oast.site")
    p = s.payload("ssrf", context="restaurant-api url param")
    assert p["payload"].startswith("http://") and p["host"].endswith(".abcd.oast.site")
    # a collaborator hit for that token resolves back to its context
    hit = s.resolve(p["host"])
    assert hit and hit["context"] == "restaurant-api url param" and hit["confirmed"]
    assert s.resolve("unrelated.oast.site") is None


def test_oob_xxe_and_unknown():
    s = oob.OOBSession("c.oast.site")
    assert "<!ENTITY" in s.payload("xxe", "body")["payload"]
    with pytest.raises(ValueError):
        s.payload("nope", "x")


# --- slither (mocked subprocess) ------------------------------------------
def test_slither_parse(monkeypatch, tmp_path):
    out = json.dumps({"success": True, "results": {"detectors": [
        {"check": "reentrancy-eth", "impact": "High", "confidence": "Medium",
         "description": "Reentrancy in withdraw()"},
        {"check": "naming", "impact": "Informational", "confidence": "High",
         "description": "noise"}]}})

    class P:
        stdout = out
    monkeypatch.setattr(slither.subprocess, "run", lambda *a, **k: P())
    hits = slither.analyze(str(tmp_path))
    assert len(hits) == 1 and hits[0].check == "reentrancy-eth" and hits[0].impact == "High"


def test_slither_have_is_bool():
    assert isinstance(slither.have_slither(), bool)
