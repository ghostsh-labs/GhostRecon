"""Wave 2A tests: frontier active exposure paths, OIDC/JWKS/Agent-Card hygiene,
JS external cloud/BaaS/WS/internal extraction, root metadata & TLS posture, and
JS-lead-driven passive multi-cloud recon."""

import base64
import hashlib
import json
from urllib.parse import parse_qs, urlsplit

import pytest

import ghostrecon
from harness import followup, secrets, vulns
from harness.collectors import active_probe, cloud_passive, kali_runner
from harness.recon import Network
from harness.scope import Scope, ip
from harness.state import Investigation, lock
from harness.sweep_store import SweepStore

# Valid throwaway P-256 self-signed DER certificate for TLS observation unit tests.
SAMPLE_DER = base64.b64decode(
    "MIIBijCCATGgAwIBAgIURXqbWZNPtGNcBoXUJ07x9h0y8/QwCgYIKoZIzj0EAwIwGzEZMBcGA1UEAwwQd3d3LmV4YW1wbGUudGVzdDAeFw0y"
    "NjEyMDMxMDE1MDdaFw0zNjExMzAxMDE1MDdaMBsxGTAXBgNVBAMMEHd3dy5leGFtcGxlLnRlc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNC"
    "AATaDtB0ZrvS0uKUKCKE8FWRneSv09BfgT3GPuuhgA0oKAsFrRkUUnwuCcHd0pTjUaewhqXMqjyUIiNicvd6VxnAo1MwUTAdBgNVHQ4EFgQU"
    "2trDRwwpITHkSsz0Ys3lUoTDISAwHwYDVR0jBBgwFoAU2trDRwwpITHkSsz0Ys3lUoTDISAwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQD"
    "AgNHADBEAiBQaJT7legPc/MsQfpHYx4KUB/rLvsFxSSR3ZqCkMIXbgIgPLCoj4894gf7I1AZRyQJ7EGbkMkRgLhULxQrV34oZXo="
)


@pytest.fixture
def case(tmp_path, monkeypatch):
    (tmp_path / "scope.json").write_text(json.dumps({
        "investigation": "wave2a",
        "allow": ["example.test", "*.example.test"],
        "exclude": ["excluded.example.test"],
    }))
    monkeypatch.setattr(ghostrecon, "rate_limit", lambda *args, **kwargs: lambda: None)
    monkeypatch.setattr(kali_runner, "locate", lambda name: None)
    return tmp_path


def run(case, *args):
    return ghostrecon.main(["--state-dir", str(case), *args])


def output(capsys):
    return json.loads(capsys.readouterr().out)


def record(case, source, seed, facts, *, kind="domain", mode="active", confidence="confirmed"):
    with lock(case):
        db = Investigation(case)
        edge = ghostrecon.pivot(db, kind, seed, source, mode)
        uid = db.record("artifacts", {
            "pivot": edge,
            "source_platform": "fixture",
            "confidence": confidence,
            "sha256_of_evidence": hashlib.sha256(json.dumps([source, seed, facts]).encode()).hexdigest(),
            "facts": facts,
        })
        db.save()
    return uid


class FakeWeb:
    def __init__(self, pages=None, default=(404, [("Content-Type", "text/html")], b"not found")):
        self.pages = pages or {}
        self.default = default
        self.requests = []

    def __call__(self, host, address, method, path, **kwargs):
        if host == "dns.google":
            name = parse_qs(urlsplit(path).query)["name"][0].rstrip(".")
            kind = parse_qs(urlsplit(path).query)["type"][0]
            rows = [{"name": name + ".", "type": 1, "data": "93.184.215.14"}] if kind == "A" else []
            return 200, [], json.dumps({"Status": 0 if rows else 3, "Answer": rows}).encode()
        self.requests.append((host, method, path))
        page = self.pages.get((host, path))
        if page is None:
            page = self.pages.get(path)
        if page is None and path.startswith("/ghostrecon-"):
            page = self.pages.get("baseline")
        return page or self.default


# 1. Frontier EXPOSURE_PATHS & SENSITIVE redaction -----------------------------------------------

def test_frontier_exposure_paths_match_signatures_and_redact_sensitive_bodies(case, monkeypatch, capsys):
    secret_val = "sk-proj-RuntimeConfigSecretValue1234567890"
    git_log = b"0" * 40 + b" " + b"a" * 40 + b" Alice <alice@example.test> 1700000000 +0000\tcommit: init\n"
    ds_store = b"\x00\x00\x00\x01Bud1\x00\x00\x10\x00secret_filename.sql"
    pages = {
        "/.well-known/mcp.json": (200, [("Content-Type", "application/json")],
                                  b'{"mcpServers": {"docs": {"url": "https://api.example.test/mcp"}}}'),
        "/.well-known/agent-card.json": (200, [("Content-Type", "application/json")],
                                         b'{"name": "HelpBot", "capabilities": {"streaming": true}}'),
        "/.well-known/oauth-protected-resource": (200, [("Content-Type", "application/json")],
                                                  b'{"resource": "https://api.example.test", "authorization_servers": ["https://auth.example.test"]}'),
        "/mcp/sse": (200, [("Content-Type", "text/event-stream")], b"event: endpoint\ndata: /mcp/messages?session=1\n\n"),
        "/api/ps": (200, [("Content-Type", "application/json")], b'{"models": [{"name": "qwen2.5:32b"}]}'),
        "/api/v1/heartbeat": (200, [("Content-Type", "application/json")], b'{"nanosecond heartbeat": 1700000000000}'),
        "/collections": (200, [("Content-Type", "application/json")], b'{"result": {"collections": [{"name": "docs"}]}}'),
        "/v1/schema": (200, [("Content-Type", "application/json")], b'{"classes": [{"class": "CustomerNotes"}]}'),
        "/.git/logs/HEAD": (200, [("Content-Type", "text/plain")], git_log),
        "/.DS_Store": (200, [("Content-Type", "application/octet-stream")], ds_store),
        "/swagger-ui.html": (200, [("Content-Type", "text/html")], b"<html><title>Swagger UI</title></html>"),
        "/docs": (200, [("Content-Type", "text/html")], b"<html><title>FastAPI - Swagger UI</title></html>"),
        "/redoc": (200, [("Content-Type", "text/html")], b"<html><redoc spec-url='/openapi.json'></redoc></html>"),
        "/debug/pprof/": (200, [("Content-Type", "text/html")], b"<html><title>/debug/pprof/</title>Types of profiles available</html>"),
        "/actuator/mappings": (200, [("Content-Type", "application/json")], b'{"contexts": {"app": {"mappings": {"dispatcherServlets": {}}}}}'),
        "/jolokia/version": (200, [("Content-Type", "application/json")], b'{"value": {"agent": "1.7.2", "protocol": "7.2"}}'),
        "/__/firebase/init.json": (200, [("Content-Type", "application/json")], b'{"projectId": "acme-prod", "apiKey": "AIzaSyExampleKey123456"}'),
        "/runtime-config.js": (200, [("Content-Type", "application/javascript")],
                               f'window.__ENV__ = {{ API_URL: "https://api.example.test", KEY: "{secret_val}" }};'.encode()),
        "/env.js": (200, [("Content-Type", "application/javascript")],
                    f'window._env_ = {{ NEXT_PUBLIC_API: "https://api.example.test", SECRET: "{secret_val}" }};'.encode()),
    }
    web = FakeWeb(pages=pages)
    monkeypatch.setattr(Network, "request", web)
    assert run(case, "exposures", "--target", "app.example.test", "--mode", "active") == 0
    res = output(capsys)
    assert set(pages.keys()) <= set(res["exposed"])

    db = Investigation(case)
    by_path = {
        a["facts"]["path"]: a["facts"]
        for a in db.planner["artifacts"].values()
        if isinstance(a.get("facts"), dict) and "path" in a["facts"]
    }
    for sensitive_path in ("/.git/logs/HEAD", "/.DS_Store", "/debug/pprof/", "/actuator/mappings",
                           "/jolokia/version", "/runtime-config.js", "/env.js"):
        assert sensitive_path in followup.SENSITIVE
        assert "preview" not in by_path[sensitive_path], f"{sensitive_path} must not store preview"
    stored_text = (case / "planner.json").read_text(encoding="utf-8")
    assert secret_val not in stored_text
    assert "secret_filename.sql" not in stored_text


# 2. OIDC / JWKS / Agent-Card structured parsers -------------------------------------------------

def test_oidc_facts_flags_open_registration_alg_none_legacy_grants_and_extracts_hosts(case, monkeypatch, capsys):
    scope = Scope(case / "scope.json")
    net = Network(scope, "active", lambda: None)

    risky_doc = json.dumps({
        "issuer": "https://auth.example.test",
        "authorization_endpoint": "https://sso.example.test/authorize",
        "token_endpoint": "https://idp-internal.corp.internal/token",
        "registration_endpoint": "https://auth.example.test/register",
        "userinfo_endpoint": "https://outside.other.test/userinfo",
        "grant_types_supported": ["authorization_code", "implicit", "password"],
        "id_token_signing_alg_values_supported": ["RS256", "none", "HS256"],
    })
    parsed = followup.oidc_facts(net, "auth.example.test", risky_doc)
    assert parsed["oidc"]["issuer_host"] == "auth.example.test"
    assert parsed["oidc"]["open_registration"] is True
    assert parsed["oidc"]["legacy_grant_types"] == ["implicit", "password"]
    assert parsed["oidc"]["weak_signing_algs"] == ["HS256", "none"]
    assert parsed["internal_hosts"] == ["idp-internal.corp.internal"]
    assert parsed["hostnames"] == ["sso.example.test"]
    assert parsed["severity"] == "medium" and parsed["disclosure"] is True

    # Legacy grants alone -> low
    legacy_only = json.dumps({
        "issuer": "https://auth.example.test",
        "grant_types_supported": ["authorization_code", "password"],
        "id_token_signing_alg_values_supported": ["RS256"],
    })
    parsed_low = followup.oidc_facts(net, "auth.example.test", legacy_only)
    assert parsed_low["severity"] == "low" and parsed_low["disclosure"] is True

    # Clean OIDC config stays informational with no disclosure
    clean_doc = json.dumps({
        "issuer": "https://auth.example.test",
        "authorization_endpoint": "https://sso.example.test/oauth/authorize",
        "grant_types_supported": ["authorization_code"],
        "id_token_signing_alg_values_supported": ["RS256", "ES256"],
    })
    parsed_clean = followup.oidc_facts(net, "auth.example.test", clean_doc)
    assert "disclosure" not in parsed_clean and "severity" not in parsed_clean
    assert parsed_clean["hostnames"] == ["sso.example.test"]

    # End-to-end via exposures CLI
    web = FakeWeb(pages={"/.well-known/openid-configuration": (200, [("Content-Type", "application/json")], risky_doc.encode())})
    monkeypatch.setattr(Network, "request", web)
    assert run(case, "exposures", "--target", "auth.example.test", "--mode", "active") == 0
    res = output(capsys)
    assert "/.well-known/openid-configuration" in res["exposed"]
    db = Investigation(case)
    exposed_findings = [row for row in db.findings["findings"].values() if row["category"] == "exposed_service"]
    assert len(exposed_findings) == 1
    art = next(a["facts"] for a in db.planner["artifacts"].values()
               if isinstance(a.get("facts"), dict) and a["facts"].get("path") == "/.well-known/openid-configuration")
    assert art["severity"] == "medium" and art["oidc"]["open_registration"] is True


def test_jwks_facts_flags_private_key_leak_as_critical_without_storing_raw_key_bytes(case, monkeypatch, capsys):
    raw_d = "PRIVATE_EXPONENT_SUPER_SECRET_D_VALUE_987654321"
    raw_p = "PRIVATE_PRIME_P_VALUE_123456789"
    leaked_jwks = json.dumps({
        "keys": [
            {"kty": "RSA", "kid": "prod-1", "n": "publicN", "e": "AQAB", "d": raw_d, "p": raw_p},
            {"kty": "oct", "kid": "hmac-1", "k": "SYMMETRIC_HMAC_KEY_SECRET_XYZ"},
        ]
    })
    parsed = followup.jwks_facts(leaked_jwks)
    assert parsed["key_count"] == 2
    assert parsed["jwks_private_key"] is True
    assert parsed["private_key_params_exposed"] == ["d", "k", "p"]
    assert raw_d not in json.dumps(parsed) and raw_p not in json.dumps(parsed)

    # Clean public JWKS stays info
    clean_jwks = json.dumps({"keys": [{"kty": "RSA", "kid": "pub-1", "n": "abc", "e": "AQAB"}]})
    clean_parsed = followup.jwks_facts(clean_jwks)
    assert clean_parsed == {"key_count": 1, "kty": ["RSA"]}

    # End-to-end via exposures CLI
    web = FakeWeb(pages={"/.well-known/jwks.json": (200, [("Content-Type", "application/json")], leaked_jwks.encode())})
    monkeypatch.setattr(Network, "request", web)
    assert run(case, "exposures", "--target", "auth.example.test", "--mode", "active") == 0
    res = output(capsys)
    assert len(res["findings"]) == 1
    db = Investigation(case)
    art = next(a["facts"] for a in db.planner["artifacts"].values()
               if isinstance(a.get("facts"), dict) and a["facts"].get("path") == "/.well-known/jwks.json")
    assert art["severity"] == "critical"
    assert art["jwks_private_key"] is True
    assert "preview" not in art
    stored = (case / "planner.json").read_text(encoding="utf-8")
    assert raw_d not in stored and raw_p not in stored and "SYMMETRIC_HMAC_KEY_SECRET_XYZ" not in stored


def test_agent_card_and_mcp_facts_extract_tools_auth_internal_urls_and_safe_in_scope_refs(case, monkeypatch, capsys):
    scope = Scope(case / "scope.json")
    net = Network(scope, "active", lambda: None)

    card_doc = json.dumps({
        "name": "Enterprise Support Agent",
        "url": "https://agents.example.test/a2a/v1",
        "authentication": {"schemes": []},
        "capabilities": {"streaming": True},
        "skills": [{"id": f"skill_{i}", "name": f"Skill {i}"} for i in range(25)],
        "endpoints": {
            "status": "https://agents.example.test/api/status",
            "danger": "https://agents.example.test/api/delete-all",
            "internal": "http://vector-db.prod.internal:6333/collections",
            "outside": "https://evil.other.test/a2a",
        },
    })
    parsed = followup.agent_card_facts(net, "www.example.test", card_doc)
    assert parsed["unauthenticated_agent"] is True
    assert parsed["agent_card"]["unauthenticated_agent"] is True
    assert parsed["agent_card"]["names"] == ["Enterprise Support Agent"]
    assert parsed["agent_card"]["tool_count"] == 25
    assert len(parsed["agent_card"]["tools"]) == 20  # capped at 20
    assert parsed["internal_urls"] == ["http://vector-db.prod.internal:6333/collections"]
    assert parsed["hostnames"] == ["agents.example.test"]
    assert "https://agents.example.test/a2a/v1" in parsed["url_references"]
    assert "https://agents.example.test/api/status" in parsed["url_references"]
    assert not any("delete" in u for u in parsed["url_references"])
    assert not any("evil.other.test" in u for u in parsed["url_references"])

    # MCP manifest with authentication present
    mcp_doc = json.dumps({
        "name": "Corp MCP",
        "authentication": {"schemes": ["Bearer"]},
        "mcpServers": {
            "docs": {"url": "https://mcp.example.test/sse", "tools": ["search_docs", "get_page"]},
            "internal-sql": {"url": "http://sql-bridge.svc.cluster.local:8080/mcp"},
        },
    })
    parsed_mcp = followup.agent_card_facts(net, "www.example.test", mcp_doc)
    assert "unauthenticated_agent" not in parsed_mcp
    assert parsed_mcp["agent_card"]["auth_schemes"] == ["Bearer"]
    assert set(parsed_mcp["agent_card"]["names"]) == {"Corp MCP", "docs", "internal-sql"}
    assert parsed_mcp["agent_card"]["tools"] == ["get_page", "search_docs"]
    assert parsed_mcp["internal_urls"] == ["http://sql-bridge.svc.cluster.local:8080/mcp"]
    assert parsed_mcp["url_references"] == ["https://mcp.example.test/sse"]


# 3. active_probe: external_surface_references, meta_generator, headers, security.txt, TLS posture

def test_external_surface_references_extracts_cloud_baas_ws_and_internal_hosts_without_noise():
    js_blob = """
    const s3 = "https://acme-uploads.s3.us-east-1.amazonaws.com/avatars/1.png";
    const s3p = "https://s3.amazonaws.com/acme-archive/2026/dump.csv";
    const gcs = "https://storage.googleapis.com/acme-ml-models/weights.bin";
    const az = "https://acmestorageprod.blob.core.windows.net/public/logo.png";
    const r2a = "https://pub-1234abcd.r2.dev/assets/hero.webp";
    const r2b = "https://acct99.r2.cloudflarestorage.com/private/doc.pdf";
    const fb = "https://firebasestorage.googleapis.com/v0/b/acme-mobile.appspot.com/o/pic.jpg";
    const sb = "https://xyzproj.supabase.co/rest/v1/users";
    const fdb = "https://acme-chat.firebaseio.com/.json";
    const auth0 = "https://acme-corp.us.auth0.com/authorize";
    const okta = "https://acme.okta.com/oauth2/default";
    const cog = "https://cognito-idp.us-west-2.amazonaws.com/";
    const apigw = "https://a1b2c3d4.execute-api.us-east-1.amazonaws.com/prod";
    const ws = "wss://realtime.example.test/v1/stream?token=secret123&room=lobby";
    const int1 = "http://billing.prod.internal:8080/api";
    const int2 = "redis.default.svc.cluster.local";
    const int3 = "metrics.corp";
    const int4 = "printer.office.lan";
    const int5 = "payments.default.svc";
    // JS false positives that must NOT be captured as internal_hosts:
    const x = window.local;
    const y = this.internal;
    chrome.storage.local.get("k");
    """
    res = active_probe.external_surface_references(js_blob)
    assert set(res["cloud_urls"]) == {
        "https://acme-uploads.s3.us-east-1.amazonaws.com",
        "https://s3.amazonaws.com/acme-archive",
        "https://storage.googleapis.com/acme-ml-models",
        "https://acmestorageprod.blob.core.windows.net",
        "https://pub-1234abcd.r2.dev",
        "https://acct99.r2.cloudflarestorage.com",
        "https://firebasestorage.googleapis.com/v0/b/acme-mobile.appspot.com",
    }
    assert set(res["baas_endpoints"]) == {
        "https://xyzproj.supabase.co",
        "https://acme-chat.firebaseio.com",
        "https://acme-corp.us.auth0.com",
        "https://acme.okta.com",
        "https://cognito-idp.us-west-2.amazonaws.com",
        "https://a1b2c3d4.execute-api.us-east-1.amazonaws.com",
    }
    assert res["websocket_endpoints"] == ["wss://realtime.example.test/v1/stream"]
    assert set(res["internal_hosts"]) == {
        "billing.prod.internal",
        "redis.default.svc.cluster.local",
        "metrics.corp",
        "printer.office.lan",
        "payments.default.svc",
    }
    assert "chrome.storage.local" not in res["internal_hosts"]

    # Caps enforced cleanly (25 cloud/baas, 20 ws/internal)
    bulk = "\n".join(
        [f'"https://bucket{i:02d}.s3.amazonaws.com/f"' for i in range(40)]
        + [f'"https://proj{i:02d}.supabase.co/rest"' for i in range(40)]
        + [f'"wss://ws{i:02d}.example.test/stream"' for i in range(30)]
        + [f'"svc{i:02d}.prod.internal"' for i in range(30)]
    )
    capped = active_probe.external_surface_references(bulk)
    assert len(capped["cloud_urls"]) == 25
    assert len(capped["baas_endpoints"]) == 25
    assert len(capped["websocket_endpoints"]) == 20
    assert len(capped["internal_hosts"]) == 20


def test_probe_captures_meta_generator_extra_headers_security_txt_and_external_surface(case, monkeypatch):
    monkeypatch.setattr(active_probe, "tls_observation", lambda network, host, address: (
        {"host": host}, "0" * 64, [], host))
    html = (
        b'<html><head><title>Portal</title>'
        b'<meta name="generator" content="WordPress 6.4.2">'
        b'<script src="/app.js"></script>'
        b'<script src="https://cdn.example.test/ext.js"></script>'
        b'</head><body>'
        b'<script>window.WS="wss://live.example.test/ws?auth=1"; window.SB="https://inlineproj.supabase.co";</script>'
        b'</body></html>'
    )
    sec_txt = (
        b"-----BEGIN PGP SIGNED MESSAGE-----\n"
        b"Hash: SHA256\n\n"
        b"# Security policy\n"
        b"Contact: mailto:security@example.test\n"
        b"Contact: https://www.example.test/security-report\n"
        b"Expires: 2027-12-31T23:59:59Z\n"
        b"Encryption: https://www.example.test/pgp-key.txt\n"
        b"Policy: https://www.example.test/security-policy\n"
        b"Canonical: https://www.example.test/.well-known/security.txt\n"
        b"-----BEGIN PGP SIGNATURE-----\n"
        b"iQIzBAEBCAAdFiEEFakeSignatureData\n"
        b"-----END PGP SIGNATURE-----\n"
    )
    app_js = (
        b'const b="https://js-assets.s3.amazonaws.com/img.png";\n'
        b'const f="https://js-rtdb.firebaseio.com/.json";\n'
        b'//# sourceMappingURL=app.js.map\n'
    )
    app_map = json.dumps({
        "version": 3, "mappings": "AAAA",
        "sources": ["webpack:///src/config.ts"],
        "sourcesContent": ['export const gcs = "https://storage.googleapis.com/map-models/v1"; const h = "db.internal";'],
    }).encode()
    cross_js = b'const r2 = "https://static-r2.r2.dev/bundle.css";'

    pages = {
        ("www.example.test", "/"): (200, [
            ("Content-Type", "text/html"),
            ("Server", "nginx/1.24.0"),
            ("X-AspNet-Version", "4.0.30319"),
            ("X-Generator", "Drupal 10.2.1"),
            ("X-Jenkins", "2.426.1"),
            ("X-Grafana-Version", "10.2.3"),
            ("Via", "1.1 varnish"),
        ], html),
        ("www.example.test", "/.well-known/security.txt"): (200, [("Content-Type", "text/plain")], sec_txt),
        ("www.example.test", "/app.js"): (200, [("Content-Type", "application/javascript")], app_js),
        ("www.example.test", "/app.js.map"): (200, [("Content-Type", "application/json")], app_map),
        ("cdn.example.test", "/ext.js"): (200, [("Content-Type", "application/javascript")], cross_js),
    }
    monkeypatch.setattr(Network, "request", FakeWeb(pages=pages))
    assert run(case, "probe", "--target", "www.example.test", "--mode", "active") == 0

    db = Investigation(case)
    artifacts = [a["facts"] for a in db.planner["artifacts"].values() if isinstance(a.get("facts"), dict)]

    root = next(f for f in artifacts if f.get("metadata_path") == "/")
    assert root["meta_generator"] == "WordPress 6.4.2"
    assert root["headers"]["x-aspnet-version"] == "4.0.30319"
    assert root["headers"]["x-generator"] == "Drupal 10.2.1"
    assert root["headers"]["x-jenkins"] == "2.426.1"
    assert root["headers"]["x-grafana-version"] == "10.2.3"
    assert root["headers"]["via"] == "1.1 varnish"
    assert root["websocket_endpoints"] == ["wss://live.example.test/ws"]
    assert root["baas_endpoints"] == ["https://inlineproj.supabase.co"]
    # External endpoints must NEVER pollute in-scope hostnames
    assert "inlineproj.supabase.co" not in root.get("hostnames", [])

    # vulns.sightings automatically picks up meta_generator and extra version headers!
    seen_products = vulns.sightings(db)
    assert ("wordpress", "6.4.2") in seen_products
    assert ("drupal", "10.2.1") in seen_products
    assert ("jenkins", "2.426.1") in seen_products
    assert ("grafana", "10.2.3") in seen_products
    assert ("asp.net", "4.0.30319") in seen_products

    sec_art = next(f for f in artifacts if f.get("metadata_path") == "/.well-known/security.txt")
    assert sec_art["security_txt"]["contacts"] == [
        "mailto:security@example.test",
        "https://www.example.test/security-report",
    ]
    assert sec_art["security_txt"]["expires"] == "2027-12-31T23:59:59Z"
    assert sec_art["security_txt"]["policy"] == ["https://www.example.test/security-policy"]
    assert sec_art["security_txt"]["encryption"] == ["https://www.example.test/pgp-key.txt"]
    assert sec_art["security_txt"]["canonical"] == ["https://www.example.test/.well-known/security.txt"]

    js_art = next(f for f in artifacts if f.get("script_path") == "/app.js")
    assert js_art["external_cloud_urls"] == ["https://js-assets.s3.amazonaws.com"]
    assert js_art["baas_endpoints"] == ["https://js-rtdb.firebaseio.com"]
    assert "js-assets.s3.amazonaws.com" not in js_art.get("hostnames", [])

    map_art = next(f for f in artifacts if f.get("source_map_path") == "/app.js.map")
    assert map_art["external_cloud_urls"] == ["https://storage.googleapis.com/map-models"]
    assert map_art["internal_hosts"] == ["db.internal"]

    cross_art = next(f for f in artifacts if f.get("host") == "cdn.example.test" and f.get("script_path") == "/ext.js")
    assert cross_art["external_cloud_urls"] == ["https://static-r2.r2.dev"]


def test_tls_observation_attaches_tls_posture_and_flags_weak_or_expired_certs(case, monkeypatch):
    scope = Scope(case / "scope.json")
    net = Network(scope, "active", lambda: None)

    # 1. Healthy TLSv1.3 + future cert + complete chain -> tls_posture recorded, no disclosure
    monkeypatch.setattr(net, "tls_certificate", lambda h, a: (
        {"subjectAltName": [("DNS", "www.example.test")], "notAfter": "Dec 31 23:59:59 2035 GMT"},
        SAMPLE_DER,
        "TLSv1.3",
    ))
    facts_ok, _, _, _ = active_probe.tls_observation(net, "www.example.test", ip("93.184.215.14"))
    assert facts_ok["tls_posture"]["weak_tls"] is False
    assert facts_ok["tls_posture"]["cert_expired"] is False
    assert facts_ok["tls_posture"]["incomplete_chain"] is False
    assert "disclosure" not in facts_ok

    # 2. Weak TLSv1.0 + expired cert + incomplete chain -> flagged medium
    net.completed["legacy.example.test"] = ["http://crt.sectigo.com/intermediate.crt"]
    monkeypatch.setattr(net, "tls_certificate", lambda h, a: (
        {"subjectAltName": [("DNS", "legacy.example.test")], "notAfter": "Jan 01 00:00:00 2020 GMT"},
        SAMPLE_DER,
        "TLSv1.0",
    ))
    facts_bad, _, _, _ = active_probe.tls_observation(net, "legacy.example.test", ip("93.184.215.14"))
    assert facts_bad["tls_posture"]["weak_tls"] is True
    assert facts_bad["tls_posture"]["cert_expired"] is True
    assert facts_bad["tls_posture"]["incomplete_chain"] is True
    assert facts_bad["severity"] == "medium" and facts_bad["disclosure"] is True
    assert "deprecated TLS" in facts_bad["note"] and "expired TLS certificate" in facts_bad["note"]


# 4. cloud_passive: JS cloud leads, Azure SWA/Container Apps, Supabase/R2/Firebase recording -----

def test_case_cloud_leads_and_cloud_recon_verify_js_discovered_targets_and_azure_apps(case, monkeypatch, capsys):
    # Confirmed JS bundle & source map observations with external cloud/BaaS leads
    record(case, "probe", "www.example.test", {
        "host": "www.example.test",
        "script_path": "/app.js",
        "external_cloud_urls": [
            "https://acme-js-media.s3.us-east-1.amazonaws.com",
            "https://storage.googleapis.com/acme-js-ml",
            "https://acmejsblob.blob.core.windows.net",
            "https://pub-acme.r2.dev",
            "https://firebasestorage.googleapis.com/v0/b/acme-mobile.appspot.com",
        ],
        "baas_endpoints": [
            "https://acme-live-db.firebaseio.com",
            "https://acmeprod.supabase.co",
        ],
    })
    # Inferred artifact must be ignored by case_cloud_leads
    record(case, "probe", "www.example.test", {
        "host": "www.example.test",
        "external_cloud_urls": ["https://unconfirmed-bucket.s3.amazonaws.com"],
    }, confidence="inferred")

    db = Investigation(case)
    leads = cloud_passive.case_cloud_leads(db)
    assert leads["s3_buckets"] == ["acme-js-media"]
    assert leads["gcs_buckets"] == ["acme-js-ml"]
    assert leads["azure_blob_accounts"] == ["acmejsblob"]
    assert leads["firebase_hosts"] == ["acme-live-db.firebaseio.com"]
    assert leads["supabase_hosts"] == ["acmeprod.supabase.co"]
    assert leads["r2_urls"] == ["https://pub-acme.r2.dev"]
    assert leads["firebase_storage"] == ["https://firebasestorage.googleapis.com/v0/b/acme-mobile.appspot.com"]

    dns_queries = []

    def fake_request(self, host, address, method, path, **kwargs):
        if host == "acme-js-media.s3.amazonaws.com" and path == "/?max-keys=5":
            return 200, [], b"<ListBucketResult><Contents><Key>exports/users.csv</Key></Contents></ListBucketResult>"
        if host == "storage.googleapis.com" and path == "/acme-js-ml?max-keys=5":
            return 200, [], b"<ListBucketResult><Contents><Key>model.onnx</Key></Contents></ListBucketResult>"
        if host == "acme-live-db.firebaseio.com" and path == "/.json?shallow=true":
            return 200, [], json.dumps({"messages": True, "profiles": True}).encode()
        if host == "dns.google":
            qname = parse_qs(urlsplit(path).query)["name"][0].rstrip(".")
            dns_queries.append(qname)
            if qname in {
                "acmejsblob.blob.core.windows.net",
                "example.azurestaticapps.net",
                "example-prod.azurecontainerapps.io",
            }:
                return 200, [], json.dumps({"Status": 0, "Answer": [{"name": qname + ".", "type": 1, "data": "20.1.2.3"}]}).encode()
            return 200, [], json.dumps({"Status": 3, "Answer": []}).encode()
        return 404, [], b""

    monkeypatch.setattr(Network, "provider_address", lambda *args: ip("198.51.100.41"))
    monkeypatch.setattr(Network, "request", fake_request)

    assert run(case, "cloud-recon", "--target", "example.test") == 0
    out = output(capsys)
    facts = out["facts"]

    # JS-discovered S3, GCS, Firebase RTDB were passively verified and opened findings
    assert "https://acme-js-media.s3.amazonaws.com/" in facts["open_assets"]
    assert "https://storage.googleapis.com/acme-js-ml" in facts["open_assets"]
    assert "https://acme-live-db.firebaseio.com/.json?shallow=true" in facts["open_assets"]

    by_service = {}
    for asset in facts["cloud_assets"]:
        by_service.setdefault(asset["service"], []).append(asset)

    assert any(a["name"] == "acmejsblob" for a in by_service.get("azure_blob", []))
    assert any(a["url"] == "https://example.azurestaticapps.net/" for a in by_service.get("azure_static_web_app", []))
    assert any(a["url"] == "https://example-prod.azurecontainerapps.io/" for a in by_service.get("azure_container_app", []))
    assert any(a["url"] == "https://acmeprod.supabase.co/" for a in by_service.get("supabase", []))
    assert any(a["url"] == "https://pub-acme.r2.dev" for a in by_service.get("cloudflare_r2", []))
    assert any(a["url"] == "https://firebasestorage.googleapis.com/v0/b/acme-mobile.appspot.com"
               for a in by_service.get("firebase_storage", []))

    # Azure Static Web Apps and Container Apps DoH queries are strictly bounded to stems[:3]
    swa_queries = [q for q in dns_queries if q.endswith(".azurestaticapps.net")]
    aca_queries = [q for q in dns_queries if q.endswith(".azurecontainerapps.io")]
    assert len(swa_queries) == 3 and len(aca_queries) == 3
    assert "example-public.azurestaticapps.net" not in swa_queries

    db_after = Investigation(case)
    assert sum(1 for row in db_after.findings["findings"].values() if row["category"] == "exposed_storage") == 3


# 5. Audit security regressions (#1, #3, #6) -----------------------------------------------------

def test_audit_sensitive_exchange_bodies_and_private_jwk_never_leak_to_sqlite_or_planner(case, monkeypatch, capsys):
    raw_d = "PRIVATE_JWK_D_EXPONENT_LEAK_1122334455"
    raw_p = "PRIVATE_JWK_P_PRIME_LEAK_6677889900"
    raw_k = "PRIVATE_JWK_K_SYMMETRIC_LEAK_AABBCCDD"
    env_secret = "UNMATCHED_ENV_PASSWORD_VALUE_XYZ987654"
    leaked_jwks = json.dumps({
        "keys": [
            {"kty": "RSA", "kid": "k1", "n": "pubN", "e": "AQAB", "d": raw_d, "p": raw_p},
            {"kty": "oct", "kid": "k2", "k": raw_k},
        ]
    }).encode("utf-8")
    env_body = f"DB_PASS={env_secret}\nAPP_ENV=prod\n".encode("utf-8")
    non_matching_jwks = json.dumps({"note": raw_d}).encode("utf-8")

    store = SweepStore(case)
    try:
        scope = Scope(case / "scope.json")
        net = Network(scope, "active", lambda *a: None, on_exchange=store.record_exchange)

        # Defense-in-depth inside Network._emit_exchange: even with default record_body=True,
        # SENSITIVE_EXCHANGE_PATHS redacts body_preview while keeping status, bytes, and sha256.
        net._emit_exchange(
            method="GET",
            url="https://auth.example.test/.well-known/jwks.json",
            status=200,
            body=leaked_jwks,
        )
        net._emit_exchange(
            method="GET",
            url="https://app.example.test/.env",
            status=200,
            body=env_body,
        )
        # Explicit record_body=False also suppresses body_preview on arbitrary paths.
        net._emit_exchange(
            method="GET",
            url="https://app.example.test/custom-secret",
            status=200,
            body=b"SECRET_PAYLOAD_SHOULD_NOT_RECORD",
            record_body=False,
        )
        # Normal non-sensitive path retains body_preview.
        net._emit_exchange(
            method="GET",
            url="https://app.example.test/health",
            status=200,
            body=b'{"status":"ok"}',
        )

        rows = {row["url"]: row for row in store.exchanges(limit=20)}
        jwks_row = rows["https://auth.example.test/.well-known/jwks.json"]
        assert jwks_row["status"] == 200
        assert jwks_row["body_preview"] == ""
        assert jwks_row["body_truncated"] == 1
        assert jwks_row["response_bytes"] == len(leaked_jwks)
        assert jwks_row["response_sha256"] == hashlib.sha256(leaked_jwks).hexdigest()

        env_row = rows["https://app.example.test/.env"]
        assert env_row["status"] == 200
        assert env_row["body_preview"] == ""
        assert env_row["body_truncated"] == 1
        assert env_row["response_bytes"] == len(env_body)
        assert env_row["response_sha256"] == hashlib.sha256(env_body).hexdigest()

        custom_row = rows["https://app.example.test/custom-secret"]
        assert custom_row["body_preview"] == ""
        assert custom_row["body_truncated"] == 1

        health_row = rows["https://app.example.test/health"]
        assert health_row["body_preview"] == '{"status":"ok"}'
        assert health_row["body_truncated"] == 0

        sqlite_bytes = (case / "sweep.sqlite").read_bytes()
        for needle in (raw_d, raw_p, raw_k, env_secret, "SECRET_PAYLOAD_SHOULD_NOT_RECORD"):
            assert needle.encode("utf-8") not in sqlite_bytes
    finally:
        store.close()

    # /.well-known/jwks.json in followup.SENSITIVE ensures even non-matching responses never store preview
    assert "/.well-known/jwks.json" in followup.SENSITIVE
    recorded_flags = {}

    class RecordingWeb(FakeWeb):
        def __call__(self, host, address, method, path, **kwargs):
            if host != "dns.google":
                recorded_flags[path] = kwargs.get("record_body")
            return super().__call__(host, address, method, path, **kwargs)

    web = RecordingWeb(pages={
        "/.well-known/jwks.json": (200, [("Content-Type", "application/json")], non_matching_jwks),
        "/.env": (200, [("Content-Type", "text/plain")], env_body),
    })
    monkeypatch.setattr(Network, "request", web)
    assert run(case, "exposures", "--target", "auth.example.test", "--mode", "active") == 0
    _ = output(capsys)
    assert recorded_flags["/.well-known/jwks.json"] is False
    assert recorded_flags["/.env"] is False
    assert recorded_flags["/swagger.json"] is True
    planner_text = (case / "planner.json").read_text(encoding="utf-8")
    assert raw_d not in planner_text
    assert env_secret not in planner_text


def test_audit_plain_url_not_flagged_as_credential_and_oidc_token_endpoint_zero_fp(case, monkeypatch, capsys):
    assert list(secrets.detect('{"token_endpoint": "https://auth.example.test/oauth/token"}')) == []
    assert list(secrets.detect('{"ws_token_url": "wss://stream.example.test/v1/ws"}')) == []
    # Credentialed URL must still match connection_string.
    cred_hits = list(secrets.detect('https://user:pass@db.example.test/app'))
    assert ("connection_string", "https://user:pass@db.example.test/app") in cred_hits

    oidc_doc = json.dumps({
        "issuer": "https://auth.example.test",
        "authorization_endpoint": "https://auth.example.test/oauth/authorize",
        "token_endpoint": "https://auth.example.test/oauth/token",
        "userinfo_endpoint": "https://auth.example.test/oauth/userinfo",
        "grant_types_supported": ["authorization_code"],
        "id_token_signing_alg_values_supported": ["RS256"],
    }).encode("utf-8")
    web = FakeWeb(pages={
        "/.well-known/openid-configuration": (200, [("Content-Type", "application/json")], oidc_doc),
    })
    monkeypatch.setattr(Network, "request", web)
    assert run(case, "exposures", "--target", "auth.example.test", "--mode", "active") == 0
    _ = output(capsys)
    db = Investigation(case)
    cred_findings = [row for row in db.findings["findings"].values() if row["category"] == "leaked_credential"]
    assert cred_findings == []


def test_audit_out_of_range_ports_and_dotdot_buckets_handled_cleanly(case):
    # Out-of-range port in JS WebSocket reference must not raise ValueError
    ws_text = 'const a = "wss://live.example.test:99999/ws"; const b = "wss://live.example.test:8443/ok";'
    ext = active_probe.external_surface_references(ws_text)
    assert ext["websocket_endpoints"] == ["wss://live.example.test:8443/ok"]

    # Out-of-range port in agent card / MCP manifest must not raise ValueError
    scope = Scope(case / "scope.json")
    net = Network(scope, "active", lambda *a: None)
    card_doc = json.dumps({
        "name": "PortTestAgent",
        "endpoints": {
            "bad_internal": "http://svc.prod.internal:99999/x",
            "bad_public": "https://agents.example.test:99999/a2a",
            "good_internal": "http://svc.prod.internal:8080/ok",
            "good_public": "https://agents.example.test/a2a",
        },
    })
    parsed = followup.agent_card_facts(net, "www.example.test", card_doc)
    assert parsed["internal_urls"] == ["http://svc.prod.internal:8080/ok"]
    assert parsed["url_references"] == ["https://agents.example.test/a2a"]

    # S3 / GCS bucket names containing ".." must be rejected by case_cloud_leads
    record(case, "probe", "www.example.test", {
        "host": "www.example.test",
        "external_cloud_urls": [
            "https://bad..bucket.s3.amazonaws.com",
            "https://s3.amazonaws.com/bad..path",
            "https://storage.googleapis.com/gcs..bad",
            "https://gcs..vhost.storage.googleapis.com",
            "https://good-bucket.s3.amazonaws.com",
            "https://storage.googleapis.com/good_gcs_bucket",
        ],
    })
    leads = cloud_passive.case_cloud_leads(Investigation(case))
    assert leads["s3_buckets"] == ["good-bucket"]
    assert leads["gcs_buckets"] == ["good_gcs_bucket"]
