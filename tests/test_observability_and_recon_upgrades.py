import json
from types import SimpleNamespace

import pytest

import ghostrecon
from harness import brief, followup, sweep_engine, sweep_tools
from harness.collectors import active_probe
from harness.recon import Network
from harness.scope import Scope, ip
from harness.state import Investigation
from harness.sweep_store import SweepStore


def _make_scope(tmp_path, allow=("app.example.test", "*.example.test"), exclude=()):
    path = tmp_path / "scope.json"
    path.write_text(json.dumps({"investigation": "demo", "allow": list(allow), "exclude": list(exclude)}))
    return Scope(path)


def test_http_exchange_receipts_mask_secrets_and_track_urls(tmp_path):
    store = SweepStore(tmp_path)
    token = "ghp_" + "a" * 36
    try:
        store.record_exchange(
            method="GET",
            url="https://app.example.test/api/status",
            status=200,
            request_headers="User-Agent: GhostRecon/1",
            response_headers="Content-Type: application/json",
            body_preview=f'{{"token":"{token}"}}',
            body_truncated=False,
            response_bytes=48,
            response_sha256="a" * 64,
        )
        rows = store.exchanges(limit=10)
        assert len(rows) == 1
        assert rows[0]["url"] == "https://app.example.test/api/status"
        assert token not in rows[0]["body_preview"]
        assert "[redacted]" in rows[0]["body_preview"]
        assert store.fetched_urls() == {"https://app.example.test/api/status"}
    finally:
        store.close()


def test_extract_page_targets_discovers_in_scope_links_and_forms_safely(tmp_path):
    scope = _make_scope(tmp_path)
    network = SimpleNamespace(scope=scope)
    html = """
    <html><body>
      <a href="/admin/console">Admin</a>
      <a href="/api/v2/users/delete">Destructive</a>
      <a href="/static/app.js">Bundle</a>
      <a href="https://evil.other.test/phish">OffScope</a>
      <a href="javascript:void(0)">JS</a>
      <a href="#top">Hash</a>
      <form method="POST" action="/auth/login">
        <input name="email" type="text">
        <input name="password" type="password">
      </form>
    </body></html>
    """
    hosts, urls, forms = active_probe.extract_page_targets(network, "app.example.test", html)
    assert hosts == ["app.example.test"]
    assert "https://app.example.test/admin/console" in urls
    assert "https://app.example.test/auth/login" in urls
    assert not any("delete" in u or "app.js" in u or "evil.other.test" in u for u in urls)
    assert forms == [{"method": "POST", "url": "https://app.example.test/auth/login", "fields": ["email", "password"]}]


def test_cors_check_flags_credentialed_reflection_and_ignores_wildcard(tmp_path):
    scope = _make_scope(tmp_path)

    class StubNet:
        def __init__(self, headers_fn):
            self.scope = scope
            self.headers_fn = headers_fn

        def require_active(self, host):
            scope.require(host)

        def address(self, host):
            return ip("93.184.216.34")

        def request(self, host, address, method, path, *, origin=None, **kw):
            return 200, self.headers_fn(origin), b"ok"

    # Benign wildcard without credentials -> no disclosure
    safe_net = StubNet(lambda origin: [("Access-Control-Allow-Origin", "*")])
    facts_safe, _, _, _ = followup.cors_check(safe_net, "app.example.test")
    assert not facts_safe.get("disclosure")

    # Reflected untrusted Origin + ACAC: true -> high disclosure
    vuln_net = StubNet(lambda origin: [
        ("Access-Control-Allow-Origin", origin),
        ("Access-Control-Allow-Credentials", "true"),
    ])
    facts_vuln, _, _, _ = followup.cors_check(vuln_net, "app.example.test")
    assert facts_vuln["disclosure"] is True
    assert facts_vuln["severity"] == "high"


def test_graphql_check_detects_open_introspection_with_405_fallback(tmp_path):
    scope = _make_scope(tmp_path)
    calls = []

    class StubNet:
        def __init__(self):
            self.scope = scope

        def require_active(self, host):
            scope.require(host)

        def address(self, host):
            return ip("93.184.216.34")

        def request(self, host, address, method, path, *, graphql_introspect=False, **kw):
            calls.append((method, path, graphql_introspect))
            if path.startswith("/graphql") and method == "GET":
                return 405, [], b"Method Not Allowed"
            if path == "/graphql" and method == "POST" and graphql_introspect:
                body = json.dumps({"data": {"__schema": {
                    "queryType": {"name": "Query"},
                    "mutationType": {"name": "Mutation"},
                    "types": [{"name": "User", "kind": "OBJECT"}, {"name": "__Schema", "kind": "OBJECT"}],
                }}}).encode()
                return 200, [("Content-Type", "application/json")], body
            return 404, [], b"Not Found"

    facts, _, _, _ = followup.graphql_check(StubNet(), "app.example.test")
    assert facts["disclosure"] is True
    assert facts["severity"] == "medium"
    assert facts["graphql_introspection"]["user_type_count"] == 1
    assert facts["graphql_introspection"]["mutation_type"] == "Mutation"
    assert ("POST", "/graphql", True) in calls


def test_planner_sorts_intents_by_descending_priority(tmp_path):
    scope = _make_scope(tmp_path)
    db = Investigation(tmp_path)
    db.save()
    cfg = sweep_engine.SweepConfig(directory=tmp_path, named=False, scope=scope,
                                   seed_kind="domain", seed_value="example.test", mode="passive")
    reply = json.dumps([
        {"tool": "ct", "target": "example.test", "reason": "broad", "priority": 2},
        {"tool": "dns_records", "target": "example.test", "reason": "high signal", "priority": 9},
        {"tool": "archive", "target": "example.test", "reason": "mid", "priority": 6},
    ])
    sw = sweep_engine.Sweep(cfg, execute=lambda argv: {}, describe=str, invoke=lambda eng, payload: reply)
    sw.run_id = sw.store.start_run(mode="passive", seed_kind="domain", seed_value="example.test",
                                   goal="", engine="agy", max_rounds=2, max_tool_calls=10, pid=1)
    sw.round = 1
    try:
        intents, _, _ = sw.plan(db, set(), {k: set() for k in sweep_tools.KINDS})
    finally:
        sw.store.close()
    assert [row[0] for row in intents] == ["dns_records", "archive", "ct"]


def test_finding_report_renders_masked_markdown_with_receipt(tmp_path, capsys):
    _make_scope(tmp_path)
    db = Investigation(tmp_path)
    seed = db.record("seeds", {"kind": "domain", "value": "app.example.test"})
    edge = db.record("pivots", {"seed": seed, "source": "cors", "mode": "active", "intent": "CORS check"})
    sha = "b" * 64
    art = db.record("artifacts", {
        "pivot": edge,
        "confidence": "confirmed",
        "source_platform": "app.example.test",
        "sha256_of_evidence": sha,
        "facts": {"host": "app.example.test", "disclosure": True, "severity": "high",
                  "note": "Credentialed CORS reflection on /"},
    })
    fid = db.finding(art, "exposed_service")
    db.save()

    store = SweepStore(tmp_path)
    try:
        store.record_exchange(
            method="GET", url="https://app.example.test/", status=200,
            response_headers="Access-Control-Allow-Origin: https://evil.example",
            body_preview="ok", response_bytes=2, response_sha256=sha,
        )
    finally:
        store.close()

    assert ghostrecon.main(["--state-dir", str(tmp_path), "finding-report", fid]) == 0
    payload = json.loads(capsys.readouterr().out)
    md = payload["markdown"]
    assert "# [HIGH]" in md
    assert "Credentialed CORS reflection" in md
    assert "HTTP Receipt" in md
    assert "https://app.example.test/" in md


def test_opt_in_allow_loopback_off_by_default_and_gated_by_scope(tmp_path, monkeypatch):
    scope = _make_scope(tmp_path, allow=("127.0.0.1",))
    monkeypatch.delenv("GHOSTRECON_ALLOW_LOOPBACK", raising=False)
    with pytest.raises(ValueError):
        scope.require_address("127.0.0.1", ip("127.0.0.1"))

    monkeypatch.setenv("GHOSTRECON_ALLOW_LOOPBACK", "1")
    scope.require_address("127.0.0.1", ip("127.0.0.1"))

    # Still refused if not explicitly listed in scope.json
    other_scope = _make_scope(tmp_path, allow=("app.example.test",))
    with pytest.raises(ValueError):
        other_scope.require_address("app.example.test", ip("127.0.0.1"))


def test_edge_appliance_and_stack_fingerprinting_from_response_body():
    from harness import web_posture

    posture = web_posture.inspect(
        200,
        [("Server", "nginx"), ("X-Drupal-Cache", "HIT")],
        b'<html><a href="/dana-na/auth/url_default/welcome.cgi">Pulse Secure</a><script src="/_next/static/app.js"></script></html>',
    )
    assert "Ivanti Connect Secure" in posture["appliances"]
    assert "Drupal" in posture["detected_stacks"]
    assert "Next.js" in posture["detected_stacks"]


def test_risky_ports_flags_exposed_db_and_skips_cdn_ips():
    from harness import web_posture

    cdn_facts = {"ports": [80, 443, 6379], "tags": ["cdn"]}
    assert web_posture.flag_risky_ports(cdn_facts) is False
    assert "disclosure" not in cdn_facts

    host_facts = {"ports": [443, 6379, 2375], "tags": []}
    assert web_posture.flag_risky_ports(host_facts) is True
    assert host_facts["severity"] == "critical"
    assert host_facts["disclosure"] is True
    assert [row["port"] for row in host_facts["risky_ports"]] == [2375, 6379]


def test_opt_in_vpn_egress_gate_blocks_when_disconnected(monkeypatch):
    import subprocess
    from harness import recon

    recon._VPN_CACHE.update({"checked_at": 0.0, "ok": False, "detail": ""})
    monkeypatch.delenv("GHOSTRECON_REQUIRE_VPN", raising=False)
    recon.require_vpn_connected()  # no-op when unset

    monkeypatch.setenv("GHOSTRECON_REQUIRE_VPN", "1")
    monkeypatch.setattr(recon.shutil, "which", lambda name: "/usr/bin/mullvad")
    monkeypatch.setattr(
        recon.subprocess, "run",
        lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, stdout=b"Disconnected\n", stderr=b""),
    )
    with pytest.raises(ValueError, match="Mullvad is not Connected"):
        recon.require_vpn_connected()

    recon._VPN_CACHE.update({"checked_at": 0.0, "ok": False, "detail": ""})
    monkeypatch.setattr(
        recon.subprocess, "run",
        lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, stdout=b"Connected to us-nyc-wg-001\n", stderr=b""),
    )
    recon.require_vpn_connected()
