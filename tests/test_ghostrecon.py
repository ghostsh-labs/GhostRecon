
import io
import json
import socket
import sys

import pytest

import ghostrecon
from harness.recon import Network, observation
from harness.scope import Scope, domain, ip
from harness.secrets import digest


@pytest.fixture
def case(tmp_path):
    (tmp_path / "scope.json").write_text(json.dumps({
        "investigation": "fixture",
        "allow": ["*.example.test", "192.0.2.0/24"],
        "exclude": ["excluded.example.test", "192.0.2.12"],
    }))
    return tmp_path


def run(case, *args):
    return ghostrecon.main(["--state-dir", str(case), *args])


def test_scope_normalization_and_exclusions(case):
    scope = Scope(case / "scope.json")
    scope.require(domain("WWW.EXAMPLE.TEST."))
    scope.require(str(ip("::ffff:192.0.2.10")))
    for target in ("example.test", "excluded.example.test", "192.0.2.12"):
        with pytest.raises(ValueError):
            scope.require(target)
    with pytest.raises(ValueError):
        scope.require_address("www.example.test", ip("192.0.2.12"))


def test_default_mode_and_exclusions_fail_before_network(case, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("unexpected network access")

    monkeypatch.setattr(Network, "request", forbidden)
    assert run(case, "run", "--kind", "domain", "--seed", "www.example.test", "--source", "headers") == 1
    assert run(case, "run", "--mode", "active", "--kind", "domain", "--seed", "excluded.example.test",
               "--source", "dns") == 1
    assert run(case, "run", "--mode", "active", "--kind", "domain", "--seed", "www.example.test",
               "--source", "archive") == 1


def test_passive_contacts_only_provider(case, monkeypatch):
    def lookup(host, port, **kwargs):
        assert host == "crt.sh"
        return [(None, None, None, None, ("9.9.9.9", port))]

    def request(self, host, address, method, path):
        assert (host, str(address), method) == ("crt.sh", "9.9.9.9", "GET")
        assert "example.test" in path
        return 200, [], b'[{"name_value":"www.example.test\nexternal.test"}]'.replace(b"\n", b"\\n")

    monkeypatch.setattr(socket, "getaddrinfo", lookup)
    monkeypatch.setattr(Network, "request", request)
    assert run(case, "run", "--kind", "domain", "--seed", "example.test", "--source", "ct") == 0
    artifact, = json.loads((case / "planner.json").read_text())["artifacts"].values()
    assert artifact["facts"] == ["www.example.test"]
    assert artifact["confidence"] == "confirmed"
    assert len(artifact["sha256_of_evidence"]) == 64


def test_passive_repo_inventory_projects_only_public_metadata(case, monkeypatch):
    def request(self, host, address, method, path):
        assert (host, method) == ("api.github.com", "GET")
        assert path.startswith("/orgs/sample-org/repos?")
        return 200, [], json.dumps([
            {"name": "public", "private": False, "fork": True, "description": "public description"},
            {"name": "internal", "private": True, "fork": False},
        ]).encode()

    monkeypatch.setattr(Network, "provider_address", lambda *args: ip("9.9.9.9"))
    monkeypatch.setattr(Network, "request", request)
    assert run(case, "run", "--kind", "organization", "--seed", "sample-org", "--source", "github-org") == 0
    artifact, = json.loads((case / "planner.json").read_text())["artifacts"].values()
    assert artifact["facts"] == [{"repository": "public", "fork": True}]


def test_passive_provider_overlap_fails_before_resolution(case, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("provider resolution must not run for the provider's own zone")

    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    assert run(case, "run", "--kind", "domain", "--seed", "archive.org", "--source", "archive") == 1


def test_target_requests_pin_checked_dns_address(case, monkeypatch):
    destinations = []

    def request(self, host, address, method, path):
        destinations.append((host, str(address), method, path))
        if host == "dns.google":
            answer = {"Status": 0, "Answer": [{"type": 1, "data": "192.0.2.10", "name": "www.example.test."}]}
            return 200, [], json.dumps(answer).encode()
        return 302, [("Location", "https://external.test/"), ("Server", "nginx")], b""

    monkeypatch.setattr(Network, "request", request)
    assert run(case, "run", "--mode", "active", "--kind", "domain", "--seed", "www.example.test",
               "--source", "headers") == 0
    assert [(host, addr, method) for host, addr, method, _ in destinations] == [
        ("dns.google", "8.8.8.8", "GET"), ("www.example.test", "192.0.2.10", "HEAD")]


def test_cname_outside_scope_does_not_receive_direct_requests(case, monkeypatch):
    def request(self, host, address, method, path):
        assert host == "dns.google"
        answer = {"Status": 0, "Answer": [
            {"type": 5, "name": "www.example.test.", "data": "external.test."},
            {"type": 1, "name": "external.test.", "data": "192.0.2.10"}]}
        return 200, [], json.dumps(answer).encode()

    monkeypatch.setattr(Network, "request", request)
    assert run(case, "run", "--mode", "active", "--source", "tls", "--kind", "domain",
               "--seed", "www.example.test") == 1


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_transport_refuses_mutating_methods(case, method):
    network = Network(Scope(case / "scope.json"), "active", lambda: pytest.fail("went past method check"))
    with pytest.raises(ValueError):
        network.request("www.example.test", ip("192.0.2.10"), method, "/")


def test_http_evidence_drops_raw_cookie_and_password():
    raw = b'DB_PASSWORD="example-password-value"'
    facts, sha256, rows, _ = observation("example.test", (200, [
        ("Set-Cookie", "sid=synthetic-cookie-value; Secure")], raw), {"record": "example-password-value"})
    assert sha256 and len(rows) == 2
    # The masked projection (what record() stores and every export reads) carries no raw value; the raw value
    # survives only on the transient _reveal key, which record() strips into the local vault.
    masked = [{key: value for key, value in row.items() if key != "_reveal"} for row in rows]
    serialized = json.dumps([facts, masked])
    assert "example-password-value" not in serialized
    assert "synthetic-cookie-value" not in serialized
    assert any(row["_reveal"]["value"] == "example-password-value" for row in rows)


def test_masked_pipeline_and_triage(case, monkeypatch, capsys):
    secret = "synthetic-opaque-credential-32"
    raw = json.dumps([{"RuleID": "fixture", "Secret": secret, "File": f"config/{secret}",
                       "Commit": "a" * 40, "Author": "analyst", "Date": "2026-01-01",
                       "Match": secret}]).encode()
    monkeypatch.setattr(sys, "stdin", type("Stdin", (), {"buffer": io.BytesIO(raw)})())
    assert run(case, "ingest-secrets", "--kind", "domain", "--seed", "example.test", "--platform",
               "github", "--locator", f"org/{secret}", "--format", "gitleaks") == 0
    result = json.loads(capsys.readouterr().out)
    finding, = result["findings"]
    assert run(case, "triage", finding, "confirmed_exposure", "--escalate") == 0
    assert run(case, "infer", "--kind", "ip", "--seed", "192.0.2.10", "--related", result["artifact"],
               "--category", "infrastructure_link") == 0
    output = capsys.readouterr().out.splitlines()
    inferred, = json.loads(output[1])["findings"]
    assert run(case, "triage", inferred, "confirmed_exposure", "--escalate") == 1
    state = "\n".join((case / path).read_text() for path in ("planner.json", "findings.json"))
    assert secret not in state
    assert "synt********32" in state
    assert digest(raw) in state
    assert "analyst" in state
    assert json.loads(output[0])["ir_escalated"] is True
