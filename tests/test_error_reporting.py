import json

import pytest

import ghostrecon
from harness import recon
from harness.collectors import infra_history, ioc_enrich
from harness.recon import Network, ProviderHTTPError
from harness.scope import Scope


@pytest.fixture
def case(tmp_path):
    (tmp_path / "scope.json").write_text(json.dumps({"investigation": "fixture", "allow": [], "exclude": []}))
    return tmp_path


def run(case, *args):
    return ghostrecon.main(["--state-dir", str(case), *args])


def scripted(monkeypatch, replies):
    calls, delays = [], []

    def request(self, host, address, method, path, **kwargs):
        calls.append(path)
        reply = replies[min(len(calls), len(replies)) - 1]
        if isinstance(reply, BaseException):
            raise reply
        return reply

    monkeypatch.setattr(Network, "request", request)
    monkeypatch.setattr(recon.time, "sleep", delays.append)
    return calls, delays


def network(case, mode="passive"):
    return Network(Scope(case / "scope.json"), mode, lambda: None)


def test_fetch_retries_transient_provider_failures(case, monkeypatch):
    calls, delays = scripted(monkeypatch, [TimeoutError(), (502, [], b""), (200, [], b"ok")])
    assert network(case).fetch("crt.sh", "1.1.1.1", "GET", "/")[2] == b"ok"
    assert len(calls) == 3 and delays == list(recon.RETRY_DELAYS)


def test_fetch_bounds_attempts_and_honors_retry_after(case, monkeypatch):
    calls, delays = scripted(monkeypatch, [(503, [], b"")])
    assert network(case).fetch("crt.sh", "1.1.1.1", "GET", "/")[0] == 503
    assert len(calls) == 3

    calls, delays = scripted(monkeypatch, [(429, [("Retry-After", "9")], b""), (200, [], b"")])
    assert network(case).fetch("api.github.com", "1.1.1.1", "GET", "/")[0] == 200
    assert delays == [9]

    calls, delays = scripted(monkeypatch, [(429, [("Retry-After", "3600")], b"")])
    assert network(case).fetch("api.github.com", "1.1.1.1", "GET", "/")[0] == 429
    assert len(calls) == 1 and delays == []

    calls, delays = scripted(monkeypatch, [(404, [], b"")])
    assert network(case).fetch("crt.sh", "1.1.1.1", "GET", "/")[0] == 404
    assert len(calls) == 1


def test_ct_falls_back_to_cert_spotter_when_crtsh_is_down(case, monkeypatch, capsys):
    hosts = []

    def request(self, host, address, method, path, **kwargs):
        hosts.append(host)
        if host == "crt.sh":
            return 502, [], b"<html>Bad Gateway</html>"
        assert host == "api.certspotter.com" and "include_subdomains=true" in path
        return 200, [], json.dumps([{"dns_names": ["www.example.test", "example.test", "other.test"]},
                                    {"dns_names": ["*.api.example.test"]}]).encode()

    monkeypatch.setattr(Network, "provider_address", lambda *args: recon.ip("1.1.1.1"))
    monkeypatch.setattr(Network, "request", request)
    monkeypatch.setattr(recon.time, "sleep", lambda delay: None)
    assert run(case, "run", "--kind", "domain", "--seed", "example.test", "--source", "ct") == 0
    artifact = json.loads(capsys.readouterr().out)["artifact"]
    planner = json.loads((case / "planner.json").read_text())
    assert planner["artifacts"][artifact]["facts"] == ["api.example.test", "example.test", "www.example.test"]
    assert planner["artifacts"][artifact]["source_platform"] == "api.certspotter.com"
    assert hosts == ["crt.sh"] * 3 + ["api.certspotter.com"]


def test_ct_reports_both_providers_when_all_fail(case, monkeypatch, capsys):
    monkeypatch.setattr(Network, "provider_address", lambda *args: recon.ip("1.1.1.1"))
    scripted(monkeypatch, [TimeoutError(), TimeoutError(), TimeoutError(), (429, [], b"")])
    assert run(case, "run", "--kind", "domain", "--seed", "example.test", "--source", "ct") == 1
    error = capsys.readouterr().err
    assert "crt.sh: timed out" in error and "api.certspotter.com returned HTTP 429" in error


def test_slow_providers_get_longer_timeouts():
    assert recon.request_timeout("web.archive.org") >= 30
    assert recon.request_timeout("crt.sh") >= 30
    assert recon.request_timeout("www.example.test") == recon.TIMEOUT


def test_cli_reports_specific_reason_instead_of_generic_rejection(case, capsys):
    assert run(case, "run", "--kind", "domain", "--seed", "invalid", "--source", "ct") == 1
    error = capsys.readouterr().err
    assert error.startswith("GhostRecon: Enter a valid seed for type domain: 'invalid'")
    assert "rejected the operation" not in error

    assert run(case, "run", "--mode", "active", "--kind", "domain", "--seed", "www.example.test",
               "--source", "dns", "--record", "A") == 1
    error = capsys.readouterr().err
    assert "outside investigation scope" in error and "scope add" in error


def test_cli_error_messages_are_scrubbed(case, monkeypatch, capsys):
    token = "ghp_" + "c" * 30

    def fail(args):
        raise ValueError(f"provider echoed {token}")

    monkeypatch.setattr(ghostrecon, "dispatch", fail)
    assert run(case, "status") == 1
    error = capsys.readouterr().err
    assert token not in error and "[redacted]" in error


@pytest.mark.parametrize("error, expected", [
    (TimeoutError(), "Network timeout"),
    (ProviderHTTPError(429, "crt.sh"), "crt.sh returned HTTP 429 (rate limited"),
    (ProviderHTTPError(502, "web.archive.org"), "web.archive.org returned HTTP 502 (provider unavailable"),
    (json.JSONDecodeError("Expecting value", "secret document body", 0), "Invalid JSON input"),
    (KeyError("prefix"), "missing field 'prefix'"),
])
def test_describe_error(error, expected):
    message = ghostrecon.describe_error(error)
    assert expected in message
    assert "secret document body" not in message


def test_unannounced_ip_routing_reports_reason(case, monkeypatch, capsys):
    monkeypatch.setattr(Network, "provider_address", lambda *args: recon.ip("1.1.1.1"))
    scripted(monkeypatch, [(200, [], json.dumps({"data": {"prefix": "", "asns": []}}).encode())])
    assert run(case, "run", "--kind", "ip", "--seed", "203.0.113.9", "--source", "routing") == 1
    assert "no announced prefix" in capsys.readouterr().err


def test_ioc_enrich_keeps_internetdb_when_ip_is_unannounced(case, monkeypatch):
    monkeypatch.setattr(Network, "provider_address", lambda *args: recon.ip("1.1.1.1"))
    calls, _ = scripted(monkeypatch, [
        (200, [], json.dumps({"ip": "8.8.4.4", "ports": [443], "hostnames": [], "tags": []}).encode()),
        (200, [], json.dumps({"data": {"prefix": "", "asns": []}}).encode()),
    ])
    records = ioc_enrich.collect(network(case), "8.8.4.4", "8.8.4.4")
    assert len(records) == 1 and records[0][0]["ports"] == [443]
    assert len(calls) == 2


def test_anonymous_otx_quota_explains_api_key(case, monkeypatch, capsys):
    monkeypatch.delenv("OTX_API_KEY", raising=False)
    monkeypatch.setattr(Network, "provider_address", lambda *args: recon.ip("1.1.1.1"))
    calls, delays = scripted(monkeypatch, [(429, [], b'{"detail": "Anonymous access is limited"}')])
    assert run(case, "collect", "--tool", "pdns", "--target", "example.test") == 1
    assert "OTX_API_KEY" in capsys.readouterr().err
    assert len(calls) == 1 and delays == []
    assert infra_history.OTX in recon.SLOW_PROVIDERS
