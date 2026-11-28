import base64
import hashlib
import json
from urllib.parse import parse_qs, urlsplit

import pytest

import ghostrecon
from harness.collectors import infra_history
from harness.recon import Network
from harness.scope import Scope
from harness.state import Investigation


def command(state, *args):
    return ghostrecon.main(["--state-dir", str(state), *args])


def write_scope(path):
    path.write_text(json.dumps({"investigation": "fixture", "allow": [], "exclude": []}))


def response(payload):
    return 200, [("Content-Type", "application/json")], json.dumps(payload).encode()


def sha256(exchange):
    status, headers, body = exchange
    return hashlib.sha256(json.dumps([status, headers]).encode("ascii") + b"\n" + body).hexdigest()


def test_pdns_observations_and_case_overlaps(tmp_path, monkeypatch, capsys):
    assert command(tmp_path, "case", "create", "campaign", "--type", "cti-campaign") == 0
    assert command(tmp_path, "case", "create", "client", "--type", "client-surface") == 0
    capsys.readouterr()
    seen = []
    dns_calls = []
    exchanges = {}
    token = "fixture-otx-credential-do-not-store"
    monkeypatch.delenv("OTX_API_KEY", raising=False)

    def provider_address(self, host, subject):
        dns_calls.append((host, subject))
        return "1.1.1.1"

    def request(self, host, address, method, path, **kwargs):
        assert self.mode == "passive"
        assert (host, address, method) == (infra_history.OTX, "1.1.1.1", "GET")
        target = path.split("/")[5]
        assert path == f"/api/v1/indicators/domain/{target}/passive_dns"
        seen.append(kwargs)
        record = {"hostname": f"Edge.{target.upper()}.", "record_type": "A", "address": "8.8.4.4",
                  "first": "2024-06-01T10:30:00Z", "last": "2024-07-01T10:30:00Z", "api_key": token}
        exchange = response({"passive_dns": [record, record, {
            **record, "record_type": "CNAME", "address": "Shared.example.org.",
        }, {
            **record, "record_type": "AAAA", "address": "2001:4860:4860::8888",
        }, {
            **record, "record_type": "A", "address": "2001:4860:4860::8888",
        }, {
            **record, "hostname": "not-in-scope.test",
        }, {
            **record, "record_type": "TXT", "address": token,
        }]})
        exchanges[target] = exchange
        return exchange

    monkeypatch.setattr(Network, "provider_address", provider_address)
    monkeypatch.setattr(Network, "request", request)
    for slug in ("campaign", "client"):
        target = slug + ".example.org"
        assert command(tmp_path, "collect", "--tool", "pdns", "--target", target, "--case", slug) == 0
        result = json.loads(capsys.readouterr().out)
        directory = tmp_path / "cases" / slug
        artifact = Investigation(directory, named=True).planner["artifacts"][result["artifact"]]
        assert artifact["confidence"] == "confirmed"
        assert artifact["sha256_of_evidence"] == sha256(exchanges[target])
        assert artifact["facts"]["records"] == [
            {"name": f"edge.{target}", "type": kind, "value": value,
             "first_seen": "2024-06-01T10:30:00+00:00", "last_seen": "2024-07-01T10:30:00+00:00"}
            for kind, value in [("A", "8.8.4.4"), ("AAAA", "2001:4860:4860::8888"),
                                ("CNAME", "shared.example.org")]
        ]
        assert token not in directory.joinpath("planner.json").read_text()
        assert result["findings"] == []
        monkeypatch.setenv("OTX_API_KEY", token)
    assert seen == [{}, {"provider_credential": token}]
    assert dns_calls == [(infra_history.OTX, "campaign.example.org"), (infra_history.OTX, "client.example.org")]
    assert command(tmp_path, "overlaps", "--case", "client") == 0
    alerts = json.loads(capsys.readouterr().out)
    assert {row["indicator_value"] for row in alerts} == {"8.8.4.4", "shared.example.org", "2001:4860:4860::8888"}
    assert all(row["left_evidence_sha256"] == sha256(exchanges["campaign.example.org"]) and
               row["right_evidence_sha256"] == sha256(exchanges["client.example.org"]) for row in alerts)
    assert command(tmp_path, "collect", "--tool", "pdns", "--target", "example.org", "--mode", "active") == 1
    assert len(seen) == 2


def test_cert_pivot_skips_with_incomplete_configuration(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("CENSYS_API_ID", "fixture-censys-id")
    monkeypatch.delenv("CENSYS_API_SECRET", raising=False)

    def blocked(*args, **kwargs):
        pytest.fail("An unconfigured collector must not enter the network transport")

    monkeypatch.setattr(Network, "provider_address", blocked)
    assert command(tmp_path, "collect", "--tool", "cert-pivot", "--target", "a" * 64) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "skipped"
    assert "CENSYS_API_ID" in result["message"] and "CENSYS_API_SECRET" in result["message"]
    assert not (tmp_path / "planner.json").exists()


def test_cert_pivot_projects_matching_hosts_and_services(tmp_path, monkeypatch, capsys):
    write_scope(tmp_path / "scope.json")
    api_id, secret = "fixture-censys-id", "fixture-censys-secret"
    monkeypatch.setenv("CENSYS_API_ID", api_id)
    monkeypatch.setenv("CENSYS_API_SECRET", secret)
    token = base64.b64encode(f"{api_id}:{secret}".encode()).decode()
    fingerprint = "ab" * 32
    exchange = response({"result": {"hits": [
        {"ip": "2001:4860:4860:0:0:0:0:8844", "services": [
            {"port": 443, "service_name": "HTTP", "transport_protocol": "TCP", "banner": secret},
            {"port": 70000, "service_name": "HTTP", "transport_protocol": "TCP"},
        ]},
        {"ip": "bad.example.org"},
    ]}})

    def provider_address(self, host, subject):
        assert (self.mode, host, subject) == ("passive", infra_history.CENSYS, fingerprint)
        return "1.1.1.1"

    def request(self, host, address, method, path, *, provider_credential):
        assert (host, address, method, provider_credential) == (
            infra_history.CENSYS, "1.1.1.1", "GET", "Basic " + token)
        url = urlsplit(path)
        query = parse_qs(url.query)
        assert url.path == "/api/v2/hosts/search" and query["per_page"] == ["20"]
        assert f'.leaf_data.fingerprint = "{fingerprint}"' in query["q"][0]
        assert f'.public_key.fingerprint = "{fingerprint}"' in query["q"][0]
        return exchange

    monkeypatch.setattr(Network, "provider_address", provider_address)
    monkeypatch.setattr(Network, "request", request)
    assert command(tmp_path, "collect", "--tool", "cert-pivot", "--target", fingerprint.upper()) == 0
    result = json.loads(capsys.readouterr().out)
    artifact = Investigation(tmp_path).planner["artifacts"][result["artifact"]]
    assert artifact["confidence"] == "confirmed" and artifact["sha256_of_evidence"] == sha256(exchange)
    assert artifact["facts"]["matched_fingerprint"] == fingerprint
    assert artifact["facts"]["matches"] == [{
        "ip": "2001:4860:4860::8844", "host_services": [
            {"port": 443, "service_name": "HTTP", "transport_protocol": "TCP"},
        ],
    }]
    assert result["findings"] == []
    assert not any(value in (tmp_path / "planner.json").read_text() for value in (api_id, secret, token))


def test_credentials_restricted_to_fixed_passive_provider_gets(tmp_path, monkeypatch):
    from unittest.mock import MagicMock

    mock = MagicMock()
    conn = mock.return_value.__enter__.return_value
    conn.getresponse.return_value.__enter__.return_value.read1.return_value = b""
    monkeypatch.setattr("harness.recon.PinnedHTTPS", mock)
    marks = []
    write_scope(tmp_path / "scope.json")
    scope = Scope(tmp_path / "scope.json")
    passive = Network(scope, "passive", lambda: marks.append(True))
    active = Network(scope, "active", lambda: marks.append(True))
    otx_path = "/api/v1/indicators/domain/example.org/passive_dns"
    cen_path = "/api/v2/hosts/search?q=fixture"
    for network, host, method, path, credential in [
        (active, infra_history.OTX, "GET", otx_path, "fixture"),
        (passive, infra_history.OTX, "HEAD", otx_path, "fixture"),
        (passive, infra_history.OTX, "GET", otx_path, "fixture\r\ninject"),
        (passive, infra_history.OTX, "GET", "/different", "fixture"),
        (passive, "example.org", "GET", cen_path, "Basic Zml4dHVyZQ=="),
    ]:
        with pytest.raises(ValueError):
            network.request(host, "1.1.1.1", method, path, provider_credential=credential)
    assert not marks
    mock.assert_not_called()
    passive.request(infra_history.OTX, "1.1.1.1", "GET", otx_path, provider_credential="fixture")
    assert conn.request.call_args.kwargs["headers"]["X-OTX-API-KEY"] == "fixture"
    passive.request(infra_history.CENSYS, "1.1.1.1", "GET", cen_path, provider_credential="Basic Zml4dHVyZQ==")
    assert conn.request.call_args.kwargs["headers"]["Authorization"] == "Basic Zml4dHVyZQ=="
