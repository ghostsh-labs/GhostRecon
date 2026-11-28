
import io
import json
import socket
import sys
from uuid import UUID

import pytest

import ghostrecon
from harness.pivots import certificate_pivots, mmh3_favicon_hash
from harness.recon import Network
from harness.secrets import digest

TENANT = "a4b463ed-1aa2-4b03-87c9-62c57a6b0c76"


def run(state, *args):
    return ghostrecon.main(["--state-dir", str(state), *args])


def output(capsys):
    return json.loads(capsys.readouterr().out)


def feed(monkeypatch, value):
    raw = json.dumps(value).encode()
    monkeypatch.setattr(sys, "stdin", type("Input", (), {"buffer": io.BytesIO(raw)})())
    return raw


def scope(path):
    (path / "scope.json").write_text('{"investigation":"test","allow":[],"exclude":[]}')


def test_murmur_favicon_signed_and_wrapped_vectors():
    pairs = [(b"", 0), (b"foo", 851989093), (b"favicon", 1051234394),
             (bytes(range(57)), 459585070), (bytes(range(58)), -280317500),
             (bytes(range(256)), -757223386)]
    for image, expected in pairs:
        assert mmh3_favicon_hash(image) == expected


def test_certificate_pem_der_and_invalid_input():
    import base64

    spki = bytes.fromhex("30063000030200aa")
    tbs = bytes.fromhex("020200a1") + bytes.fromhex("3000") * 4 + spki
    structure = bytes((0x30, len(tbs))) + tbs + bytes.fromhex("3000030200aa")
    der = bytes((0x30, len(structure))) + structure
    pem = b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(der) + b"-----END CERTIFICATE-----\n"
    assert certificate_pivots(der) == certificate_pivots(pem) == {
        "certificate_sha256": digest(der), "tls_spki_sha256": digest(spki), "serial_number": "A1",
    }
    with pytest.raises(ValueError):
        certificate_pivots(der[:-1])


def test_passive_tenant_and_dns_posture(tmp_path, monkeypatch, capsys):
    scope(tmp_path)
    wire = json.dumps({"issuer": f"https://sts.windows.net/{TENANT}/",
                       "cloud_instance_name": "login.microsoftonline.com",
                       "token_endpoint": "https://tenant.example.test/never-visited"}).encode()

    def lookup(host, port, **kwargs):
        assert host == "login.microsoftonline.com"
        return [(None, None, None, None, ("9.9.9.9", port))]

    def request(self, host, address, method, path):
        assert (host, method, path) == (
            "login.microsoftonline.com", "GET", "/tenant.example.test/.well-known/openid-configuration")
        return 200, [], wire

    monkeypatch.setattr(socket, "getaddrinfo", lookup)
    monkeypatch.setattr(Network, "request", request)
    assert run(tmp_path, "collect", "--tool", "tenant", "--target", "tenant.example.test") == 0
    artifact = output(capsys)["artifact"]
    planner = json.loads((tmp_path / "planner.json").read_text())
    assert planner["artifacts"][artifact]["facts"]["tenant_id"] == TENANT
    assert planner["artifacts"][artifact]["sha256_of_evidence"] == digest(
        json.dumps([200, []]).encode() + b"\n" + wire)

    def forbidden(*args, **kwargs):
        pytest.fail("Offline DNS evidence contacted a network source")

    monkeypatch.setattr(Network, "request", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    records = {"records": [
        {"name": "_acme-challenge.tenant.example.test", "type": "TXT", "value": "must-not-be-stored"},
        {"name": "tenant.example.test", "type": "TXT", "value": "MS=must-not-be-stored"},
        {"name": "tenant.example.test", "type": "TXT", "value": "v=spf1 include:spf.example.net -all"},
        {"name": "_dmarc.tenant.example.test", "type": "TXT", "value": "v=DMARC1; p=none; rua=mailto:r@example.test"},
        {"name": "old.tenant.example.test", "type": "CNAME", "value": "former.github.io."},
        {"name": "live.tenant.example.test", "type": "CNAME", "value": "active.azurewebsites.net"},
    ], "resolution": {"former.github.io": "NXDOMAIN", "active.azurewebsites.net": "SERVFAIL"}}
    raw = feed(monkeypatch, records)
    assert run(tmp_path, "collect", "--tool", "tenant", "--target", "tenant.example.test", "--stdin") == 0
    result = output(capsys)
    saved = (tmp_path / "planner.json").read_text()
    planner = json.loads(saved)
    evidence = planner["artifacts"][result["artifact"]]
    assert evidence["sha256_of_evidence"] == digest(raw)
    assert evidence["facts"]["verification_providers"] == ["microsoft"]
    assert evidence["facts"]["spf_includes"] == ["spf.example.net"]
    assert "must-not-be-stored" not in saved
    findings = json.loads((tmp_path / "findings.json").read_text())["findings"]
    assert {row["category"] for row in findings.values()} == {"weak_email_posture", "dangling_dns"}
    assert all(row["status"] == "unverified" and row["run_id"] for row in findings.values())
    assert {planner["artifacts"][row["artifact"]]["confidence"] for row in findings.values()} == {"inferred"}
    assert run(tmp_path, "diff") == 0
    delta = output(capsys)
    assert len(delta["exposures"]["added"]) == 2
    assert delta["run_id"] == evidence["run_id"]


def test_missing_dmarc_requires_included_negative_evidence(tmp_path, monkeypatch, capsys):
    scope(tmp_path)
    args = ("collect", "--tool", "tenant", "--target", "tenant.example.test", "--stdin")
    negative = {"name": "_dmarc.tenant.example.test", "type": "TXT", "status": "NODATA"}
    feed(monkeypatch, {"records": [], "queries": [{**negative, "status": "SERVFAIL"}]})
    assert run(tmp_path, *args) == 0
    assert output(capsys)["findings"] == []
    feed(monkeypatch, {"records": [], "queries": [negative]})
    assert run(tmp_path, *args) == 0
    assert len(output(capsys)["findings"]) == 1
    (tmp_path / "scope.json").write_text(
        '{"investigation":"fixture","allow":[],"exclude":["*.tenant.example.test"]}')
    feed(monkeypatch, {"records": [], "queries": [negative]})
    assert run(tmp_path, *args) == 0
    assert output(capsys)["findings"] == []


def test_diff_reports_changed_evidence_and_clears_new_on_repeat(tmp_path, monkeypatch, capsys):
    args = ("ingest-intel", "--kind", "domain", "--seed", "example.test", "--source", "infrastructure",
            "--platform", "licensed_feed", "--locator", "test")
    values = ("original.example.test", "changed.example.test", "changed.example.test")
    ids = []
    seen = []
    for index, domain in enumerate(values):
        feed(monkeypatch, {"indicators": [{"kind": "domain", "value": domain}]})
        assert run(tmp_path, *args) == 0
        uid = output(capsys)["artifact"]
        ids.append(uid)
        assert run(tmp_path, "diff") == 0
        delta = output(capsys)
        state = json.loads((tmp_path / "planner.json").read_text())["artifacts"]
        seen.append(state[uid]["first_seen"])
        assert state[uid]["is_new"] == (index < 2)
        if index == 0:
            assert delta["artifacts"]["added"][0]["id"] == uid
        elif index == 1:
            assert delta["artifacts"]["changed"][0]["previous_id"] == ids[0]
        else:
            assert delta["artifacts"] == {"added": [], "changed": []}
            assert state[uid]["last_seen"] >= state[uid]["first_seen"]
    assert ids[1] == ids[2] and seen[1] == seen[2]


def create_cases(state, capsys):
    for slug, kind in (("campaign", "cti-campaign"), ("surface", "client-surface")):
        assert run(state, "case", "create", slug, "--type", kind) == 0
        output(capsys)


def test_offline_favicon_and_tenant_overlap(tmp_path, monkeypatch, capsys):
    create_cases(tmp_path, capsys)
    icon = tmp_path / "fixture.ico"
    icon.write_bytes(bytes(range(58)))

    def tenant(self, host, address, method, path):
        assert host == "login.microsoftonline.com"
        return 200, [], json.dumps({"issuer": f"https://sts.windows.net/{TENANT}/"}).encode()

    monkeypatch.setattr(Network, "provider_address", lambda *a: "9.9.9.9")
    monkeypatch.setattr(Network, "request", tenant)
    monkeypatch.setattr(ghostrecon, "rate_limit", lambda *a, **k: lambda: None)
    for slug in ("campaign", "surface"):
        assert run(tmp_path, "hash-artifact", "--case", slug, "--favicon", str(icon)) == 0
        assert output(capsys)["favicon_mmh3"] == -280317500
        assert run(tmp_path, "collect", "--case", slug, "--tool", "tenant",
                   "--target", f"{slug}.example.test") == 0
        output(capsys)
    assert run(tmp_path, "overlaps", "--case", "surface") == 0
    alerts = output(capsys)
    assert {(row["indicator_type"], row["indicator_value"]) for row in alerts} == {
        ("tenant_id", TENANT), ("favicon_mmh3", "-280317500"),
    }
    assert run(tmp_path, "diff", "--case", "surface") == 0
    assert [row["indicator_type"] for row in output(capsys)["overlaps"]["added"]] == ["tenant_id"]


def test_stix_round_trip_confidence_and_cross_case_overlap(tmp_path, monkeypatch, capsys):
    create_cases(tmp_path, capsys)
    feed(monkeypatch, {"indicators": [{"kind": "domain", "value": "shared.example.test"},
                                     {"kind": "ip", "value": "1.1.1.1"},
                                     {"kind": "asn", "value": "AS13335"}]})
    assert run(tmp_path, "ingest-intel", "--case", "campaign", "--kind", "domain", "--seed", "example.test",
               "--source", "infrastructure", "--platform", "licensed_feed", "--locator", "test") == 0
    original = output(capsys)["artifact"]
    assert run(tmp_path, "infer", "--case", "campaign", "--kind", "domain", "--seed", "hypothesis.example.test",
               "--related", original, "--category", "infrastructure_link") == 0
    output(capsys)
    assert run(tmp_path, "export-iocs", "--case", "campaign", "--format", "stix") == 0
    bundle = output(capsys)
    rows = bundle["objects"]
    assert UUID(bundle["id"].split("--")[1]).version == 5
    assert {"domain-name", "ipv4-addr", "autonomous-system", "indicator", "relationship"} <= {
        item["type"] for item in rows
    }
    assert [item["x_ghostrecon_confidence"] for item in rows if item["type"] == "relationship"] == ["inferred"]
    assert run(tmp_path, "export-iocs", "--case", "campaign", "--format", "stix") == 0
    assert output(capsys) == bundle
    path = tmp_path / "export.json"
    bundle["objects"].append({"type": "url", "spec_version": "2.1",
                              "id": "url--d27ca643-735c-4f86-8260-4a317e832e6d",
                              "value": "https://user:fixture-password@unsafe.example.test/?token=fixture-secret"})
    path.write_text(json.dumps(bundle), encoding="utf-8")
    assert run(tmp_path, "import-stix", str(path), "--case", "surface") == 0
    result = output(capsys)
    assert len(result["artifacts"]) == 3 and result["sha256_of_evidence"] == digest(path.read_bytes())
    assert run(tmp_path, "overlaps", "--case", "surface") == 0
    alerts = output(capsys)
    assert {row["indicator_value"] for row in alerts} == {"shared.example.test", "1.1.1.1", "AS13335"}
    saved = (tmp_path / "cases" / "surface" / "planner.json").read_text()
    assert "fixture-password" not in saved and "fixture-secret" not in saved
    planner = json.loads(saved)
    inferred, = result["inferred"]
    linkage = planner["artifacts"][inferred]
    assert linkage["confidence"] == "inferred"
    assert linkage["related"] in result["artifacts"]
    assert "sha256_of_evidence" not in linkage
    seed_id = planner["pivots"][linkage["pivot"]]["seed"]
    assert planner["seeds"][seed_id]["value"] == "hypothesis.example.test"
