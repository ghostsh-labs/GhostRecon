
import io
import json
import subprocess
import sys

import pytest

import ghostrecon
from harness.recon import Network
from harness.reasoning import TURN_BYTES
from harness.secrets import digest
from harness.state import Investigation


def run(case, *args):
    return ghostrecon.main(["--state-dir", str(case), *args])


def feed(monkeypatch, value):
    raw = value if isinstance(value, bytes) else json.dumps(value).encode()
    monkeypatch.setattr(sys, "stdin", type("Input", (), {"buffer": io.BytesIO(raw)})())
    return raw


def result(capsys):
    return json.loads(capsys.readouterr().out)


def blocked(*args, **kwargs):
    pytest.fail("Unexpected network request or subprocess")


@pytest.fixture
def state(tmp_path, monkeypatch):
    (tmp_path / "scope.json").write_text(json.dumps({"investigation": "fixture",
        "allow": ["*.example.test"], "exclude": ["excluded.example.test", "9.9.9.9"]}))
    monkeypatch.setattr(ghostrecon, "rate_limit", lambda *args, **kwargs: lambda: None)
    monkeypatch.setattr(subprocess, "run", blocked)
    return tmp_path


def test_trufflehog_masks_raw_and_composite_and_preserves_provenance(state, monkeypatch, capsys):
    monkeypatch.setattr(Network, "request", blocked)
    secret = "opaque-fixture-material-value"
    companion = "second-fixture-secret-value"
    report = {
        "SourceMetadata": {"Data": {"Git": {
            "commit": "f" * 40, "file": f"config/{companion}/service.env",
            "email": "reviewer@example.test", "repository": "https://github.com/example/repo",
            "timestamp": "2026-10-15 00:00:00Z",
        }}},
        "DetectorName": "AWS", "Verified": False, "Raw": secret, "RawV2": secret + companion,
        "Redacted": secret,
    }
    raw = feed(monkeypatch, json.dumps(report).encode() + b"\n")
    args = ("collect", "--tool", "trufflehog", "--target", "example.test", "--stdin")
    assert run(state, *args) == 0
    output = result(capsys)
    db = Investigation(state)
    finding, = (db.findings["findings"][key] for key in output["findings"])
    evidence = db.planner["artifacts"][finding["artifact"]]
    assert finding["status"] == "unverified"
    assert evidence["masked_preview"] == "opaq********ue"
    assert evidence["secret_type"] == "AWS"
    assert evidence["repo_or_url"] == "https://github.com/example/repo"
    assert evidence["file_path"] == "config/[redacted]/service.env"
    assert evidence["commit_sha"] == "f" * 40
    assert evidence["sha256_of_evidence"] == digest(raw)
    saved = (state / "planner.json").read_text()
    assert secret not in saved and companion not in saved
    feed(monkeypatch, {**report, "Verified": True})
    assert run(state, *args) == 1
    assert (state / "planner.json").read_text() == saved
    assert run(state, "run", "--dry-run", "--preset", "cloud-and-code-leaks") == 0
    planner = json.dumps(result(capsys)["context"])
    assert secret not in planner and companion not in planner and len(planner.encode()) < TURN_BYTES


@pytest.mark.parametrize("raw", [
    b"www.example.test (FQDN) --> a_record --> 1.1.1.1 (IPAddress)\n"
    b"13335 (ASN) --> announces --> 1.1.1.0/24 (Netblock)\n"
    b"FQDN: excluded.example.test\nFQDN: outside.test\n",
    b'{"name":"www.example.test","domain":"example.test","addresses":'
    b'[{"ip":"1.1.1.1","cidr":"1.1.1.8/24","asn":13335}]}\n'
    b'{"type":"FQDN","value":"outside.test"}\n',
])
def test_amass_formats_project_only_evidenced_indicators(state, monkeypatch, capsys, raw):
    monkeypatch.setattr(Network, "request", blocked)
    feed(monkeypatch, raw)
    assert run(state, "collect", "--tool", "amass", "--target", "example.test", "--stdin") == 0
    output = result(capsys)
    record = Investigation(state).planner["artifacts"][output["artifact"]]
    assert record["confidence"] == "confirmed" and record["sha256_of_evidence"] == digest(raw)
    assert {(item["kind"], item["value"]) for item in record["facts"]["indicators"]} == {
        ("asn", "AS13335"), ("cidr", "1.1.1.0/24"), ("domain", "www.example.test"), ("ip", "1.1.1.1"),
    }


def test_cloud_enum_keeps_storage_metadata_and_unverified_triage(state, monkeypatch, capsys):
    monkeypatch.setattr(Network, "request", blocked)
    raw = (
        b"\x1b[1m\x1b[92mOPEN S3 BUCKET: https://public-fixture.s3.amazonaws.com/\x1b[0m\n"
        b"   ->https://public-fixture.s3.amazonaws.com/unprojected-file\n"
        b"Protected S3 Bucket: https://s3.amazonaws.com/protected-fixture/\n"
        b"OPEN AZURE CONTAINER: https://fixture.blob.core.windows.net/public/?restype=container&comp=list\n"
        b"Azure Web App: https://fixture.azurewebsites.net/\n"
        b'{"msg":"Protected Google Bucket","target":"https://storage.googleapis.com/private-fixture","access":"protected"}\n'
    )
    feed(monkeypatch, raw)
    assert run(state, "collect", "--tool", "cloud_enum", "--target", "example.test", "--stdin") == 0
    output = result(capsys)
    db = Investigation(state)
    record = db.planner["artifacts"][output["artifact"]]
    assert record["sha256_of_evidence"] == digest(raw)
    assert record["confidence"] == "confirmed"
    assert len(record["facts"]["cloud_assets"]) == 5
    assert len(output["findings"]) == 2
    for key in output["findings"]:
        finding = db.findings["findings"][key]
        candidate = db.planner["artifacts"][finding["artifact"]]
        assert finding["status"] == "unverified"
        assert candidate["confidence"] == "inferred" and candidate["related"] == output["artifact"]
    saved = (state / "planner.json").read_text()
    assert "unprojected-file" not in saved and "restype" not in saved


def test_dnstwist_retains_registered_lookalikes_and_shares_ip_mx(state, monkeypatch, capsys):
    monkeypatch.setattr(Network, "request", blocked)
    for slug, kind in (("campaign", "cti-campaign"), ("surface", "client-surface")):
        assert run(state, "case", "create", slug, "--type", kind) == 0
        result(capsys)
    feed(monkeypatch, {"indicators": [{"kind": "domain", "value": "mx.shared.test"},
                                     {"kind": "ip", "value": "1.1.1.1"}]})
    assert run(state, "ingest-intel", "--case", "surface", "--kind", "domain", "--seed", "example.test",
               "--source", "infrastructure", "--platform", "licensed_feed", "--locator", "fixture") == 0
    result(capsys)
    raw = feed(monkeypatch, [
        {"fuzzer": "*original", "domain": "example.test", "dns_a": ["1.1.1.1"]},
        {"fuzzer": "omission", "domain": "exaple.test", "dns_a": ["1.1.1.1"], "dns_mx": ["10 MX.SHARED.TEST."]},
        {"fuzzer": "replacement", "domain": "exampl.test", "dns_mx": ["!ServFail"]},
    ])
    assert run(state, "collect", "--case", "campaign", "--tool", "dnstwist", "--target", "example.test",
               "--stdin") == 0
    output = result(capsys)
    db = Investigation(state / "cases" / "campaign", named=True)
    record = db.planner["artifacts"][output["artifact"]]
    assert record["sha256_of_evidence"] == digest(raw)
    assert record["facts"]["lookalikes"] == [{"domain": "exaple.test", "addresses": ["1.1.1.1"],
                                               "mx": ["mx.shared.test"]}]
    assert run(state, "overlaps", "--case", "campaign") == 0
    assert {(alert["indicator_type"], alert["indicator_value"]) for alert in result(capsys)} == {
        ("domain", "mx.shared.test"), ("ip", "1.1.1.1"),
    }


def test_httpx_import_checks_guarded_cname_and_masks_output(state, monkeypatch, capsys):
    hostname, address = "www.example.test", "1.1.1.1"
    aliases = ["outside.test", "edge.example.test", "edge.example.test"]
    addresses = [address, "1.0.0.1", address]

    def request(self, host, address, method, path):
        assert (host, method) == ("dns.google", "GET")
        alias, answer = aliases.pop(0), addresses.pop(0)
        return 200, [], json.dumps({"Status": 0, "Answer": [
            {"type": 5, "name": hostname + ".", "data": alias + "."},
            {"type": 1, "name": alias + ".", "data": answer},
        ]}).encode()

    monkeypatch.setattr(Network, "request", request)
    data = {"url": f"https://{hostname}/", "host_ip": address, "status_code": 200,
            "title": "Fixtures password=hidden-value", "tech": ["nginx", "HTML5"],
            "tls": {"subject_an": ["*.example.test", hostname], "fingerprint_hash": {"sha256": "B" * 64}}}
    args = ("collect", "--mode", "active", "--tool", "httpx", "--target", hostname, "--stdin")
    for expected in (1, 1, 0):
        raw = feed(monkeypatch, data)
        assert run(state, *args) == expected
    output = result(capsys)
    row = Investigation(state).planner["artifacts"][output["artifact"]]
    assert row["sha256_of_evidence"] == digest(raw)
    assert row["facts"]["observations"] == [{"address": address, "http_status": 200,
        "title": "Fixtures [redacted]", "technologies": ["HTML5", "nginx"],
        "sans": ["*.example.test", hostname], "certificate_sha256": "b" * 64}]
    assert "hidden-value" not in (state / "planner.json").read_text()
    assert not aliases


@pytest.mark.parametrize("skill", [
    "passive-footprint-chain", "cloud-and-code-leaks", "brand-and-domain-monitoring",
    "ioc-and-stix-correlation", "active-surface-verification",
])
def test_modular_presets_remain_within_prompt_ceiling(state, capsys, skill):
    assert run(state, "run", "--preset", skill, "--dry-run") == 0
    context = result(capsys)["context"]
    assert context["playbook"].startswith(f"# {skill}")
    assert len(context["playbook"].splitlines()) < 60
    assert len(json.dumps(context, ensure_ascii=True).encode()) < TURN_BYTES
