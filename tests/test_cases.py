
import io
import json
import sys

import ghostrecon
from harness import overlaps
from harness.state import Investigation


def call(state, *args):
    return ghostrecon.main(["--state-dir", str(state), *args])


def result(capsys):
    return json.loads(capsys.readouterr().out)


def feed(monkeypatch, payload):
    raw = json.dumps(payload).encode() if isinstance(payload, dict) else payload
    monkeypatch.setattr(sys, "stdin", type("Input", (), {"buffer": io.BytesIO(raw)})())


def test_case_create_use_list_and_isolation(tmp_path, monkeypatch, capsys):
    args = ("case", "create", "daily-cti", "--type", "cti-campaign", "--title", "Daily CTI",
            "--description", "Internal investigation", "--tag", "ioc")
    assert call(tmp_path, *args) == 0
    campaign = result(capsys)
    assert campaign["case_type"] == "cti-campaign" and campaign["tags"] == ["ioc"]
    assert campaign["title"] == "Daily CTI" and campaign["created_at"] == campaign["updated_at"]
    assert call(tmp_path, "case", "create", "client-a", "--type", "client-surface") == 0
    result(capsys)
    assert call(tmp_path, "case", "create", "../escape", "--type", "client-surface") == 1
    assert call(tmp_path, "case", "list") == 0
    assert [item["slug"] for item in result(capsys)] == ["client-a", "daily-cti"]
    assert call(tmp_path, "case", "use", "daily-cti") == 0
    result(capsys)
    assert json.loads((tmp_path / "active_case.json").read_text()) == {"slug": "daily-cti"}
    assert call(tmp_path, "status") == 0
    assert result(capsys)["planner"]["artifacts"] == {}
    feed(monkeypatch, b"password=fixture-credential-value")
    assert call(tmp_path, "ingest-secrets", "--kind", "domain", "--seed", "example.test",
                "--platform", "local", "--locator", "fixture") == 0
    result(capsys)
    root = tmp_path / "cases"
    for name in ("scope.json", "planner.json", "exposures.json", "layout.json"):
        assert (root / "daily-cti" / name).exists()
    assert not (tmp_path / "findings.json").exists()
    assert len(Investigation(root / "daily-cti", named=True).findings["findings"]) == 1
    assert Investigation(root / "client-a", named=True).findings["findings"] == {}
    assert call(tmp_path, "status", "--case", "client-a") == 0
    assert result(capsys)["planner"]["artifacts"] == {}
    assert json.loads((tmp_path / "active_case.json").read_text()) == {"slug": "daily-cti"}
    assert call(tmp_path, "--case", "legacy", "status") == 0
    assert result(capsys)["findings"] == {}


def test_cross_case_overlap_persists_only_nonsecret_confirmed_evidence(tmp_path, monkeypatch, capsys):
    ids = {}
    for name, case_type, domain in (("campaign", "cti-campaign", "CDN.EXAMPLE.TEST."),
                                     ("client", "client-surface", "cdn.example.test")):
        assert call(tmp_path, "case", "create", name, "--type", case_type) == 0
        result(capsys)
        feed(monkeypatch, {"indicators": [{"kind": "domain", "value": domain}], "record_count": len(name)})
        assert call(tmp_path, "ingest-intel", "--case", name, "--kind", "domain", "--seed", "example.test",
                    "--platform", "licensed_feed", "--locator", "fixture", "--source", "infrastructure") == 0
        ids[name] = result(capsys)["artifact"]
    alerts = json.loads((tmp_path / "overlaps.json").read_text())
    assert len(alerts) == 1
    match = alerts[0]
    assert (match["left_case"], match["right_case"], match["indicator_value"]) == (
        "campaign", "client", "cdn.example.test")
    assert match["left_artifact"] == ids["campaign"] and match["right_artifact"] == ids["client"]
    assert match["left_evidence_sha256"] != match["right_evidence_sha256"]

    assert call(tmp_path, "infer", "--case", "client", "--kind", "domain", "--seed", "inferred.example.test",
                "--related", ids["client"], "--category", "infrastructure_link") == 0
    result(capsys)
    feed(monkeypatch, b"password=fixture-opaque-shared-secret")
    assert call(tmp_path, "ingest-secrets", "--case", "client", "--kind", "domain", "--seed", "example.test",
                "--platform", "local", "--locator", "fixture") == 0
    result(capsys)
    assert call(tmp_path, "overlaps", "--case", "campaign") == 0
    assert result(capsys) == alerts


def test_overlap_normalization():
    assert overlaps.canonical("domain", "CDN.Example.test.") == ("domain", "cdn.example.test")
    assert overlaps.canonical("ip", "::ffff:1.1.1.1") == ("ip", "1.1.1.1")
    assert overlaps.canonical("cidr", "1.1.1.9/24") == ("cidr", "1.1.1.0/24")
    assert overlaps.canonical("asn", "AS00042") == ("asn", "AS42")
    assert overlaps.canonical("repository", "github:OWNER/Repo") == ("repository", "github:owner/repo")
    assert overlaps.canonical("repository", "github:owner/ghp_123456789012345678") is None
