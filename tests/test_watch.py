"""Continuous first-to-know monitoring: GitHub force-push/public-event secret catching, incremental CT cursors,
CertStream JSONL filtering, and automated delta micro-sweeps."""

import io
import json
import sys
from urllib.parse import parse_qs, urlsplit

import pytest

import ghostrecon
from harness import vault, watch
from harness.collectors import kali_runner
from harness.recon import Network
from harness.scope import ip
from harness.secrets import value_hash
from harness.state import Investigation


@pytest.fixture
def case(tmp_path, monkeypatch):
    (tmp_path / "scope.json").write_text(json.dumps({
        "investigation": "fixture",
        "allow": ["example.test", "*.example.test"],
        "exclude": ["excluded.example.test"],
    }))
    monkeypatch.setattr(ghostrecon, "rate_limit", lambda *args, **kwargs: lambda: None)
    monkeypatch.setattr(kali_runner, "locate", lambda name: None)
    return tmp_path


def run(case, *args):
    return ghostrecon.main(["--state-dir", str(case), *args])


def test_github_events_catches_force_pushed_overwritten_secret_and_newly_public_repo(case, monkeypatch, capsys):
    leaked_key = "sk-ant-api03-" + "F1o2R3c4E5p6U7s8H9e0D1s2E3c4R5e6"
    overwritten_sha = "a" * 40
    clean_head_sha = "b" * 40

    events_payload = [
        {
            "id": "9001",
            "type": "PublicEvent",
            "repo": {"name": "acme-corp/internal-ai-gateway"},
            "payload": {},
        },
        {
            "id": "9002",
            "type": "PushEvent",
            "repo": {"name": "acme-corp/web-portal"},
            "payload": {
                "forced": True,
                "before": overwritten_sha,
                "head": clean_head_sha,
                "commits": [],
            },
        },
    ]

    commits = {
        f"/repos/acme-corp/web-portal/commits/{overwritten_sha}": {
            "sha": overwritten_sha,
            "author": {"login": "dev-alice"},
            "commit": {"author": {"date": "2026-12-12T10:00:00Z"}},
            "files": [
                {
                    "filename": ".env.production",
                    "patch": f"@@ -0,0 +1,2 @@\n+ANTHROPIC_API_KEY={leaked_key}\n+NODE_ENV=production",
                }
            ],
        },
        f"/repos/acme-corp/web-portal/commits/{clean_head_sha}": {
            "sha": clean_head_sha,
            "author": {"login": "dev-alice"},
            "commit": {"author": {"date": "2026-12-12T10:02:00Z"}},
            "files": [{"filename": "README.md", "patch": "@@ -1 +1 @@\n-old\n+clean"}],
        },
    }

    def fake_request(self, host, address, method, path, *, provider_credential=None, etag=None):
        assert host == "api.github.com" and method == "GET"
        if path.startswith("/orgs/acme-corp/events"):
            if etag == '"etag-v1"':
                return 304, [("ETag", '"etag-v1"')], b""
            return 200, [("ETag", '"etag-v1"')], json.dumps(events_payload).encode()
        if path in commits:
            return 200, [], json.dumps(commits[path]).encode()
        return 404, [], b"{}"

    monkeypatch.setattr(Network, "provider_address", lambda *args: ip("140.82.112.6"))
    monkeypatch.setattr(Network, "request", fake_request)

    assert run(case, "github-events", "--org", "acme-corp") == 0
    out = json.loads(capsys.readouterr().out)
    assert out["etag"] == '"etag-v1"'
    assert out["summary"]["newly_public_repos"] == ["acme-corp/internal-ai-gateway"]
    assert out["summary"]["secret_hits"] == 1
    assert overwritten_sha in out["inspected_commits"]

    # Secret is masked in planner.json, finding opened, and plaintext retained only in vault.json.
    assert leaked_key not in (case / "planner.json").read_text()
    revealed = vault.get(case, value_hash(leaked_key))
    assert revealed is not None and revealed["value"] == leaked_key

    db = Investigation(case)
    categories = sorted(row["category"] for row in db.findings["findings"].values())
    assert categories == ["leaked_credential", "shadow_it"]


def test_watch_ct_cursor_certstream_and_auto_sweep_delta_alerts(case, monkeypatch, capsys):
    issuances_by_cursor = {
        "": [
            {"id": "101", "dns_names": ["www.example.test", "excluded.example.test"]},
            {"id": "102", "dns_names": ["shadow-llm.example.test"]},
        ],
        "102": [
            {"id": "103", "dns_names": ["mcp-edge.example.test"]},
        ],
    }

    def fake_request(self, host, address, method, path, **kwargs):
        if host == "api.certspotter.com":
            after = parse_qs(urlsplit(path).query).get("after", [""])[0]
            return 200, [], json.dumps(issuances_by_cursor.get(after, [])).encode()
        if host == "dns.google":
            name = parse_qs(urlsplit(path).query)["name"][0].rstrip(".")
            kind = parse_qs(urlsplit(path).query)["type"][0]
            rows = [{"name": name + ".", "type": 1, "data": "93.184.215.14"}] if kind == "A" else []
            return 200, [], json.dumps({"Status": 0, "Answer": rows}).encode()
        return 404, [], b""

    monkeypatch.setattr(Network, "provider_address", lambda *args: ip("198.51.100.20"))
    monkeypatch.setattr(Network, "request", fake_request)

    stream_payload = "\n".join([
        json.dumps({"message_type": "certificate_update",
                    "data": {"leaf_cert": {"all_domains": ["stream-api.example.test", "acme-sso-login.evil.test"]}}}),
    ]).encode()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(stream_payload), encoding="utf-8"))

    # Cycle 1: consumes --ct-stdin stream + Cert Spotter initial batch, runs passive auto-sweep on new subdomains.
    assert run(case, "watch", "--domain", "example.test", "--brand", "acme", "--ct-stdin",
               "--auto-sweep", "--max-cycles", "1", "--quiet") == 0
    first = json.loads(capsys.readouterr().out)
    alert_targets = {(a["type"], a["target"]) for a in first["alerts"]}
    assert ("new_subdomain", "stream-api.example.test") in alert_targets
    assert ("new_subdomain", "shadow-llm.example.test") in alert_targets
    assert ("lookalike_certificate", "acme-sso-login.evil.test") in alert_targets
    assert ("new_subdomain", "excluded.example.test") not in alert_targets
    assert first["auto_dispatches"] >= 4  # dnsx + takeover per new subdomain

    state = watch.load_watch_state(case)
    assert state["ct_cursors"]["example.test"] == "102"

    # Cycle 2: uses saved cursor "102", only alerts on newly minted "mcp-edge.example.test".
    assert run(case, "watch", "--domain", "example.test", "--max-cycles", "1", "--quiet") == 0
    second = json.loads(capsys.readouterr().out)
    assert [(a["type"], a["target"]) for a in second["alerts"]] == [("new_subdomain", "mcp-edge.example.test")]
    assert (case / "alerts.jsonl").exists()
