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
from harness.scope import Scope, ip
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


def cycle(case, **options):
    return watch.run_watch(case, named=False, scope=Scope(case / "scope.json"), **options)


@pytest.mark.parametrize("written", ["none", "partial", "all"])
def test_watch_restarts_interrupted_append_exactly_once(case, monkeypatch, written):
    monkeypatch.setattr(watch.ct_live, "filter_stream_lines", lambda *a, **kw: (["a.example.test"], [], "fixture"))
    log = case / watch.ALERTS_FILE
    log.write_bytes(b'{"previous":true}\n')
    append = watch.append_alerts

    def interrupt(directory, alerts, offset):
        if written != "none":
            append(directory, alerts, offset)
            if written == "partial":
                log.write_bytes(log.read_bytes()[:-10])
        raise OSError("disk error")

    with monkeypatch.context() as patch:
        patch.setattr(watch, "append_alerts", interrupt)
        with pytest.raises(OSError):
            cycle(case, ct_stream_lines=[])
    assert watch.load_watch_state(case)["health"]["storage"] == "pending"
    result = cycle(case, ct_stream_lines=[])
    assert result["recovered_alerts"] == result["alerts_count"] == 1
    assert result["health"]["storage"] == "saved"
    assert cycle(case, ct_stream_lines=[])["alerts_count"] == 0
    assert [json.loads(line) for line in log.read_bytes().splitlines()] == [{"previous": True}, *result["alerts"]]


@pytest.mark.parametrize("outcome", [False, True, TimeoutError("private endpoint")])
def test_webhook_result_survives_quiet_cycle(case, monkeypatch, outcome):
    def send(url, alerts):
        if isinstance(outcome, Exception):
            raise outcome
        return outcome
    monkeypatch.setattr(watch, "send_webhook", send)
    monkeypatch.setattr(watch.ct_live, "filter_stream_lines", lambda *a, **kw: (["a.example.test"], [], "fixture"))
    result = cycle(case, ct_stream_lines=[], webhook_url="https://example.test/private")
    assert result["health"]["storage"] == "saved"
    assert cycle(case)["health"]["webhook"] == ("delivered" if outcome is True else "failed")
    assert "private" not in (case / watch.STATE_FILE).read_text()


def test_check_failure_preserves_last_success_and_records_skips(case):
    def fail(cmd):
        raise TimeoutError("private error text")
    options = dict(mode="active", reprobe_hosts=["a.example.test", "excluded.example.test"])
    first = cycle(case, execute_command=lambda cmd: {}, **options)
    second = cycle(case, execute_command=fail, **options)
    assert second["health"]["last_success"] == first["health"]["last_success"]
    assert second["failed_checks"] == 1 and second["auto_dispatches"] == 0
    assert [row["status"] for row in second["health"]["checks"]] == ["failed", "skipped"]
    assert "private" not in (case / watch.STATE_FILE).read_text()


def test_failed_provider_persists_health_without_moving_cursor(case, monkeypatch):
    def fail(*a, **kw):
        raise TimeoutError()
    monkeypatch.setattr(watch.ct_live, "poll_delta", fail)
    with pytest.raises(TimeoutError):
        cycle(case, domains=["example.test"])
    state = watch.load_watch_state(case)
    assert state["ct_cursors"] == {}
    assert state["health"]["checks"][0]["status"] == "failed"


def test_each_host_uses_its_own_previous_script_digest(case, monkeypatch):
    hosts = ["a.example.test", "b.example.test"]
    state = watch.load_watch_state(case)
    state["script_digests"] = {h + "/app.js": "old" for h in hosts}
    watch.save_watch_state(case, state)
    monkeypatch.setattr(watch, "current_script_digests", lambda db: {h + "/app.js": "new" for h in hosts})
    options = dict(mode="active", reprobe_hosts=hosts, execute_command=lambda cmd: {})
    result = cycle(case, **options)
    assert [row["target"] for row in result["alerts"]] == [h + "/app.js" for h in hosts]
    assert cycle(case, **options)["alerts_count"] == 0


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
