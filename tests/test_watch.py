"""Continuous first-to-know monitoring: GitHub force-push/public-event secret catching, incremental CT cursors,
CertStream JSONL filtering, and automated delta micro-sweeps."""

import io
import json
import subprocess
import sys
from urllib.parse import parse_qs, urlsplit

import pytest

import ghostrecon
from harness import vault, watch
from harness.collectors import github_events, kali_runner
from harness.recon import Network
from harness.scope import Scope, ip
from harness.secrets import detect, value_hash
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
    assert cycle(case, domains=["example.test"])["failed_checks"] == 1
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
                # The whole payload GitHub sends today: no "forced" flag and no commit list.
                "repository_id": 1,
                "push_id": 2,
                "ref": "refs/heads/main",
                "before": overwritten_sha,
                "head": clean_head_sha,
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
        if path == f"/repos/acme-corp/web-portal/compare/{overwritten_sha}...{clean_head_sha}":
            return 200, [], json.dumps({"status": "diverged", "commits": [{"sha": clean_head_sha}]}).encode()
        if path == f"/repos/acme-corp/web-portal/compare/{clean_head_sha}...{overwritten_sha}":
            return 200, [], json.dumps({"status": "diverged", "commits": [{"sha": overwritten_sha}]}).encode()
        return 404, [], b"{}"

    monkeypatch.setattr(Network, "provider_address", lambda *args: ip("140.82.112.6"))
    monkeypatch.setattr(Network, "request", fake_request)

    assert run(case, "github-events", "--org", "acme-corp") == 0
    out = json.loads(capsys.readouterr().out)
    assert out["etag"] == '"etag-v1"'
    assert out["summary"]["newly_public_repos"] == ["acme-corp/internal-ai-gateway"]
    assert out["summary"]["secret_hits"] == 1
    assert overwritten_sha in out["inspected_commits"]
    assert out["summary"]["force_pushes"] == [
        {"repo": "acme-corp/web-portal", "overwritten_sha": overwritten_sha, "new_head": clean_head_sha}]

    # Secret is masked in planner.json, finding opened, and plaintext retained only in vault.json.
    assert leaked_key not in (case / "planner.json").read_text()
    revealed = vault.get(case, value_hash(leaked_key))
    assert revealed is not None and revealed["value"] == leaked_key

    db = Investigation(case)
    categories = sorted(row["category"] for row in db.findings["findings"].values())
    assert categories == ["leaked_credential", "shadow_it"]


def sha(number):
    return f"{number:040x}"


def push(number, before, head):
    return {"id": str(number), "type": "PushEvent", "repo": {"name": "acme-corp/app"},
            "payload": {"repository_id": 1, "push_id": number, "ref": "refs/heads/main", "before": before, "head": head}}


class GitHub:
    """api.github.com with today's event payloads. ``compares`` maps (base, head) to (status, commit SHAs)."""

    mode = "passive"

    def __init__(self, events, compares=None, limit=None):
        self.events, self.compares, self.limit, self.commits = events, compares or {}, limit, []

    def provider_address(self, *args):
        return "address"

    def fetch(self, host, address, method, path, *, provider_credential=None, etag=None):
        tag = f'"{len(self.events)}"'
        if "/events" in path:
            return (304, [("ETag", tag)], b"") if etag == tag else (
                200, [("ETag", tag)], json.dumps(self.events).encode())
        if "/compare/" in path:
            found = self.compares.get(tuple(path.rsplit("/", 1)[1].split("...")))
            if found is None:
                return 404, [], b"{}"
            return 200, [], json.dumps({"status": found[0], "commits": [{"sha": item} for item in found[1]]}).encode()
        if self.limit is not None and len(self.commits) >= self.limit:
            return 403, [], b"{}"
        self.commits.append(path.rsplit("/", 1)[1])
        return 200, [], json.dumps({"commit": {}, "files": []}).encode()


@pytest.mark.parametrize("status", ["diverged", "behind"])
def test_every_commit_a_force_push_dropped_is_inspected(status):
    old, new = sha(3), sha(9)
    github = GitHub([push(1, old, new)], {(old, new): (status, [new] if status == "diverged" else []),
                                          (new, old): ("diverged", [sha(1), sha(2), old])})
    summary = github_events.collect(github, "acme-corp")[4]
    assert set(github.commits) == {sha(1), sha(2), old, new}
    assert [row["overwritten_sha"] for row in summary["force_pushes"]] == [old]


def test_every_commit_of_an_ordinary_push_is_inspected():
    github = GitHub([push(1, sha(1), sha(4))], {(sha(1), sha(4)): ("ahead", [sha(2), sha(3), sha(4)])})
    summary = github_events.collect(github, "acme-corp")[4]
    assert sorted(github.commits) == [sha(2), sha(3), sha(4)] and summary["force_pushes"] == []


def test_push_github_cannot_compare_still_has_both_ends_inspected():
    github = GitHub([push(1, sha(1), sha(2))])
    summary = github_events.collect(github, "acme-corp")[4]
    assert sorted(github.commits) == [sha(1), sha(2)] and summary["force_pushes"] == []


@pytest.mark.parametrize("limit", [None, 3])
def test_backlog_is_finished_over_later_polls_and_announced_once(limit):
    pushes = [push(n, sha(n + 100), sha(n)) for n in range(1, 21)]
    compares = {(sha(n + 100), sha(n)): ("ahead", [sha(n)]) for n in range(1, 21)}
    compares[sha(101), sha(1)] = ("diverged", [sha(1)])
    github = GitHub([*pushes, {"id": "99", "type": "PublicEvent", "repo": {"name": "acme-corp/opened"}}], compares)
    etag, commits, events, public, forced = None, [], [], [], []
    for _ in range(10):
        if limit:
            github.limit = len(github.commits) + limit  # GitHub starts refusing part-way through every poll
        _, tag, _, inspected, summary, handled = github_events.collect(
            github, "acme-corp", etag=etag, seen_commits=commits, seen_events=events)
        etag = tag or etag
        commits += inspected
        events += handled
        public += summary["newly_public_repos"]
        forced += summary["force_pushes"]
        if not summary["incomplete"]:
            break
    assert {sha(n) for n in range(1, 21)} <= set(commits) and len(commits) == len(set(commits))
    assert public == ["acme-corp/opened"] and len(forced) == 1
    assert github_events.collect(github, "acme-corp", etag=etag)[4]["not_modified"]


def recorder(case):
    def record(kind, value, source, mode, platform, facts, sha256, rows):
        db = Investigation(case)
        result = ghostrecon.observe(db, ghostrecon.pivot(db, kind, value, source, mode), platform, facts, sha256, rows)
        db.save()
        return result
    return record


def fresh_host(network, root, *, after_id=None, known_hosts=()):
    names = ["new.example.test"]
    return {"hostnames": names}, "a" * 64, "api.certspotter.com", "5", [n for n in names if n not in known_hosts]


def test_github_outage_neither_stops_the_watch_nor_loses_the_subdomain_alert(case, monkeypatch):
    def down(*args, **kwargs):
        raise TimeoutError()
    monkeypatch.setattr(watch.ct_live, "poll_delta", fresh_host)
    monkeypatch.setattr(watch.github_events, "collect", down)
    result = cycle(case, domains=["example.test"], orgs=["acme-corp"], record_observation=recorder(case))
    assert result["failed_checks"] == 1
    logged = [json.loads(line) for line in (case / watch.ALERTS_FILE).read_text().splitlines()]
    assert [row["target"] for row in logged] == ["new.example.test"]


def test_alert_is_saved_before_the_follow_up_recon_runs(case, monkeypatch):
    monkeypatch.setattr(watch.ct_live, "poll_delta", fresh_host)

    def killed(command):
        raise KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):
        cycle(case, domains=["example.test"], auto_sweep=True, record_observation=recorder(case), execute_command=killed)
    assert "new.example.test" in (case / watch.ALERTS_FILE).read_text()
    assert cycle(case, domains=["example.test"], record_observation=recorder(case))["alerts_count"] == 0


def test_oidc_permission_line_is_not_a_credential():
    assert list(detect("permissions:\n  id-token: write\n  contents: read")) == []
    assert [value for _, value in detect("id-token: aB3dE5fG7hJ9kL1mN3")] == ["aB3dE5fG7hJ9kL1mN3"]


def test_missing_default_scope_is_created_allowing_nothing(tmp_path, capsys):
    assert run(tmp_path, "scope", "show") == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["allow"] == shown["exclude"] == []
    assert run(tmp_path, "--scope", str(tmp_path / "typo.json"), "scope", "show") == 1


def test_scope_and_case_data_are_never_tracked_by_git():
    if not (ghostrecon.ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    tracked = subprocess.run(["git", "ls-files", "state", "cases"], cwd=ghostrecon.ROOT, capture_output=True,
                             text=True, check=True).stdout
    assert tracked == ""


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
