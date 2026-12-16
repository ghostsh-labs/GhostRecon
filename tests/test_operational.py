
import json
import socket
import subprocess

import pytest

import ghostrecon
from harness import reasoning, recon
from harness.collectors import github_leaks
from harness.recon import Network


@pytest.fixture
def case(tmp_path):
    (tmp_path / "scope.json").write_text(json.dumps({
        "investigation": "Fixture <brief>", "allow": ["www.example.test"],
        "exclude": ["excluded.example.test"],
    }))
    return tmp_path


def run(case, *args):
    return ghostrecon.main(["--state-dir", str(case), *args])


def output(capsys):
    return json.loads(capsys.readouterr().out)


def forbid(*args, **kwargs):
    pytest.fail("Unexpected network or CLI access")


def test_ct_retries_deduplicates_and_records_digest(case, monkeypatch, capsys):
    calls = []

    def request(self, host, address, method, path):
        assert (host, method, path) == ("crt.sh", "GET", "/?q=%25.example.test&output=json")
        calls.append(host)
        if len(calls) == 1:
            raise TimeoutError()
        return 200, [], json.dumps([
            {"name_value": "*.www.example.test\nWWW.example.test\nexample.test.evil.test"},
            {"name_value": "other.example.test\nwww.example.test"},
        ]).encode()

    delays = []
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [(0, 0, 0, "", ("1.1.1.1", 443))])
    monkeypatch.setattr(Network, "request", request)
    monkeypatch.setattr(recon.time, "sleep", delays.append)
    assert run(case, "run", "--source", "ct", "--kind", "domain", "--seed", "example.test") == 0
    assert delays == [recon.RETRY_DELAYS[0]]
    record_id = output(capsys)["artifact"]
    planner = json.loads((case / "planner.json").read_text())
    artifact = planner["artifacts"][record_id]
    assert artifact["facts"] == ["other.example.test", "www.example.test"]
    assert artifact["confidence"] == "confirmed"
    assert len(artifact["sha256_of_evidence"]) == 64
    assert calls == ["crt.sh"] * 2


def test_passive_domain_enrichment_uses_recorded_ip_only(case, monkeypatch, capsys):
    import io
    import sys

    def request(self, host, address, method, path):
        assert method == "GET"
        assert host in {"internetdb.shodan.io", "stat.ripe.net"}
        assert str(address) != "1.1.1.1"
        if host == "internetdb.shodan.io":
            assert path == "/1.1.1.1"
            body = {"ip": "1.1.1.1", "ports": [443, 443], "tags": ["dns"],
                    "hostnames": ["DNS.EXAMPLE.TEST"], "vulns": ["unprojected"]}
        elif "/network-info/" in path:
            body = {"data": {"prefix": "1.1.1.0/24", "asns": [13335]}}
        else:
            assert "/as-overview/" in path
            body = {"data": {"resource": "13335", "holder": "Example Network"}}
        return 200, [], json.dumps(body).encode()

    def lookup(host, port, **kwargs):
        assert host in {"internetdb.shodan.io", "stat.ripe.net"}
        return [(0, 0, 0, "", ("9.9.9.9", port))]

    monkeypatch.setattr(socket, "getaddrinfo", forbid)
    args = ("run", "--source", "ioc-enrich", "--kind", "domain", "--seed", "www.example.test")
    assert run(case, *args) == 1
    capsys.readouterr()
    raw = b'{"indicators":[{"kind":"ip","value":"1.1.1.1"}]}'
    monkeypatch.setattr(sys, "stdin", type("Input", (), {"buffer": io.BytesIO(raw)})())
    assert run(case, "ingest-intel", "--kind", "domain", "--seed", "www.example.test", "--platform",
               "licensed_feed", "--locator", "fixture", "--source", "passive_dns") == 0
    output(capsys)
    monkeypatch.setattr(socket, "getaddrinfo", lookup)
    monkeypatch.setattr(Network, "request", request)
    assert run(case, *args) == 0
    artifacts = json.loads((case / "planner.json").read_text())["artifacts"]
    ids = output(capsys)["artifacts"]
    assert len(ids) == 3
    assert len({artifacts[uid]["sha256_of_evidence"] for uid in ids}) == 3
    assert artifacts[ids[0]]["facts"]["ports"] == [443]
    assert artifacts[ids[-1]]["facts"]["holder"] == "Example Network"
    assert "unprojected" not in str(artifacts)


def test_local_scan_masks_repo_evidence_and_brief(case, monkeypatch, capsys):
    root = case / "checkout"
    (root / ".git").mkdir(parents=True)
    raw_secret = "synthetic-opaque-private-fixture"
    raw = json.dumps([{"RuleID": "test", "Secret": raw_secret, "File": f"dir/{raw_secret}|config",
                       "Commit": "a" * 40, "Author": "operator", "Date": "2026-01-01"}]).encode()

    def scanner(command, **kwargs):
        assert command[1] == "git"
        assert "--report-path=-" in command
        assert kwargs["stderr"] == subprocess.DEVNULL and kwargs["stdout"] == subprocess.PIPE
        assert kwargs["env"]["GIT_ALLOW_PROTOCOL"] == ""
        return subprocess.CompletedProcess(command, 3, stdout=raw)

    monkeypatch.setattr(github_leaks.shutil, "which", lambda name: name)
    monkeypatch.setattr(github_leaks.subprocess, "run", scanner)
    assert run(case, "scan-repo", "--target", str(root)) == 0
    result = output(capsys)
    assert run(case, "infer", "--kind", "domain", "--seed", "www.example.test",
               "--related", result["artifact"], "--category", "infrastructure_link") == 0
    output(capsys)
    assert run(case, "report") == 0
    report = capsys.readouterr().out
    assert "graph TD" in report and "-.->" in report
    assert "## Confirmed artifacts" in report and "## Inferred pivots" in report
    assert "dir/[redacted]" not in report  # Markdown metacharacters are escaped.
    assert "Fixture &lt;brief&gt;" in report
    assert "synt&#42;&#42;&#42;&#42;&#42;&#42;&#42;&#42;re" in report
    assert raw_secret not in report
    assert raw_secret not in (case / "planner.json").read_text()


def test_remote_scanner_requires_matching_checkout(case, monkeypatch, capsys):
    monkeypatch.setattr(github_leaks, "capture", forbid)
    assert run(case, "scan-repo", "--target", "https://github.com/fixture/repository") == 1
    assert not (case / "planner.json").exists()
    capsys.readouterr()


def test_dry_run_calls_neither_network_nor_engine(case, monkeypatch, capsys):
    monkeypatch.setattr(Network, "request", forbid)
    monkeypatch.setattr(reasoning, "invoke", forbid)
    assert run(case, "run", "--dry-run", "--preset", "attack-surface", "--source", "ct",
               "--seed", "www.example.test", "--kind", "domain") == 0
    context = output(capsys)["context"]
    assert context["playbook"].startswith("# corp-footprint-passive\n")
    assert list(context["state"]["planner"]["objectives"].values())[0]["preset"] == "attack-surface"
    assert not (case / "planner.json").exists()


def patch(data):
    return reasoning.START + "\n" + json.dumps(data) + "\n" + reasoning.END


@pytest.mark.parametrize(("planning_mode", "name", "accepted"), [
    ("passive", "www.example.test", False),
    ("active", "outside.example.test", False),
    ("active", "www.example.test", True),
])
def test_engine_cannot_run_queued_work(case, monkeypatch, capsys, planning_mode, name, accepted):
    from harness.state import Investigation

    db = Investigation(case)
    reference = db.record("seeds", {"kind": "domain", "value": name})
    db.save()
    monkeypatch.setattr(Network, "request", forbid)

    def engine(engine_name, context):
        assert engine_name == "claude"
        assert context["mode"] == planning_mode
        return patch({"pivot_intents": [], "correlations": [],
                      "next": [{"seed": reference, "source": "tls", "mode": "active"}]})

    monkeypatch.setattr(reasoning, "invoke", engine)
    assert run(case, "run", "--mode", planning_mode) == (0 if accepted else 1)
    tasks = Investigation(case).planner["tasks"]
    assert bool(tasks) == accepted
    if accepted:
        uid, = output(capsys)["tasks"]
        assert run(case, "run", "--task", uid) == 1
        (case / "scope.json").write_text('{"investigation":"revoked","allow":[],"exclude":[]}')
        assert run(case, "run", "--mode", "active", "--task", uid) == 1
        assert Investigation(case).planner["tasks"][uid]["status"] == "queued"


@pytest.mark.parametrize("engine", ["agy", "claude", "codex"])
def test_engine_stdio_isolated_from_case(case, monkeypatch, engine):
    monkeypatch.setattr(reasoning.shutil, "which", lambda name: name + ".exe")

    def proc(command, **kwargs):
        assert command[0] == engine + ".exe"
        assert kwargs["cwd"] != str(case)
        assert kwargs["stderr"] == subprocess.PIPE
        if engine == "agy":
            assert "--input-format" in command and "stream-json" in command
            assert "--disable-slash-commands" in command and "--sandbox" in command
            assert command[command.index("--mode") + 1] == "plan"
            frame = json.loads(kwargs["input"].decode("ascii").strip())
            assert frame["event"] == "user"
            assert json.loads(frame["message"]["content"]) == {"graph": "masked"}
            stream = (
                '{"event":"init","init":{"cwd":"/tmp"}}\n'
                '{"event":"result","result":{"status":"SUCCESS","response":"model response"}}\n'
            ).encode("utf-8")
            return subprocess.CompletedProcess(command, 0, stdout=stream, stderr=b"")
        assert json.loads(kwargs["input"]) == {"graph": "masked"}
        if engine == "claude":
            assert "--restricted" in command and command[command.index("--tools") + 1] == ""
        else:
            assert "--ephemeral" in command and "shell_tool" in command
            assert 'web_search="disabled"' in command and "mcp_servers={}" in command
        return subprocess.CompletedProcess(command, 0, stdout=b"model response")

    monkeypatch.setattr(reasoning.subprocess, "run", proc)
    assert reasoning.invoke(engine, {"graph": "masked"}) == "model response"


def test_agy_engine_supports_model_effort_and_scrubs_errors(monkeypatch):
    token = "ghp_" + "c" * 30
    monkeypatch.setattr(reasoning.shutil, "which", lambda name: name)
    monkeypatch.setenv("GHOSTRECON_MODEL", "gemini-4-hydrogen-medium")
    monkeypatch.setenv("GHOSTRECON_EFFORT", "low")
    seen = {}

    def proc(command, **kwargs):
        seen["cmd"] = command
        stream = json.dumps({
            "event": "result",
            "result": {"status": "ERROR", "error": f"bad token {token}"},
        }).encode("utf-8") + b"\n"
        return subprocess.CompletedProcess(command, 1, stdout=stream, stderr=b"")

    monkeypatch.setattr(reasoning.subprocess, "run", proc)
    with pytest.raises(ValueError) as caught:
        reasoning.invoke("agy", {"graph": "masked"})
    assert seen["cmd"][seen["cmd"].index("--model") + 1] == "gemini-4-hydrogen-medium"
    assert seen["cmd"][seen["cmd"].index("--effort") + 1] == "low"
    assert "bad token [redacted]" in str(caught.value)
    assert token not in str(caught.value)


def test_agy_fallback_model_retries_on_safety_block(monkeypatch, tmp_path):
    monkeypatch.setenv("GHOSTRECON_SETTINGS_FILE", str(tmp_path / "settings.json"))
    monkeypatch.setattr(reasoning.shutil, "which", lambda name: name)
    monkeypatch.setenv("GHOSTRECON_MODEL", "gemini-4-hydrogen-medium")
    monkeypatch.setenv("GHOSTRECON_FALLBACK_MODEL", "claude-sonnet-5-5-low")
    models_seen = []

    def proc(command, **kwargs):
        m = command[command.index("--model") + 1]
        models_seen.append(m)
        if len(models_seen) == 1:
            stream = json.dumps({
                "event": "result",
                "result": {"status": "ERROR", "error": "blocked by content safety filters"},
            }).encode("utf-8") + b"\n"
            return subprocess.CompletedProcess(command, 1, stdout=stream, stderr=b"")
        stream = json.dumps({
            "event": "result",
            "result": {"status": "SUCCESS", "response": "fallback ok"},
        }).encode("utf-8") + b"\n"
        return subprocess.CompletedProcess(command, 0, stdout=stream, stderr=b"")

    monkeypatch.setattr(reasoning.subprocess, "run", proc)
    assert reasoning.invoke("agy", {"graph": "masked"}) == "fallback ok"
    assert models_seen == ["gemini-4-hydrogen-medium", "claude-sonnet-5-5-low"]


def test_settings_mask_api_keys_and_tool_selection_filters(monkeypatch, tmp_path):
    from harness import sweep_tools

    cfg_file = tmp_path / "settings.json"
    monkeypatch.setenv("GHOSTRECON_SETTINGS_FILE", str(cfg_file))
    secret = "sk-ant-testkey1234567890"
    public = reasoning.save_settings({
        "engine": "anthropic-api",
        "model": "claude-sonnet-4-5",
        "fallback_model": "claude-sonnet-5-5-low",
        "api_keys": {"anthropic-api": secret},
    })
    assert public["configured_keys"]["anthropic-api"] is True
    assert secret not in json.dumps(public)
    caps = reasoning.engine_capabilities()
    assert secret not in json.dumps(caps)
    usable, missing = sweep_tools.available("passive", selected=["ct", "dns_records"])
    assert set(usable) == {"ct", "dns_records"}
    assert missing["archive"] == "excluded by operator selection"


def test_engine_failure_reports_scrubbed_diagnostic(monkeypatch):
    token = "ghp_" + "b" * 30
    monkeypatch.setattr(reasoning.shutil, "which", lambda name: name)
    monkeypatch.setattr(reasoning.subprocess, "run", lambda command, **kwargs: subprocess.CompletedProcess(
        command, 1, stdout=b"", stderr=f"warning\nInvalid API key {token}\n".encode()))
    with pytest.raises(ValueError) as caught:
        reasoning.invoke("claude", {"graph": "masked"})
    assert "status 1: Invalid API key [redacted]" in str(caught.value)
    assert token not in str(caught.value)


def test_legacy_state_loads_with_empty_planning_collections(case):
    from harness.state import Investigation

    (case / "planner.json").write_text('{"version":1,"seeds":{},"pivots":{},"artifacts":{}}')
    state = Investigation(case).planner
    assert state["tasks"] == state["objectives"] == state["intent_updates"] == {}


def test_reasoning_updates_intents_and_adds_only_inferred_correlations(case, monkeypatch, capsys):
    from harness.state import Investigation

    db = Investigation(case)
    seed = db.record("seeds", {"kind": "domain", "value": "www.example.test"})
    pivot = db.record("pivots", {"seed": seed, "mode": "passive", "source": "ct", "intent": "Certificate names"})
    related = db.record("artifacts", {"pivot": pivot, "confidence": "confirmed",
                                      "source_platform": "fixture", "sha256_of_evidence": "0" * 64,
                                      "facts": {"sample": "password=engine-fixture-secret"}})
    db.save()

    def engine(name, context):
        assert name == "codex"
        assert "engine-fixture-secret" not in json.dumps(context)
        return patch({"pivot_intents": [{"pivot": pivot, "intent": "ownership"}],
                      "correlations": [{"pivot": pivot, "related": related, "relationship": "possible_ownership"}],
                      "next": [{"seed": seed, "source": "ct", "mode": "passive"}]})

    monkeypatch.setattr(reasoning, "invoke", engine)
    assert run(case, "run", "--engine", "codex") == 0
    result = output(capsys)
    state = Investigation(case).planner
    assert state["intent_updates"][pivot] == "ownership"
    artifact = state["artifacts"][result["inferred_artifacts"][0]]
    assert artifact["confidence"] == "inferred" and "sha256_of_evidence" not in artifact
    assert state["tasks"][result["tasks"][0]]["status"] == "queued"
