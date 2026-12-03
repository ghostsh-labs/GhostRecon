import hashlib
import json
import subprocess
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

import ghostrecon
from harness import batch, recon, sweep_engine
from harness.collectors import active_probe, kali_runner
from harness.recon import Network
from harness.scope import Scope, ip
from harness.state import Investigation, lock

HOSTS = ["api.example.test", "www.example.test", "old.example.test", "excluded.example.test", "evil.test"]


@pytest.fixture
def case(tmp_path, monkeypatch):
    (tmp_path / "scope.json").write_text(json.dumps({
        "investigation": "fixture", "allow": ["example.test", "*.example.test"],
        "exclude": ["excluded.example.test"]}))
    monkeypatch.setattr(ghostrecon, "rate_limit", lambda *args, **kwargs: lambda: None)
    monkeypatch.setattr(kali_runner, "locate", lambda name: None)
    record(tmp_path, "ct", "example.test", HOSTS)
    return tmp_path


def record(case, source, seed, facts, kind="domain", mode="passive"):
    with lock(case):
        db = Investigation(case)
        edge = ghostrecon.pivot(db, kind, seed, source, mode)
        uid = ghostrecon.observe(db, edge, "fixture", facts,
                                 hashlib.sha256(json.dumps([source, seed, facts]).encode()).hexdigest())["artifact"]
        db.save()
    return uid


def run(case, *args):
    return ghostrecon.main(["--state-dir", str(case), *args])


def output(capsys):
    return json.loads(capsys.readouterr().out)


def doh(answers):
    """Fake dns.google: answers maps host -> list of A records (missing host -> NXDOMAIN)."""
    def request(self, host, address, method, path, **kwargs):
        assert host == "dns.google"
        name = parse_qs(urlsplit(path).query)["name"][0].rstrip(".")
        rows = [{"name": name + ".", "type": 1, "data": value} for value in answers.get(name, [])]
        return 200, [], json.dumps({"Status": 0 if rows else 3, "Answer": rows}).encode()
    return request


def pivots_by_source(case, source):
    db = Investigation(case)
    return sorted(db.planner["seeds"][pivot["seed"]]["value"] for pivot in db.planner["pivots"].values()
                  if pivot["source"] == source)


def test_inventory_filters_scope_exclusions_and_already_checked_hosts(case):
    db = Investigation(case)
    scope = Scope(case / "scope.json")
    hosts, skipped = batch.pending_hosts(db, scope, "dnsx", root="example.test")
    assert hosts == ["example.test", "api.example.test", "www.example.test", "old.example.test"]
    assert skipped == 0
    record(case, "dns", "www.example.test", {"record_type": "A", "answers": ["1.1.1.1"]})
    hosts, skipped = batch.pending_hosts(Investigation(case), scope, "dnsx", root="example.test")
    assert "www.example.test" not in hosts and skipped == 1
    assert len(batch.pending_hosts(Investigation(case), scope, "dnsx", root="example.test", force=True)[0]) == 4
    # Active tools only ever see authorized hosts.
    (case / "scope.json").write_text(json.dumps({"investigation": "x", "allow": ["api.example.test"],
                                                 "exclude": []}))
    active, _ = batch.pending_hosts(Investigation(case), Scope(case / "scope.json"), "probe", root="example.test")
    assert active == ["api.example.test"]


def test_dnsx_all_builtin_fallback_records_each_host_and_a_summary(case, monkeypatch, capsys):
    monkeypatch.setattr(Network, "request", doh({"api.example.test": ["1.1.1.1"], "www.example.test": ["1.0.0.1"],
                                                 "example.test": ["1.1.1.2"]}))
    assert run(case, "dnsx-all", "--root", "example.test") == 0
    result = output(capsys)
    assert result["runner"] == "built-in DNS-over-HTTPS resolver"
    assert result["checked"] == 4 and result["succeeded"] == 4 and result["failed"] == []
    assert pivots_by_source(case, "dns") == ["api.example.test", "example.test", "old.example.test", "www.example.test"]
    db = Investigation(case)
    (summary,) = [a for a in db.planner["artifacts"].values()
                  if db.planner["pivots"][a["pivot"]]["source"] == "batch-dnsx"]
    assert summary["facts"]["checked"] == ["example.test", "api.example.test", "www.example.test", "old.example.test"]
    assert len(summary["sha256_of_evidence"]) == 64
    # The new IPs are assets the planner can now enrich.
    assets = sweep_engine.collect_assets(db, "example.test")
    assert {"1.1.1.1", "1.0.0.1", "1.1.1.2"} <= set(assets["ip"])

    assert run(case, "dnsx-all", "--root", "example.test") == 0
    again = output(capsys)
    assert again["checked"] == 0 and again["skipped_already_checked"] == 4 and "No unchecked hosts" in again["message"]
    assert run(case, "dnsx-all", "--root", "example.test", "--force") == 0
    assert output(capsys)["checked"] == 4


def test_dnsx_all_runs_the_installed_binary_once_with_every_host(case, monkeypatch, capsys):
    monkeypatch.setattr(kali_runner, "locate", lambda name: "/usr/bin/dnsx" if name == "dnsx" else None)
    calls = []

    def execute(argv, **kwargs):
        calls.append(kwargs["input"])
        lines = [{"host": "api.example.test", "a": ["1.1.1.1"]}, {"host": "www.example.test", "a": ["1.0.0.1"]},
                 {"host": "outsider.test", "a": ["9.9.9.9"]}]
        kwargs["stdout"].write(b"\n".join(json.dumps(line).encode() for line in lines) + b"\n")
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(kali_runner.subprocess, "run", execute)
    assert run(case, "dnsx-all", "--root", "example.test") == 0
    result = output(capsys)
    assert len(calls) == 1
    assert calls[0] == b"example.test\napi.example.test\nwww.example.test\nold.example.test\n"
    assert result["succeeded"] == 2
    assert {item["host"] for item in result["failed"]} == {"example.test", "old.example.test"}
    assert pivots_by_source(case, "run-dnsx") == ["api.example.test", "www.example.test"]


def test_dnsx_all_needs_a_root_or_scope_rules(case, capsys):
    (case / "scope.json").write_text(json.dumps({"investigation": "x", "allow": [], "exclude": []}))
    assert run(case, "dnsx-all") == 1
    assert "needs --root DOMAIN" in capsys.readouterr().err
    assert run(case, "dnsx-all", "--root", "example.test", "--mode", "active") == 1
    assert "requires --mode passive" in capsys.readouterr().err


def test_httpx_all_prechecks_every_host_and_falls_back_to_head(case, monkeypatch, capsys):
    def address(self, host):
        if host == "old.example.test":
            raise ValueError("No DNS address was returned")
        return ip("1.1.1.1")

    heads = []

    def active(self, source, kind, host, record):
        assert source == "headers" and self.mode == "active"
        heads.append(host)
        return recon.observation(host, (200, [("Server", "nginx")], b""), {"http_status": 200, "address": "1.1.1.1"})

    monkeypatch.setattr(Network, "address", address)
    monkeypatch.setattr(Network, "active", active)
    assert run(case, "httpx-all", "--root", "example.test") == 1
    assert "requires --mode active" in capsys.readouterr().err
    assert run(case, "httpx-all", "--root", "example.test", "--mode", "active") == 0
    result = output(capsys)
    assert result["runner"] == "built-in HTTPS HEAD /"
    assert sorted(heads) == ["api.example.test", "example.test", "www.example.test"]
    assert result["failed"] == [{"host": "old.example.test", "reason": "No DNS address was returned"}]
    assert pivots_by_source(case, "headers") == ["api.example.test", "example.test", "www.example.test"]


def test_httpx_all_binary_gets_only_prechecked_hosts(case, monkeypatch, capsys):
    monkeypatch.setattr(kali_runner, "locate", lambda name: "/usr/bin/httpx" if name == "httpx" else None)
    monkeypatch.setattr(Network, "address", lambda self, host: (_ for _ in ()).throw(ValueError("refused"))
                        if host == "old.example.test" else ip("1.1.1.1"))
    monkeypatch.setattr(Network, "dns", lambda self, host, record, for_connection=False: ((200, [], b"{}"), ["1.1.1.1"]))
    fed = []

    def execute(argv, **kwargs):
        fed.append(kwargs["input"].decode())
        assert "-u" not in argv
        lines = [{"input": f"https://{host}", "url": f"https://{host}", "host_ip": "1.1.1.1", "status_code": 200,
                  "title": host} for host in ("api.example.test", "www.example.test")]
        kwargs["stdout"].write(b"\n".join(json.dumps(line).encode() for line in lines) + b"\n")
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(kali_runner.subprocess, "run", execute)
    assert run(case, "httpx-all", "--root", "example.test", "--mode", "active") == 0
    result = output(capsys)
    assert fed == ["https://example.test\nhttps://api.example.test\nhttps://www.example.test\n"]
    assert result["succeeded"] == 2
    assert {item["host"] for item in result["failed"]} == {"example.test", "old.example.test"}
    assert pivots_by_source(case, "run-httpx") == ["api.example.test", "www.example.test"]


def test_probe_all_runs_hosts_in_parallel_and_records_references(case, monkeypatch, capsys):
    seen = []

    def collect(network, host):
        seen.append(host)
        if host == "www.example.test":
            raise ValueError("Probe requires a public destination IP")
        facts = {"host": host, "http_status": 200, "metadata_path": "/robots.txt",
                 "url_references": [f"https://{host}/admin"]}
        yield recon.observation(host, (200, [], b"User-agent: *"), facts)

    monkeypatch.setattr(active_probe, "collect", collect)
    assert run(case, "probe-all", "--root", "example.test", "--mode", "active", "--max-hosts", "3") == 0
    result = output(capsys)
    assert sorted(seen) == ["api.example.test", "example.test", "www.example.test"]
    assert result["succeeded"] == 2 and result["failed"][0]["host"] == "www.example.test"
    assert len(result["findings"]) == 2  # one published /admin reference per probed host, unverified
    db = Investigation(case)
    assert all(row["status"] == "unverified" and row["category"] == "exposed_service"
               for row in db.findings["findings"].values())


def test_batch_runner_feeds_host_lists_without_a_url_flag(tmp_path):
    argv, stdin = kali_runner.command("httpx", "batch", tmp_path, targets=["a.example.test", "2001:db8::1"])
    assert "-u" not in argv and stdin == b"https://a.example.test\nhttps://[2001:db8::1]\n"
    argv, stdin = kali_runner.command("dnsx", "batch", tmp_path, targets=["a.example.test", "b.example.test"])
    assert stdin == b"a.example.test\nb.example.test\n"
    with pytest.raises(ValueError, match="only to dnsx and httpx"):
        kali_runner.command("nmap", "1.1.1.1", tmp_path, targets=["1.1.1.1"])


def test_sweep_prefers_batch_tools_when_several_hosts_are_unchecked(case):
    from harness.sweep_store import SweepStore

    calls, payloads = [], []

    def execute(argv):
        calls.append(argv)
        return {"artifacts": []}

    replies = iter([[{"tool": "dnsx", "target": "www.example.test"},
                     {"tool": "dnsx_all", "target": "www.example.test"},
                     {"tool": "dnsx_all", "target": "example.test", "reason": "resolve everything"}], []])

    def engine(name, payload):
        payloads.append(payload)
        return json.dumps(next(replies))

    cfg = sweep_engine.SweepConfig(directory=case, named=False, scope=Scope(case / "scope.json"), seed_kind="domain",
                                   seed_value="example.test", analyze=False)
    sweep_engine.run_sweep(cfg, execute=execute, describe=ghostrecon.describe_error, invoke=engine)
    assert calls == [["dnsx-all", "--root", "example.test", "--max-hosts", "100", "--builtin"]]
    assert payloads[0]["unchecked_hosts"]["dnsx"] == 4
    warnings = " | ".join(row["summary"] for row in SweepStore(case).activity_since(0, 500) if row["kind"] == "warning")
    assert "use dnsx_all: 4 hosts are still unchecked by dnsx" in warnings
    assert "dnsx_all takes the root domain as target" in warnings
