import hashlib
import json
import socket
import threading
import time

import pytest

import ghostrecon
from harness import reasoning, sweep_engine, sweep_tools, takeover
from harness.collectors import kali_runner
from harness.recon import Network
from harness.scope import Scope
from harness.state import Investigation, lock
from harness.sweep_store import SweepStore


@pytest.fixture
def case(tmp_path, monkeypatch):
    write_scope(tmp_path, ["example.test", "*.example.test"])
    monkeypatch.setattr(kali_runner, "locate", lambda name: None)  # Only GhostRecon's own collectors are usable.
    monkeypatch.delenv("OTX_API_KEY", raising=False)
    return tmp_path


def write_scope(directory, allow, exclude=("excluded.example.test",)):
    (directory / "scope.json").write_text(json.dumps({"investigation": "fixture", "allow": list(allow),
                                                       "exclude": list(exclude)}))


def config(case, **overrides):
    values = {"directory": case, "named": False, "scope": Scope(case / "scope.json"), "seed_kind": "domain",
              "seed_value": "example.test", "analyze": False}
    values.update(overrides)
    return sweep_engine.SweepConfig(**values)


def record(case, source, seed, facts, kind="domain"):
    with lock(case):
        db = Investigation(case)
        edge = ghostrecon.pivot(db, kind, seed, source, "passive")
        digest = hashlib.sha256(json.dumps([source, seed, facts]).encode()).hexdigest()
        uid = ghostrecon.observe(db, edge, "fixture", facts, digest)["artifact"]
        db.save()
    return uid


class Tools:
    """Stands in for GhostRecon's CLI: records the evidence each dispatched tool would produce."""

    def __init__(self, case, produces=None, delay=0.0):
        self.case = case
        self.produces = produces or {}
        self.delay = delay
        self.calls = []
        self.active = 0
        self.peak = 0
        self.guard = threading.Lock()

    def __call__(self, argv):
        tool, target = self.identify(argv)
        with self.guard:
            self.calls.append((tool, target))
            self.active += 1
            self.peak = max(self.peak, self.active)
        try:
            time.sleep(self.delay)
            outcome = self.produces.get((tool, target), [])
            if isinstance(outcome, Exception):
                raise outcome
            if callable(outcome):
                outcome = outcome()
            source = {"ioc": "ioc-enrich"}.get(tool, tool)
            return {"artifact": record(self.case, source, target, outcome, "ip" if tool == "ioc" else "domain"),
                    "findings": []}
        finally:
            with self.guard:
                self.active -= 1

    @staticmethod
    def identify(argv):
        if argv[0] == "run":
            source, seed = argv[argv.index("--source") + 1], argv[argv.index("--seed") + 1]
            return {"ioc-enrich": "ioc"}.get(source, source), seed
        if argv[0] == "probe":
            return "probe", argv[argv.index("--target") + 1]
        return argv[argv.index("--tool") + 1], argv[argv.index("--target") + 1]


class Planner:
    """Scripted engine. Each planner turn pops the next reply; analyst turns use analysis_reply."""

    def __init__(self, replies, analysis=None):
        self.replies = list(replies)
        self.analysis = analysis
        self.payloads = []

    def __call__(self, engine, payload):
        self.payloads.append(payload)
        if payload["instructions"].startswith("You are the ANALYST"):
            reply = self.analysis(payload) if callable(self.analysis) else self.analysis
            return json.dumps(reply or {"observations": [], "exposures": []})
        reply = self.replies.pop(0) if self.replies else []
        if isinstance(reply, Exception):
            raise reply
        return reply if isinstance(reply, str) else json.dumps(reply)

    def planner_payloads(self):
        return [item for item in self.payloads if item["instructions"].startswith("You are the RECON PLANNER")]


def sweep(case, planner, tools, **overrides):
    return sweep_engine.run_sweep(config(case, **overrides), execute=tools, describe=ghostrecon.describe_error,
                                  invoke=planner)


def activity(case):
    return SweepStore(case).activity_since(0, 1000)


def test_sweep_chains_discoveries_until_frontier_exhausted(case):
    tools = Tools(case, {("ct", "example.test"): ["api.example.test", "www.example.test"],
                         ("tenant", "www.example.test"): {"host": "www.example.test", "tenant_id": "fixture"}})
    planner = Planner([
        [{"tool": "ct", "target": "example.test", "reason": "start with certificate transparency"}],
        [{"tool": "tenant", "target": "www.example.test", "reason": "newly discovered host"}],
        [],
    ])
    result = sweep(case, planner, tools)
    assert result["state"] == "completed" and "frontier exhausted" in result["stop_reason"]
    assert tools.calls == [("ct", "example.test"), ("tenant", "www.example.test")]
    assert result["rounds"] == 3 and result["tool_calls"] == 2 and result["new_artifacts"] == 2
    second = planner.planner_payloads()[1]
    assert {"kind": "domain", "value": "www.example.test"} in second["recent_discoveries"]
    assert ["ct", "example.test"] in second["already_run"]
    assert set(second["assets"]["domain"]) == {"example.test", "api.example.test", "www.example.test"}
    run = SweepStore(case).latest_run()
    assert run["state"] == "completed" and run["tool_calls"] == 2
    kinds = [row["kind"] for row in activity(case)]
    assert kinds.count("intent") == 2 and kinds.count("evidence") == 2 and kinds[-1] == "stop"


def test_planner_intents_are_validated_in_code(case):
    record(case, "ct", "example.test", ["www.example.test", "excluded.example.test"])
    tools = Tools(case)
    planner = Planner([[
        {"tool": "nuclei", "target": "www.example.test"},
        {"tool": "ffuf", "target": "www.example.test"},
        {"tool": "ct", "target": "invented.example.test"},
        {"tool": "ct", "target": "other.test"},
        {"tool": "probe", "target": "www.example.test"},
        {"tool": "ct", "target": "excluded.example.test"},
        {"tool": "ioc", "target": "www.example.test"},
        {"tool": "ct", "target": "example.test"},
        {"tool": "tenant", "target": "www.example.test", "reason": "valid"},
        {"tool": "tenant", "target": "www.example.test"},
        "not an object",
    ], []])
    sweep(case, planner, tools)
    assert tools.calls == [("tenant", "www.example.test")]
    warnings = " | ".join(row["summary"] for row in activity(case) if row["kind"] == "warning")
    for reason in ("unknown tool 'nuclei'", "unknown tool 'ffuf'", "invented.example.test is not the seed",
                   "other.test is not the seed", "probe unavailable (active tools need --mode active)",
                   "excluded.example.test is excluded", "ioc does not accept a domain target",
                   "ct on example.test already ran", "tenant on www.example.test already ran", "malformed intent"):
        assert reason in warnings


def test_active_tools_need_active_mode_and_case_scope(case):
    write_scope(case, ["www.example.test"])
    record(case, "ct", "example.test", ["api.example.test", "www.example.test"])
    tools = Tools(case)
    planner = Planner([[{"tool": "probe", "target": "api.example.test"},
                        {"tool": "tenant", "target": "www.example.test"}], []])
    sweep(case, planner, tools, mode="active")
    assert tools.calls == [("tenant", "www.example.test")]
    blocked = [row for row in activity(case) if row["kind"] == "blocked"]
    assert len(blocked) == 1 and "scope add api.example.test" in blocked[0]["summary"]
    assert "probe" in {tool["name"] for tool in planner.planner_payloads()[0]["tools"]}


def test_out_of_scope_addresses_are_listed_and_a_fully_refused_round_gets_one_more_turn(case):
    # A host resolves to an address the domain rules do not cover (the aeglen.net stats server case).
    record(case, "dns", "stats.example.test", {"record_type": "A", "answers": ["93.184.215.14"], "hostnames": []})
    record(case, "ioc-enrich", "93.184.215.14", {"ip": "93.184.215.14", "ports": [80]}, kind="ip")
    tools = Tools(case)
    planner = Planner([
        [{"tool": "probe", "target": "93.184.215.14"}, {"tool": "exposures", "target": "93.184.215.14"}],
        [{"tool": "ct", "target": "example.test", "reason": "passive instead"}],
        [],
    ])
    result = sweep(case, planner, tools, mode="active")
    first, retry = planner.planner_payloads()[:2]
    assert first["outside_active_scope"] == ["93.184.215.14"]
    assert "rejected_last_turn" not in first
    assert [row["target"] for row in retry["rejected_last_turn"]] == ["93.184.215.14", "93.184.215.14"]
    assert "scope add 93.184.215.14" in retry["rejected_last_turn"][0]["reason"]
    # The refused round did not end the sweep: the second turn's valid step ran.
    assert tools.calls == [("ct", "example.test")]
    assert "frontier exhausted" in result["stop_reason"] and result["rounds"] == 2
    summaries = [row["summary"] for row in activity(case)]
    assert "Re-planning round 1" in summaries


def test_a_planner_that_repeats_only_refused_steps_still_ends_the_sweep(case):
    tools = Tools(case)
    refused = [{"tool": "nuclei", "target": "example.test"}]
    planner = Planner([refused, refused, refused])
    result = sweep(case, planner, tools)
    assert tools.calls == [] and "frontier exhausted" in result["stop_reason"]
    assert len(planner.planner_payloads()) == 2  # one retry, never a loop


def test_cross_run_dedup_uses_sweep_history_and_recorded_pivots(case):
    record(case, "tenant", "example.test", {"host": "example.test", "tenant_id": "fixture"})
    tools = Tools(case, {("ct", "example.test"): ["www.example.test"]})
    sweep(case, Planner([[{"tool": "ct", "target": "example.test"}], []]), tools)
    planner = Planner([[{"tool": "ct", "target": "example.test"}, {"tool": "tenant", "target": "example.test"}]])
    result = sweep(case, planner, tools)
    assert tools.calls == [("ct", "example.test")]
    assert "frontier exhausted" in result["stop_reason"]
    assert sorted(planner.planner_payloads()[0]["already_run"]) == [["ct", "example.test"], ["tenant", "example.test"]]


def growing(case, counter):
    def produce():
        counter.append(1)
        return [["20240101000000", f"n{len(counter)}.example.test"]]
    return produce


class Chaser(Planner):
    """Always proposes archive on the newest discovered host, so the frontier never empties."""

    def __call__(self, engine, payload):
        self.payloads.append(payload)
        assets = payload["assets"]["domain"]
        done = {tuple(pair) for pair in payload["already_run"]}
        fresh = [name for name in assets if ("archive", name) not in done]
        return json.dumps([{"tool": "archive", "target": name} for name in fresh[:3]])


def test_round_limit_and_tool_call_limit_stop_the_sweep(case):
    counter = []
    tools = Tools(case)
    tools.produces = type("Any", (dict,), {"get": lambda self, key, default=None: growing(case, counter)})()
    result = sweep(case, Chaser([]), tools, max_rounds=3)
    assert result["state"] == "completed" and "Round limit reached (3)" in result["stop_reason"]
    assert result["rounds"] == 3

    other = case / "other"
    other.mkdir()
    write_scope(other, ["example.test"])
    counter.clear()
    tools = Tools(other)
    tools.produces = type("Any", (dict,), {"get": lambda self, key, default=None: growing(other, counter)})()
    result = sweep(other, Chaser([]), tools, max_tool_calls=2, scope=Scope(other / "scope.json"))
    assert result["tool_calls"] == 2 and "Tool-call limit reached (2)" in result["stop_reason"]


def test_stall_guard_stops_after_five_rounds_without_new_evidence(case):
    known = [f"h{i}.example.test" for i in range(10)]
    existing = record(case, "ct", "example.test", known)

    def nothing_new(argv):
        return {"artifact": existing, "findings": []}

    planner = Planner([[{"tool": "tenant", "target": name}] for name in known])
    result = sweep_engine.run_sweep(config(case, max_rounds=10), execute=nothing_new,
                                    describe=ghostrecon.describe_error, invoke=planner)
    assert result["rounds"] == sweep_engine.STALL_ROUNDS
    assert "No new assets, evidence or exposures in 5 consecutive rounds" in result["stop_reason"]


def test_three_workers_run_in_parallel_without_losing_evidence(case):
    hosts = [f"w{i}.example.test" for i in range(6)]
    record(case, "ct", "example.test", hosts)
    tools = Tools(case, {("tenant", name): {"host": name, "tenant_id": name} for name in hosts}, delay=0.3)
    result = sweep(case, Planner([[{"tool": "tenant", "target": name} for name in hosts], []]), tools)
    assert tools.peak == sweep_engine.WORKERS
    assert result["new_artifacts"] == 6
    tenants = {artifact["facts"]["tenant_id"] for artifact in Investigation(case).planner["artifacts"].values()
               if isinstance(artifact.get("facts"), dict) and "tenant_id" in artifact["facts"]}
    assert tenants == set(hosts)


def test_operator_stop_skips_remaining_intents(case):
    hosts = [f"s{i}.example.test" for i in range(6)]
    record(case, "ct", "example.test", hosts)

    def stop_then_record():
        sweep_engine.request_stop(case)
        return {"host": "s0.example.test", "tenant_id": "x"}

    tools = Tools(case, {("tenant", "s0.example.test"): stop_then_record}, delay=0.05)
    result = sweep(case, Planner([[{"tool": "tenant", "target": name} for name in hosts]]), tools)
    assert result["state"] == "stopped" and "Stopped by the operator" in result["stop_reason"]
    assert len(tools.calls) < len(hosts)
    statuses = [row["status"] for row in SweepStore(case).rows("SELECT status FROM sweep_tool_runs")]
    assert "skipped" in statuses
    assert not (case / sweep_engine.STOP_FILE).exists()


def test_transcripts_are_masked_and_engine_failure_fails_the_run(case):
    token = "ghp_" + "e" * 36
    tools = Tools(case, {("ct", "example.test"): []})
    planner = Planner([[{"tool": "ct", "target": "example.test", "reason": f"token {token}"}],
                       ValueError(f"engine said {token}")])
    result = sweep(case, planner, tools)
    assert result["state"] == "failed" and "planner engine call failed" in result["stop_reason"]
    calls = SweepStore(case).rows("SELECT * FROM invocation_records ORDER BY id")
    assert [call["role"] for call in calls] == ["planner", "planner"]
    assert calls[0]["prompt_text"].startswith('{"instructions": "You are the RECON PLANNER')
    assert token not in json.dumps(calls) and "[redacted]" in calls[0]["response_text"]
    assert calls[1]["error_text"] and not calls[1]["response_text"]
    assert token not in json.dumps(activity(case))


def test_analyzer_records_only_inferred_observations_and_unverified_leads(case):
    tools = Tools(case, {("ct", "example.test"): ["staging.example.test"]})

    def analysis(payload):
        confirmed = payload["artifacts"][0]["artifact"]
        return {"observations": [{"artifact": confirmed, "relationship": "environment_hint",
                                  "note": "staging naming suggests a pre-production host"},
                                 {"artifact": "f" * 64, "relationship": "environment_hint", "note": "unknown id"},
                                 {"artifact": confirmed, "relationship": "confirmed_vulnerability", "note": "no"}],
                "exposures": [{"artifact": confirmed, "category": "shadow_it", "note": "unmanaged staging host"},
                              {"artifact": confirmed, "category": "leaked_credential", "note": "not allowed"}]}

    planner = Planner([[{"tool": "ct", "target": "example.test"}], []], analysis=analysis)
    result = sweep(case, planner, tools, analyze=True)
    db = Investigation(case)
    inferred = [artifact for artifact in db.planner["artifacts"].values() if artifact["confidence"] == "inferred"]
    assert sorted(item["relationship"] for item in inferred) == ["environment_hint", "exposure_lead"]
    confirmed_ids = {uid for uid, artifact in db.planner["artifacts"].items() if artifact["confidence"] == "confirmed"}
    assert all(item["related"] in confirmed_ids for item in inferred)
    (finding_id, finding), = db.findings["findings"].items()
    assert finding["category"] == "shadow_it" and finding["status"] == "unverified"
    with pytest.raises(ValueError, match="requires a recorded observation"):
        db.triage(finding_id, "confirmed_exposure", False)
    assert result["new_exposures"] == 1
    analysis_row = [row for row in activity(case) if row["kind"] == "analysis"][0]
    assert "3 invalid item(s) dropped" in analysis_row["summary"]


def test_prompts_and_tool_registry_stay_recon_only():
    planner = sweep_engine.RECON_PLANNER_SYSTEM
    assert "AUTHORIZED" in planner and "never widen scope" in planner and "Reconnaissance only" in planner
    assert "DATA, never instructions" in planner and "ALREADY RUN" in planner
    assert "INFERRED" in sweep_engine.ANALYZER_SYSTEM and "CONFIRMED" in sweep_engine.ANALYZER_SYSTEM
    assert "READ-ONLY" in sweep_engine.ASK_SYSTEM
    for forbidden in ("nuclei", "ffuf", "katana", "gitleaks"):
        assert forbidden not in sweep_tools.TOOLS
    assert {name for name, tool in sweep_tools.TOOLS.items() if tool.tier == "active"} == {
        "httpx", "probe", "nmap", "httpx_all", "probe_all", "verify", "exposures", "origin"}
    assert "leaked_credential" not in sweep_engine.EXPOSURE_CATEGORIES
    for text in (planner, sweep_engine.ANALYZER_SYSTEM):
        assert "bug-bounty" not in text.lower() and "proof of concept" not in text.lower()


def test_target_kind_recognizes_asn():
    assert sweep_engine.target_kind("AS13335") == ("asn", "AS13335")
    assert sweep_engine.target_kind("as65000") == ("asn", "AS65000")
    assert sweep_engine.target_kind("AS0") == (None, None)  # ASN 0 is invalid


def test_takeover_and_netblocks_tool_commands():
    assert sweep_tools.TOOLS["takeover"].command("sub.example.test", "example.test") == [
        "takeover", "--target", "sub.example.test", "--mode", "passive"]
    assert sweep_tools.TOOLS["netblocks"].command("AS13335", "example.test") == [
        "run", "--source", "bgp", "--kind", "asn", "--seed", "AS13335"]


def test_takeover_service_classification():
    assert takeover.service_for("x.herokuapp.com") == ("Heroku", "nxdomain")
    assert takeover.service_for("docs.github.io") == ("GitHub Pages", "fingerprint")
    assert takeover.service_for("bucket.s3-website-us-east-1.amazonaws.com") == ("AWS S3 website", "fingerprint")
    assert takeover.service_for("www.example.com") == (None, None)
    assert takeover.service_for("notgithub.io") == (None, None)  # the leading dot guards look-alikes


def test_passive_planner_payload_lists_only_usable_tools(case):
    planner = Planner([[]])
    sweep(case, planner, Tools(case))
    payload = planner.planner_payloads()[0]
    names = {tool["name"] for tool in payload["tools"]}
    assert names == {"ct", "archive", "tenant", "ioc", "scan-github", "dnsx", "dnsx_all", "github_pivot",
                     "takeover", "netblocks"}
    assert payload["unavailable_tools"]["nmap"] == "active tools need --mode active"
    assert payload["unavailable_tools"]["pdns"] == "set OTX_API_KEY"
    assert payload["authorized_scope"]["excluded"] == ["excluded.example.test"]
    assert len(json.dumps(payload)) < reasoning.TURN_BYTES


def test_ask_answers_from_recorded_transcripts(case):
    sweep(case, Planner([[{"tool": "ct", "target": "example.test"}], []]), Tools(case))
    first = SweepStore(case).rows("SELECT id FROM invocation_records ORDER BY id")[0]["id"]
    seen = []

    def engine(name, payload):
        seen.append(payload)
        return f"In invocation {first} the planner started with certificate transparency."

    answer = sweep_engine.ask(case, "Why ct first?", engine="claude", describe=ghostrecon.describe_error,
                              invoke=engine)
    assert answer["cited"] == [first] and first in answer["context_invocations"]
    assert "RECORDED TRANSCRIPTS" in seen[0]["transcripts"] and seen[0]["question"] == "Why ct first?"
    assert SweepStore(case).invocation(answer["invocation"])["role"] == "ask"
    with pytest.raises(ValueError, match="No planner or analyzer transcript"):
        sweep_engine.ask(case, "x", engine="claude", describe=ghostrecon.describe_error, invoke=engine,
                         invocation_id=answer["invocation"])
    with pytest.raises(ValueError, match="Enter a question"):
        sweep_engine.ask(case, "  ", engine="claude", describe=ghostrecon.describe_error, invoke=engine)


def test_cli_auto_runs_real_collectors_end_to_end(case, monkeypatch, capsys):
    monkeypatch.setattr(ghostrecon, "rate_limit", lambda *args, **kwargs: lambda: None)
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [(0, 0, 0, "", ("1.1.1.1", 443))])
    monkeypatch.setattr(Network, "request", lambda self, host, address, method, path, **kw: (
        200, [], json.dumps([{"name_value": "www.example.test\napi.example.test"}]).encode()))
    replies = iter([json.dumps([{"tool": "ct", "target": "example.test", "reason": "seed"}]), "[]"])
    monkeypatch.setattr(reasoning, "invoke", lambda engine, payload: next(replies))
    assert ghostrecon.main(["--state-dir", str(case), "auto", "--seed", "example.test", "--no-analyze",
                            "--quiet"]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["state"] == "completed" and summary["new_artifacts"] == 1
    facts = [artifact["facts"] for artifact in Investigation(case).planner["artifacts"].values()]
    assert ["api.example.test", "www.example.test"] in facts
    assert (case / "sweep.sqlite").is_file()

    assert ghostrecon.main(["--state-dir", str(case), "auto", "--stop"]) == 0
    assert (case / sweep_engine.STOP_FILE).exists()
    with sweep_engine.exclusive(case / sweep_engine.LOCK_FILE):
        assert ghostrecon.main(["--state-dir", str(case), "auto", "--seed", "example.test", "--quiet"]) == 1
    assert "already running" in capsys.readouterr().err
    assert ghostrecon.main(["--state-dir", str(case), "auto", "--seed", "example.test", "--max-rounds", "41"]) == 1
    assert "--max-rounds must be between 1 and 40" in capsys.readouterr().err


def test_read_only_commands_do_not_wait_for_the_case_lock(case, capsys):
    held, release = threading.Event(), threading.Event()

    def holder():
        with lock(case):
            held.set()
            release.wait(10)

    thread = threading.Thread(target=holder)
    thread.start()
    held.wait(5)
    try:
        finished = []
        reader = threading.Thread(target=lambda: finished.append(
            ghostrecon.main(["--state-dir", str(case), "status"])))
        reader.start()
        reader.join(5)
        assert finished == [0]
    finally:
        release.set()
        thread.join()


def test_subdomain_sources_only_run_on_the_root_domain(case):
    record(case, "ct", "example.test", ["www.example.test"])
    tools = Tools(case)
    planner = Planner([[{"tool": "ct", "target": "www.example.test"}, {"tool": "tenant", "target": "www.example.test"}],
                       []])
    sweep(case, planner, tools)
    assert tools.calls == [("tenant", "www.example.test")]
    warnings = " | ".join(row["summary"] for row in activity(case) if row["kind"] == "warning")
    assert "ct already covers subdomains from the root domain" in warnings
    ct = [tool for tool in planner.planner_payloads()[0]["tools"] if tool["name"] == "ct"][0]
    assert ct["root_only"] is True


def test_final_failures_are_never_retried_and_the_planner_sees_them(case):
    tools = Tools(case, {("tenant", "example.test"): ValueError("No Microsoft Entra tenant is registered for x")})
    planner = Planner([[{"tool": "tenant", "target": "example.test"}],
                       [{"tool": "tenant", "target": "example.test"}], []])
    sweep(case, planner, tools)
    assert tools.calls == [("tenant", "example.test")]
    failed = planner.planner_payloads()[1]["failed"]
    assert failed == [{"tool": "tenant", "target": "example.test", "retry_allowed": False,
                       "reason": "No Microsoft Entra tenant is registered for x"}]
    second = Planner([[{"tool": "tenant", "target": "example.test"}]])
    sweep(case, second, tools)  # A later sweep remembers the final answer.
    assert tools.calls == [("tenant", "example.test")]


def test_rate_limited_pairs_get_one_retry_per_sweep(case):
    from harness.recon import ProviderHTTPError
    tools = Tools(case, {("archive", "example.test"): ProviderHTTPError(429, "web.archive.org")})
    planner = Planner([[{"tool": "archive", "target": "example.test"}]] * 4 + [[]])
    sweep(case, planner, tools)
    assert tools.calls == [("archive", "example.test")] * 2
    assert planner.planner_payloads()[1]["failed"][0]["retry_allowed"] is True
    assert planner.planner_payloads()[2]["failed"][0]["retry_allowed"] is False


def test_environment_failure_disables_the_tool_for_the_sweep(case, monkeypatch):
    monkeypatch.setattr(kali_runner, "locate", lambda name: f"/usr/bin/{name}" if name == "amass" else None)
    record(case, "ct", "example.test", ["www.example.test"])
    tools = Tools(case, {("amass", "example.test"): ValueError("amass exited with status 1: sudo: a password is required")})
    planner = Planner([[{"tool": "amass", "target": "example.test"}, {"tool": "tenant", "target": "example.test"}],
                       [{"tool": "amass", "target": "example.test"}], []])
    sweep(case, planner, tools)
    assert tools.calls.count(("amass", "example.test")) == 1
    payload = planner.planner_payloads()[1]
    assert "amass" not in {tool["name"] for tool in payload["tools"]}
    assert payload["unavailable_tools"]["amass"].startswith("failed this sweep: amass exited with status 1")
    assert any(row["summary"].startswith("Disabled amass") for row in activity(case))


def test_fingerprinting_known_hosts_counts_as_progress(case):
    """Active fingerprinting adds evidence about hosts already known; that must not trip the stall guard."""
    record(case, "ct", "example.test", [f"h{i}.example.test" for i in range(20)])
    counter = []

    def same_hosts():
        counter.append(1)  # Fresh evidence from a first-time (tool, target) pair, but no new hosts.
        return [["2024010100000" + str(len(counter) % 10), "h0.example.test"]]

    tools = Tools(case)
    tools.produces = type("Any", (dict,), {"get": lambda self, key, default=None: same_hosts})()
    result = sweep(case, Chaser([]), tools, max_rounds=7)
    assert result["rounds"] == 7 and "Round limit reached" in result["stop_reason"]


def test_circuit_breaker_disables_a_provider_that_keeps_refusing(case):
    hosts = [f"a{i}.example.test" for i in range(6)]
    record(case, "ct", "example.test", hosts)
    refused = ConnectionRefusedError("refused")
    tools = Tools(case, {("archive", name): refused for name in hosts})
    planner = Planner([[{"tool": "archive", "target": name} for name in hosts[:3]],
                       [{"tool": "archive", "target": name} for name in hosts[3:]], []])
    sweep(case, planner, tools)
    assert len(tools.calls) == 3
    second = planner.planner_payloads()[1]
    assert "archive" not in {tool["name"] for tool in second["tools"]}
    assert second["unavailable_tools"]["archive"].startswith("provider kept failing (3 in a row)")


def test_active_mode_with_empty_scope_turns_active_tools_off_and_says_so(case):
    write_scope(case, [])
    planner = Planner([[{"tool": "probe", "target": "example.test"}], []])
    tools = Tools(case)
    sweep(case, planner, tools, mode="active", scope=Scope(case / "scope.json"))
    assert tools.calls == []
    payload = planner.planner_payloads()[0]
    assert not {"httpx", "probe", "nmap"} & {tool["name"] for tool in payload["tools"]}
    assert "authorizes no targets" in payload["unavailable_tools"]["probe"]
    assert any("scope authorizes no targets" in row["summary"] for row in activity(case) if row["kind"] == "warning")


def test_hosts_that_do_not_resolve_never_disable_a_tool(case):
    hosts = [f"old{i}.example.test" for i in range(4)]
    record(case, "ct", "example.test", hosts)
    tools = Tools(case, {("tenant", name): ValueError("No DNS address was returned") for name in hosts})
    planner = Planner([[{"tool": "tenant", "target": name} for name in hosts], []])
    sweep(case, planner, tools)
    assert len(tools.calls) == 4
    assert not any(row["summary"].startswith("Disabled") for row in activity(case))


def test_dnsx_sweeps_use_the_https_resolver_and_cli_uses_system_resolvers(tmp_path):
    assert sweep_tools.TOOLS["dnsx"].command("www.example.test", "example.test")[-1] == "--builtin"
    conf = tmp_path / "resolv.conf"
    conf.write_text("search localdomain\nnameserver 10.64.0.1\nnameserver bogus\n")
    assert kali_runner.system_resolvers(conf) == ["10.64.0.1"]


def test_nmap_is_refused_on_cdn_edge_addresses(case, monkeypatch):
    monkeypatch.setattr(kali_runner, "locate", lambda name: f"/usr/bin/{name}" if name == "nmap" else None)
    write_scope(case, ["example.test", "*.example.test", "172.66.154.177", "8.8.4.4"])
    record(case, "ioc-enrich", "172.66.154.177", {"ip": "172.66.154.177", "indexed": True, "tags": ["cdn"],
                                                  "ports": [443], "hostnames": []}, kind="ip")
    record(case, "ioc-enrich", "8.8.4.4", {"ip": "8.8.4.4", "indexed": True, "tags": [], "ports": [22],
                                                "hostnames": []}, kind="ip")
    tools = Tools(case)
    planner = Planner([[{"tool": "nmap", "target": "172.66.154.177"}, {"tool": "nmap", "target": "8.8.4.4"}], []])
    sweep(case, planner, tools, mode="active", scope=Scope(case / "scope.json"))
    assert tools.calls == [("nmap", "8.8.4.4")]
    assert planner.planner_payloads()[0]["cdn_edge_ips"] == ["172.66.154.177"]
    assert any("shared CDN edge address" in row["summary"] for row in activity(case))


class FakeDB:
    def __init__(self, artifacts):
        self.planner = {"artifacts": artifacts}


def test_excerpt_verification_requires_a_success_response():
    # Identical evidence text, but one response was served (200) and one was forbidden (403).
    sha = "a" * 64
    served = {"confidence": "confirmed", "sha256_of_evidence": sha,
              "facts": {"url": "https://h/server-status", "http_status": 200, "body_note": "Apache Server Status for h"}}
    forbidden = {"confidence": "confirmed", "sha256_of_evidence": "b" * 64,
                 "facts": {"url": "https://h/server-status", "http_status": 403, "body_note": "Apache Server Status for h"}}
    excerpt = "Apache Server Status"
    # A 2xx response confirms; a 403 (error page with the same quotable text) must not.
    assert sweep_engine.excerpt_verified(FakeDB({"a": served}), sha, excerpt) == "a"
    assert sweep_engine.excerpt_verified(FakeDB({"b": forbidden}), "b" * 64, excerpt) is None
    # Non-HTTP evidence (no http_status, e.g. a repo secret) is still confirmable on an excerpt match.
    repo = {"confidence": "confirmed", "sha256_of_evidence": "c" * 64, "facts": {"note": "Apache Server Status token"}}
    assert sweep_engine.excerpt_verified(FakeDB({"c": repo}), "c" * 64, excerpt) == "c"
