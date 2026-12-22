"""Deterministic tests for Wave 3B persistence: schema migrations, dead-PID crash recovery,
checkpointing & --resume, situation trimming, round-robin unexplored(), field-prioritized
artifact serialization, Strategist reflection, backlog drain, and concurrency unlock."""

import hashlib
import json
import os
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest

import ghostrecon
from harness import reasoning, sweep_engine, sweep_store
from harness.collectors import active_probe, github_remote, kali_runner, kali_wrappers
from harness.recon import Network
from harness.scope import Scope, ip
from harness.state import Investigation, lock
from harness.sweep_store import SweepStore
from test_sweep_engine import Planner, Tools, activity, case, config, record, sweep  # noqa: F401


# 1. Schema Migrations & Crash Recovery --------------------------------------------------------

def test_pre_wave3_sqlite_migrates_transactionally_and_preserves_foreign_keys(tmp_path):
    legacy_sql = """
    CREATE TABLE sweep_runs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        started_at TEXT NOT NULL,
        finished_at TEXT,
        heartbeat_at TEXT NOT NULL,
        state TEXT NOT NULL CHECK (state IN ('running', 'completed', 'stopped', 'failed')),
        stop_reason TEXT NOT NULL DEFAULT '',
        mode TEXT NOT NULL CHECK (mode IN ('passive', 'active')),
        seed_kind TEXT NOT NULL,
        seed_value TEXT NOT NULL,
        goal TEXT NOT NULL DEFAULT '',
        engine TEXT NOT NULL,
        max_rounds INTEGER NOT NULL,
        max_tool_calls INTEGER NOT NULL,
        rounds INTEGER NOT NULL DEFAULT 0,
        tool_calls INTEGER NOT NULL DEFAULT 0,
        new_artifacts INTEGER NOT NULL DEFAULT 0,
        new_exposures INTEGER NOT NULL DEFAULT 0,
        pid INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE sweep_activity (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        run_id INTEGER NOT NULL REFERENCES sweep_runs(id),
        at TEXT NOT NULL,
        round INTEGER NOT NULL DEFAULT 0,
        worker TEXT NOT NULL,
        kind TEXT NOT NULL,
        summary TEXT NOT NULL,
        detail TEXT NOT NULL DEFAULT '',
        tool TEXT NOT NULL DEFAULT '',
        target TEXT NOT NULL DEFAULT '',
        artifact_ids TEXT NOT NULL DEFAULT '[]',
        invocation_id INTEGER,
        is_error INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE sweep_tool_runs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        run_id INTEGER NOT NULL REFERENCES sweep_runs(id),
        round INTEGER NOT NULL,
        tool TEXT NOT NULL,
        target TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('running', 'completed', 'failed', 'skipped')),
        started_at TEXT NOT NULL,
        finished_at TEXT,
        new_artifacts INTEGER NOT NULL DEFAULT 0,
        message TEXT NOT NULL DEFAULT ''
    );
    CREATE TABLE invocation_records (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        run_id INTEGER REFERENCES sweep_runs(id),
        round INTEGER NOT NULL DEFAULT 0,
        role TEXT NOT NULL CHECK (role IN ('planner', 'analyzer', 'reviewer', 'ask')),
        engine TEXT NOT NULL,
        prompt_text TEXT NOT NULL,
        response_text TEXT NOT NULL DEFAULT '',
        error_text TEXT NOT NULL DEFAULT '',
        started_at TEXT NOT NULL,
        finished_at TEXT NOT NULL
    );
    """
    db_path = tmp_path / sweep_store.FILENAME
    with sqlite3.connect(db_path) as conn:
        conn.executescript(legacy_sql)
        conn.execute(
            "INSERT INTO sweep_runs (started_at, heartbeat_at, state, mode, seed_kind, seed_value, engine,"
            " max_rounds, max_tool_calls, pid) VALUES ('t', 't', 'completed', 'passive', 'domain', 'x.test',"
            " 'claude', 5, 20, 42)"
        )
        conn.execute(
            "INSERT INTO sweep_activity (run_id, at, round, worker, kind, summary) VALUES (1, 't', 1, 'system', 'round', 'old')"
        )
        conn.execute(
            "INSERT INTO invocation_records (run_id, round, role, engine, prompt_text, response_text, started_at, finished_at)"
            " VALUES (1, 1, 'planner', 'claude', 'p1', 'r1', 't', 't')"
        )

    store = SweepStore(tmp_path)
    try:
        run_row = store.run(1)
        assert run_row["seed_value"] == "x.test"
        assert run_row["parent_run_id"] is None
        assert run_row["config_json"] == "{}"

        # Foreign keys in child tables must still reference sweep_runs (not a dropped temp table).
        store.activity(1, "system", "text", "after migration")
        inv_s = store.record_invocation(
            run_id=1, round_=2, role="strategist", engine="claude",
            prompt="sp", response="sr", error="", started="t", finished="t",
        )
        inv_a = store.record_invocation(
            run_id=None, round_=0, role="auditor", engine="claude",
            prompt="ap", response="ar", error="", started="t", finished="t",
        )
        assert inv_s == 2 and inv_a == 3

        # Checkpoints, audits, and 'interrupted' state work post-migration.
        run2 = store.start_run(
            mode="active", seed_kind="domain", seed_value="x.test", goal="g", engine="claude",
            max_rounds=5, max_tool_calls=20, pid=999999, parent_run_id=1, config_json='{"mode":"active"}',
        )
        store.finish_run(run2, "interrupted", "test interrupt")
        assert store.run(run2)["state"] == "interrupted"
        assert store.run(run2)["parent_run_id"] == 1
        assert store.health(run2)["degraded"] is True

        store.save_checkpoint(run2, 1, "active_surface", {"analyzed_artifact_ids": ["a1"], "secret": "ghp_" + "x" * 36})
        cp = store.latest_checkpoint(run2)
        assert cp["phase"] == "active_surface"
        assert cp["analyzed_artifact_ids"] == ["a1"]
        assert "ghp_" + "x" * 36 not in json.dumps(cp)

        store.save_audit(run2, 74, {"completeness_pct": 74, "blind_spots": []})
        aud = store.latest_audit(run2)
        assert aud["completeness_pct"] == 74 and aud["audit"]["completeness_pct"] == 74

        listed = store.runs(limit=10)
        assert listed[0]["id"] == run2 and listed[0]["phase"] == "active_surface"
    finally:
        store.close()

    # Re-opening migrated store is a clean no-op.
    store2 = SweepStore(tmp_path)
    assert len(store2.rows("SELECT * FROM invocation_records")) == 3
    store2.close()


def test_reconcile_interrupted_recovers_dead_pid_and_stale_heartbeat(tmp_path, monkeypatch):
    store = SweepStore(tmp_path)
    try:
        # 1. Dead PID run with orphaned running tool dispatch.
        dead_run = store.start_run(
            mode="passive", seed_kind="domain", seed_value="dead.test", goal="",
            engine="claude", max_rounds=5, max_tool_calls=20, pid=999998,
        )
        tr_dead = store.start_tool(dead_run, 1, "ct", "dead.test")

        # 2. Live current-process run (must NOT be recovered).
        live_run = store.start_run(
            mode="passive", seed_kind="domain", seed_value="live.test", goal="",
            engine="claude", max_rounds=5, max_tool_calls=20, pid=os.getpid(),
        )
        tr_live = store.start_tool(live_run, 1, "ct", "live.test")

        # 3. pid=0 with stale heartbeat (>120s ago) -> recovered.
        stale_run = store.start_run(
            mode="passive", seed_kind="domain", seed_value="stale.test", goal="",
            engine="claude", max_rounds=5, max_tool_calls=20, pid=0,
        )
        old_stamp = (datetime.now(timezone.utc) - timedelta(seconds=240)).isoformat()
        store.write("UPDATE sweep_runs SET heartbeat_at = ? WHERE id = ?", (old_stamp, stale_run))

        # 4. pid=0 with fresh heartbeat -> kept running.
        fresh_zero = store.start_run(
            mode="passive", seed_kind="domain", seed_value="fresh.test", goal="",
            engine="claude", max_rounds=5, max_tool_calls=20, pid=0,
        )

        monkeypatch.setattr(sweep_store, "_pid_alive", lambda pid: pid == os.getpid())
        recovered = store.reconcile_interrupted(current_pid=os.getpid())
        assert set(recovered) == {dead_run, stale_run}

        assert store.run(dead_run)["state"] == "interrupted"
        assert "Process terminated unexpectedly" in store.run(dead_run)["stop_reason"]
        assert store.health(dead_run)["degraded"] is True
        tool_row = store.rows("SELECT * FROM sweep_tool_runs WHERE id = ?", (tr_dead,))[0]
        assert tool_row["status"] == "skipped" and "interrupted before completion" in tool_row["message"]

        assert store.run(live_run)["state"] == "running"
        assert store.rows("SELECT status FROM sweep_tool_runs WHERE id = ?", (tr_live,))[0]["status"] == "running"
        assert store.run(stale_run)["state"] == "interrupted"
        assert store.run(fresh_zero)["state"] == "running"
    finally:
        store.close()


# 2. Situation Trimming, Round-Robin Unexplored & Smart Serialization --------------------------

def test_situation_slice_direction_keeps_priority_head_and_chronological_tail(case, monkeypatch):
    # Create plenty of leads and already_run entries so trimming triggers against a tight turn limit.
    for i in range(25):
        record(case, "dns", f"h{i:02d}.example.test", {"record_type": "A", "answers": ["104.16.1.1"], "hostnames": []})
    eng = sweep_engine.Sweep(config(case, mode="active"), execute=None, describe=str, invoke=None)
    db = Investigation(case)
    done = {(f"tool{i:03d}", f"target{i:03d}.example.test") for i in range(60)}
    failed = [{"tool": f"t{i:02d}", "target": f"f{i:02d}.example.test", "reason": "x" * 120, "retry_allowed": False}
              for i in range(30)]
    monkeypatch.setattr(reasoning, "turn_bytes", lambda _e=None: 9000)

    payload, _ = eng.situation(db, done, {}, failed)
    # already_run and failed are chronological -> keep TAIL (newest items).
    assert payload["already_run"][-1] == ["tool059", "target059.example.test"]
    assert payload["failed"][-1]["tool"] == "t29"
    # leads and unexplored are priority-ordered -> keep HEAD (highest-priority items).
    assert payload["leads"][0]["target"] == eng.leads[0]["target"]
    if "unexplored" in payload:
        assert payload["unexplored"][0] == eng.hints[0]


def test_unexplored_is_priority_tiered_and_round_robin_never_starved_by_exposures(case):
    # 20 resolving hosts would saturate exposures if not round-robined.
    for i in range(20):
        host = f"app{i:02d}.example.test"
        record(case, "dns", host, {"host": host, "record_type": "A", "answers": ["93.184.215.10"], "hostnames": []})
    record(case, "probe", "app00.example.test", {
        "host": "app00.example.test", "http_status": 200,
        "url_references": ["https://app00.example.test/api/v1/export"],
        "github_orgs": ["acme-labs", "cloudflare"],  # cloudflare is a vendor org -> rejected
        "huggingface_orgs": ["acme-ai"],
        "scoped_packages": ["@acme/ui-kit"],
    })
    record(case, "dns", "legacy.example.test", {
        "record_type": "CNAME", "answers": [], "hostnames": ["legacy.herokuapp.com"],
    })
    # Add a pending hypothesis check (Tier 0).
    with lock(case):
        db = Investigation(case)
        edge = ghostrecon.pivot(db, "domain", "app00.example.test", "probe", "active")
        lead = db.record("artifacts", {"pivot": edge, "confidence": "inferred", "related": "x",
                                       "facts": {"note": "check cors on app00"}})
        fid = db.finding(lead, "exposed_service")
        db.findings["findings"][fid]["check"] = {"tool": "cors", "target": "app00.example.test", "state": "pending"}
        db.save()

    eng = sweep_engine.Sweep(config(case, mode="active"), execute=None, describe=str, invoke=None)
    db = Investigation(case)
    payload, assets = eng.situation(db, set(), {})
    hints = payload["unexplored"]
    assert len(hints) == sweep_engine.UNEXPLORED_SAMPLE == 16

    # Tier 0 first: pending hypothesis check & dangling CNAME takeover.
    assert (hints[0]["tool"], hints[0]["target"]) == ("cors", "app00.example.test")
    assert (hints[1]["tool"], hints[1]["target"]) == ("takeover", "legacy.example.test")

    # Tier 1 passive root collectors + packages.
    hint_tools = {h["tool"] for h in hints}
    assert {"dns_records", "cloud_recon", "github_search", "urlscan", "packages"} <= hint_tools

    # Tier 2 round-robin: exposures did NOT starve graphql, verify, github_events, github_actions, huggingface!
    assert {"graphql", "exposures", "verify", "github_events", "github_actions", "huggingface"} <= hint_tools

    # Vendor orgs rejected for github_actions too.
    with pytest.raises(sweep_engine.Rejected, match="common vendor organization"):
        eng.validate({"tool": "github_actions", "target": "cloudflare"}, assets, set(), set(), known=("cloudflare",))


def test_serialize_artifact_prioritizes_high_signal_keys_and_compacts_huge_lists():
    huge = {
        "hostnames": [f"sub{i}.example.test" for i in range(150)],
        "checked": [f"/path{i}" for i in range(120)],
        "zz_noise": "A" * 1500,
        "host": "api.example.test",
        "http_status": 200,
        "severity": "high",
        "disclosure": True,
        "cors_probes": [{"origin": "https://evil.invalid", "reflected_with_credentials": True}],
        "body_snippet": "SECRET_MARKER_VALUE",
    }
    serialized = sweep_engine._serialize_artifact(huge, limit=1200)
    assert len(serialized) <= 1200
    assert '"host": "api.example.test"' in serialized
    assert '"disclosure": true' in serialized
    assert '"reflected_with_credentials": true' in serialized
    assert "SECRET_MARKER_VALUE" in serialized
    assert "+145 more" in serialized
    assert "+115 more" in serialized


# 3. Strategist Reflection, Checkpointing, Backlog Drain & --resume ----------------------------

def test_strategist_triggers_on_stall_streak_and_handles_errors_without_aborting(case):
    known = [f"h{i}.example.test" for i in range(8)]
    existing = record(case, "ct", "example.test", known)

    def nothing_new(argv):
        return {"artifact": existing, "findings": []}

    strategist_calls = []
    planner_payloads = []
    plans = iter([[{"tool": "tenant", "target": name}] for name in known])

    def engine(name, payload):
        instr = payload["instructions"]
        if instr.startswith("You are the STRATEGIST"):
            strategist_calls.append(payload)
            return json.dumps({
                "phase_assessment": "Passive discovery stalled on tenants.",
                "directive": "Pivot to dns_records and cloud_recon on example.test with token ghp_" + "z" * 36,
                "focus_tools": ["dns_records", "cloud_recon"],
                "avoid_patterns": ["repeated tenant lookups"],
            })
        if instr.startswith("You are the RECON PLANNER"):
            planner_payloads.append(payload)
            return json.dumps(next(plans, []))
        return json.dumps({"observations": [], "exposures": []})

    result = sweep_engine.run_sweep(
        config(case, max_rounds=6, analyze=True),
        execute=nothing_new, describe=ghostrecon.describe_error, invoke=engine,
    )
    assert result["state"] == "completed"
    # Triggered exactly ONCE in the stall streak (at stall == 2, NOT again at stall == 3, 4, 5).
    assert len(strategist_calls) == 1
    assert "<untrusted id=" in strategist_calls[0]["coverage"]
    assert "<untrusted id=" in strategist_calls[0]["blind_spots"]
    # Directive is scrubbed and passed into subsequent planner turns inside an untrusted block.
    assert "strategic_directive" not in planner_payloads[0]
    assert "strategic_directive" not in planner_payloads[1]
    assert "Pivot to dns_records" in planner_payloads[2]["strategic_directive"]
    assert "[redacted]" in planner_payloads[2]["strategic_directive"]
    assert "ghp_" + "z" * 36 not in planner_payloads[2]["strategic_directive"]
    assert "campaign_phase" in planner_payloads[0]
    assert "coverage" in planner_payloads[0]

    store = SweepStore(case)
    try:
        roles = [r["role"] for r in store.rows("SELECT role FROM invocation_records ORDER BY id")]
        assert roles.count("strategist") == 1
        assert store.latest_audit(result["run_id"]) is not None
        assert "coverage_completeness_pct" in result and "chains_count" in result
    finally:
        store.close()


def test_strategist_failure_does_not_abort_sweep(case):
    known = [f"h{i}.example.test" for i in range(6)]
    existing = record(case, "ct", "example.test", known)
    plans = iter([[{"tool": "tenant", "target": name}] for name in known])

    def engine(name, payload):
        if payload["instructions"].startswith("You are the STRATEGIST"):
            raise ValueError("strategist provider timeout")
        if payload["instructions"].startswith("You are the RECON PLANNER"):
            return json.dumps(next(plans, []))
        return json.dumps({"observations": [], "exposures": []})

    result = sweep_engine.run_sweep(
        config(case, max_rounds=6, analyze=True),
        execute=lambda argv: {"artifact": existing, "findings": []},
        describe=ghostrecon.describe_error, invoke=engine,
    )
    assert result["state"] == "completed"
    warnings = [r["summary"] for r in activity(case) if r["worker"] == "strategist" and r["is_error"]]
    assert warnings and "continuing without redirection" in warnings[0]


def test_checkpoint_backlog_carryover_and_cli_auto_resume(case, monkeypatch, capsys):
    # Shrink chunk cap so a 5-artifact batch leaves 3 artifacts in unanalyzed_backlog on run 1.
    monkeypatch.setattr(sweep_engine, "ANALYZE_SAMPLE", 2)
    monkeypatch.setattr(sweep_engine, "MAX_ANALYZE_CHUNKS", 1)

    created_ids = []

    def batch_exec(argv):
        with lock(case):
            db = Investigation(case)
            edge = ghostrecon.pivot(db, "domain", "example.test", "probe", "active")
            for i in range(5):
                sha = hashlib.sha256(f"art-{i}".encode()).hexdigest()
                uid = ghostrecon.observe(db, edge, "fixture", {"host": f"s{i}.example.test", "http_status": 200}, sha)["artifact"]
                created_ids.append(uid)
            db.save()
        return {"artifacts": list(created_ids), "findings": []}

    analyzed_run1 = []
    planner1 = Planner(
        [[{"tool": "ct", "target": "example.test"}]],
        analysis=lambda p: (analyzed_run1.extend(a["artifact"] for a in p["artifacts"]), {"observations": [], "exposures": []})[1],
    )
    res1 = sweep_engine.run_sweep(
        config(case, max_rounds=1, analyze=True, tools=("ct", "dns_records")),
        execute=batch_exec, describe=ghostrecon.describe_error, invoke=planner1,
    )
    assert len(analyzed_run1) == 2

    store = SweepStore(case)
    try:
        cp1 = store.latest_checkpoint(res1["run_id"])
        assert cp1 is not None
        assert len(cp1["analyzed_artifact_ids"]) == 2
        assert len(cp1["unanalyzed_backlog"]) == 3
    finally:
        store.close()

    # Now resume via CLI `auto --resume` (WITHOUT --seed!) and verify backlog drains + parent_run_id links!
    monkeypatch.setattr(sweep_engine, "MAX_ANALYZE_CHUNKS", 4)
    analyzed_run2 = []
    monkeypatch.setattr(ghostrecon, "sub_dispatch", lambda *a, **kw: {"artifacts": [], "findings": []})
    replies = iter([
        json.dumps([{"tool": "dns_records", "target": "example.test"}]),
        json.dumps([]),
    ])

    def fake_invoke(eng_name, payload, **kwargs):
        if payload["instructions"].startswith("You are the ANALYST"):
            analyzed_run2.extend(a["artifact"] for a in payload["artifacts"])
            return json.dumps({"observations": [], "exposures": []})
        return next(replies, "[]")

    monkeypatch.setattr(reasoning, "invoke", fake_invoke)
    assert ghostrecon.main(["--state-dir", str(case), "auto", "--resume", "--max-rounds", "2", "--quiet"]) == 0
    res2 = json.loads(capsys.readouterr().out)
    assert res2["state"] == "completed"
    # All 3 backlog artifacts from run 1 were drained on run 2 without re-analyzing the first 2!
    assert len(analyzed_run2) == 3
    assert set(analyzed_run1).isdisjoint(analyzed_run2)
    assert set(analyzed_run1) | set(analyzed_run2) == set(created_ids)

    store = SweepStore(case)
    try:
        r2 = store.run(res2["run_id"])
        assert r2["parent_run_id"] == res1["run_id"]
        assert r2["seed_value"] == "example.test"
    finally:
        store.close()


def test_end_of_sweep_drains_multiple_hypothesis_batches(case, monkeypatch):
    monkeypatch.setattr(sweep_engine, "JUDGE_SAMPLE", 2)
    # Create 5 pending hypotheses that already have evidence waiting for the reviewer.
    with lock(case):
        db = Investigation(case)
        for i in range(5):
            host = f"hyp{i}.example.test"
            edge = ghostrecon.pivot(db, "domain", host, "takeover", "passive")
            sha = hashlib.sha256(f"tk-{i}".encode()).hexdigest()
            obs = ghostrecon.observe(db, edge, "fixture", {"host": host, "classification": "review"}, sha)["artifact"]
            lead = db.record("artifacts", {"pivot": edge, "confidence": "inferred", "related": obs,
                                           "facts": {"note": f"check {host}"}})
            fid = db.finding(lead, "dangling_dns")
            db.findings["findings"][fid]["check"] = {"tool": "takeover", "target": host, "state": "pending"}
        db.save()

    batches = []

    def review(payload):
        hyps = payload["hypotheses"]
        batches.append(len(hyps))
        return {"judgements": [
            {"id": h["id"], "verdict": "refuted", "impact": "none", "preconditions": [], "reason": "not vulnerable"}
            for h in hyps
        ]}

    planner = Planner([[]], review=review)
    res = sweep_engine.run_sweep(
        config(case, analyze=True), execute=Tools(case), describe=ghostrecon.describe_error, invoke=planner,
    )
    assert res["state"] == "completed"
    # 5 hypotheses drained in 3 batches of 2 + 2 + 1!
    assert batches == [2, 2, 1]
    assert all(row["status"] == "false_positive" for row in Investigation(case).findings["findings"].values())


# 4. Concurrency Unlock (Network I/O outside case lock) ----------------------------------------

def test_dispatch_unlocks_network_io_for_probe_github_run_and_builtin_collect(case, monkeypatch):
    monkeypatch.setattr(ghostrecon, "rate_limit", lambda *a, **kw: lambda *x, **y: None)
    active = {"n": 0, "peak": 0}
    guard = threading.Lock()
    barrier = threading.Barrier(2, timeout=5)

    def enter_io():
        with guard:
            active["n"] += 1
            active["peak"] = max(active["peak"], active["n"])
        barrier.wait()

    def leave_io():
        with guard:
            active["n"] -= 1

    # (a) collection-only `run --source ct` runs concurrently without holding directory/.lock
    def fake_passive(self, source, kind, value, *options):
        enter_io()
        try:
            sha = hashlib.sha256(f"{source}:{value}".encode()).hexdigest()
            return [f"a.{value}"], sha, [], "crt.sh"
        finally:
            leave_io()

    monkeypatch.setattr(Network, "passive", fake_passive)

    def call(argv):
        return ghostrecon.dispatch(ghostrecon.register_parser().parse_args(["--state-dir", str(case), *argv]))

    t1 = threading.Thread(target=call, args=(["run", "--source", "ct", "--kind", "domain", "--seed", "example.test"],))
    t2 = threading.Thread(target=call, args=(["run", "--source", "ct", "--kind", "domain", "--seed", "sub.example.test"],))
    t1.start()
    t2.start()
    t1.join(5)
    t2.join(5)
    assert active["peak"] == 2

    # (b) `probe`, `scan-github`, and built-in `collect --tool dnsx --builtin` do NOT hold directory/.lock during I/O!
    lock_free = {}

    def assert_lock_not_held(label):
        # Acquiring lock(case) in the same process succeeds immediately if dispatch did not take it before network I/O.
        with lock(case):
            lock_free[label] = True

    monkeypatch.setattr(active_probe, "collect", lambda net, host: (
        assert_lock_not_held("probe"),
        [({"host": host, "http_status": 200}, "1" * 64, [], "fixture")],
    )[1])
    monkeypatch.setattr(github_remote, "collect", lambda net, *a: (
        assert_lock_not_held("scan-github"),
        [({"inventory": "repositories", "entries": []}, "2" * 64, [], "api.github.com")],
    )[1])
    monkeypatch.setattr(kali_wrappers, "dns_observation", lambda net, host: (
        assert_lock_not_held("dnsx"),
        ({"host": host, "record_type": "A", "answers": ["93.184.215.10"], "hostnames": []}, "3" * 64, [], "dns.google"),
    )[1])

    call(["probe", "--mode", "active", "--target", "www.example.test"])
    call(["scan-github", "--org", "acme-org"])
    call(["collect", "--tool", "dnsx", "--target", "www.example.test", "--builtin"])
    assert lock_free == {"probe": True, "scan-github": True, "dnsx": True}


# 5. Wave 3 Audit Security Hardening Regressions -----------------------------------------------

def test_pid_alive_rejects_booleans_negative_zero_and_overflow():
    assert sweep_store._pid_alive(True) is False
    assert sweep_store._pid_alive(False) is False
    assert sweep_store._pid_alive(0) is False
    assert sweep_store._pid_alive(-42) is False
    assert sweep_store._pid_alive(1 << 40) is False
    assert sweep_store._pid_alive("1234") is False
    assert sweep_store._pid_alive(os.getpid()) is True


def test_reconcile_interrupted_handles_bad_pid_and_rolls_back_atomically(tmp_path, monkeypatch):
    store = SweepStore(tmp_path)
    try:
        bad_run = store.start_run(
            mode="passive", seed_kind="domain", seed_value="badpid.test", goal="",
            engine="claude", max_rounds=5, max_tool_calls=20, pid=0,
        )
        old_stamp = (datetime.now(timezone.utc) - timedelta(seconds=240)).isoformat()
        store.write("UPDATE sweep_runs SET pid = 'not-a-pid', heartbeat_at = ? WHERE id = ?", (old_stamp, bad_run))

        recovered = store.reconcile_interrupted(current_pid=os.getpid())
        assert recovered == [bad_run]
        assert store.run(bad_run)["state"] == "interrupted"

        # Atomic transaction rollback: force sweep_tool_runs UPDATE to abort and confirm sweep_runs stays 'running'.
        atomic_run = store.start_run(
            mode="passive", seed_kind="domain", seed_value="atomic.test", goal="",
            engine="claude", max_rounds=5, max_tool_calls=20, pid=999997,
        )
        store.start_tool(atomic_run, 1, "ct", "atomic.test")
        store.write(
            "CREATE TRIGGER fail_tool_update BEFORE UPDATE ON sweep_tool_runs "
            "BEGIN SELECT RAISE(ABORT, 'simulated failure'); END;"
        )
        monkeypatch.setattr(sweep_store, "_pid_alive", lambda pid: False)
        with pytest.raises(sqlite3.IntegrityError, match="simulated failure"):
            store.reconcile_interrupted(current_pid=os.getpid())
        assert store.run(atomic_run)["state"] == "running"
    finally:
        store.close()


def test_start_run_scrubs_config_json_preserving_valid_json(tmp_path):
    store = SweepStore(tmp_path)
    secret = "ghp_" + "A" * 36
    try:
        r1 = store.start_run(
            mode="passive", seed_kind="domain", seed_value="cfg.test", goal="",
            engine="claude", max_rounds=5, max_tool_calls=20, pid=1,
            config_json={"mode": "passive", "note": f"token={secret}"},
        )
        r2 = store.start_run(
            mode="passive", seed_kind="domain", seed_value="cfg2.test", goal="",
            engine="claude", max_rounds=5, max_tool_calls=20, pid=1,
            config_json=json.dumps({"mode": "active", "nested": [secret]}),
        )
        c1 = store.run(r1)["config_json"]
        c2 = store.run(r2)["config_json"]
        assert secret not in c1 and secret not in c2
        parsed1 = json.loads(c1)
        parsed2 = json.loads(c2)
        assert "[redacted]" in parsed1["note"]
        assert "[redacted]" in parsed2["nested"][0]
    finally:
        store.close()


def test_analyze_preserves_unanalyzed_backlog_on_engine_error(case, monkeypatch):
    monkeypatch.setattr(sweep_engine, "ANALYZE_SAMPLE", 2)
    monkeypatch.setattr(sweep_engine, "MAX_ANALYZE_CHUNKS", 4)

    created = []
    with lock(case):
        db = Investigation(case)
        edge = ghostrecon.pivot(db, "domain", "example.test", "probe", "active")
        for i in range(5):
            sha = hashlib.sha256(f"backlog-err-{i}".encode()).hexdigest()
            uid = ghostrecon.observe(db, edge, "fixture", {"host": f"b{i}.example.test", "http_status": 200}, sha)["artifact"]
            created.append(uid)
        db.save()

    calls = {"n": 0}

    def flaky_invoke(eng_name, payload):
        calls["n"] += 1
        if calls["n"] == 2:
            raise ValueError("HTTP 503 service unavailable")
        return json.dumps({"observations": [], "exposures": []})

    eng = sweep_engine.Sweep(config(case, analyze=True), execute=None, describe=str, invoke=flaky_invoke)
    eng.run_id = eng.store.start_run(
        mode="passive", seed_kind="domain", seed_value="example.test", goal="",
        engine="claude", max_rounds=5, max_tool_calls=20, pid=os.getpid(),
    )
    try:
        with pytest.raises(sweep_engine.EngineError):
            eng.analyze(Investigation(case), created)
        assert len(eng.analyzed_ids) == 2
        assert len(eng.unanalyzed_backlog) == 3
        assert set(eng.analyzed_ids) | set(eng.unanalyzed_backlog) == set(created)
        assert set(eng.analyzed_ids).isdisjoint(eng.unanalyzed_backlog)
    finally:
        eng.store.close()
