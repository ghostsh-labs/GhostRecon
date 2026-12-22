"""Deterministic tests for harness/audit.py and multi-tool settlement in harness/checks.py."""

import hashlib
import json

import ghostrecon
from harness import audit, checks
from harness.collectors import kali_runner
from harness.scope import Scope
from harness.state import Investigation
from harness.sweep_store import SweepStore


def _write_scope(directory, allow, exclude=()):
    path = directory / "scope.json"
    path.write_text(json.dumps({"investigation": "audit-fixture", "allow": list(allow), "exclude": list(exclude)}))
    return Scope(path)


def _sha(label):
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _obs(db, kind, seed_val, source, facts, *, mode="passive", platform="fixture", label=None):
    edge = ghostrecon.pivot(db, kind, seed_val, source, mode)
    sha = _sha(label or f"{source}:{seed_val}:{json.dumps(facts, sort_keys=True)}")
    return ghostrecon.observe(db, edge, platform, facts, sha)["artifact"], edge, sha


def test_coverage_audit_empty_case_returns_zero_completeness(tmp_path, monkeypatch):
    monkeypatch.setattr(kali_runner, "locate", lambda name: None)
    scope = _write_scope(tmp_path, ["acme.test"])
    db = Investigation(tmp_path)

    report = audit.coverage_audit(db, scope)
    assert report["root_domain"] == "acme.test"
    assert report["completeness_pct"] == 0
    assert report["domains"]["total_discovered"] == 0
    assert report["ips"]["total_discovered"] == 0
    assert report["orgs"]["github_orgs_discovered"] == 0
    assert report["unanalyzed_artifacts"] == 0
    assert report["failed_tools"] == {"total_failed": 0, "by_tool": {}, "recent": []}
    # Batch *_all tools must NOT appear in passive root_collectors
    all_rc = set(report["root_collectors"]["run"]) | set(report["root_collectors"]["available_not_run"]) | set(report["root_collectors"]["unavailable"])
    assert not any(name.endswith("_all") for name in all_rc)


def test_coverage_audit_tracks_domains_ips_orgs_scope_blocks_and_failures(tmp_path, monkeypatch):
    monkeypatch.setattr(kali_runner, "locate", lambda name: None)
    # Allow only acme.test and www.acme.test, NOT api.acme.test -> api.acme.test will be scope_blocked
    scope = _write_scope(tmp_path, ["acme.test", "www.acme.test"], exclude=["excluded.acme.test"])
    db = Investigation(tmp_path)

    _obs(db, "domain", "acme.test", "ct", ["acme.test", "www.acme.test", "api.acme.test", "excluded.acme.test"])
    _obs(db, "domain", "acme.test", "dns-records", {"host": "acme.test", "dmarc_policy": "reject"})
    _obs(db, "domain", "www.acme.test", "dns", {"host": "www.acme.test", "record_type": "A", "answers": ["93.184.215.10", "104.16.1.5"]})
    _obs(
        db, "domain", "www.acme.test", "probe",
        {
            "host": "www.acme.test",
            "address": "93.184.215.10",
            "github_orgs": ["acme-labs"],
            "huggingface_orgs": ["acme-ai"],
        },
        mode="active",
    )
    _obs(db, "domain", "www.acme.test", "exposures", {"host": "www.acme.test", "checked": [], "exposed": [], "debug_pages": []}, mode="active")
    _obs(db, "domain", "www.acme.test", "cors", {"host": "www.acme.test", "cors_probes": []}, mode="active")
    _obs(db, "domain", "www.acme.test", "graphql", {"host": "www.acme.test", "graphql_introspection": {"open": False}}, mode="active")
    _obs(db, "domain", "www.acme.test", "takeover", {"host": "www.acme.test", "classification": "none"})
    _obs(db, "ip", "93.184.215.10", "ioc-enrich", {"ip": "93.184.215.10", "ports": [443]})
    _obs(db, "domain", "api.acme.test", "dns", {"host": "api.acme.test", "record_type": "A", "answers": ["93.184.215.20"]})
    _obs(db, "organization", "acme-labs", "github-events", {"org": "acme-labs"})

    # Add a SweepStore with a failed dispatch
    store = SweepStore(tmp_path)
    try:
        run_id = store.start_run(
            mode="active", seed_kind="domain", seed_value="acme.test", goal="test",
            engine="claude", max_rounds=5, max_tool_calls=20, pid=1,
        )
        tr = store.start_tool(run_id, 1, "urlscan", "acme.test")
        store.finish_tool(tr, "failed", 0, "HTTP 429 rate limited")

        report = audit.coverage_audit(db, scope, store)
    finally:
        store.close()

    assert report["root_domain"] == "acme.test"
    dom = report["domains"]
    assert dom["total_discovered"] == 3  # acme.test, www.acme.test, api.acme.test (excluded.acme.test dropped)
    assert dom["resolved"] == 2
    assert dom["probed"] == 1
    assert dom["exposures_checked"] == 1
    assert dom["cors_checked"] == 1
    assert dom["graphql_checked"] == 1
    assert dom["takeover_checked"] == 1
    assert dom["scope_blocked"] == 1
    assert dom["scope_blocked_hosts"] == ["api.acme.test"]
    assert "ghostrecon.py scope add api.acme.test" in dom["scope_suggestions"]

    ips = report["ips"]
    assert ips["total_discovered"] == 3  # 93.184.215.10, 104.16.1.5 (CDN), 93.184.215.20 (non-CDN unenriched)
    assert ips["cdn_edge_count"] == 1
    assert ips["ioc_enriched"] == 1
    assert ips["non_cdn_unenriched"] == ["93.184.215.20"]

    orgs = report["orgs"]
    assert orgs["github_orgs_discovered"] == 1
    assert orgs["github_orgs_pivoted"] == 0
    assert orgs["github_orgs_events_checked"] == 1
    assert orgs["github_orgs_actions_audited"] == 0
    assert orgs["hf_orgs_discovered"] == 1
    assert orgs["hf_orgs_scanned"] == 0

    rc = report["root_collectors"]
    assert {"ct", "dns_records"} <= set(rc["run"])
    assert "cloud_recon" in rc["available_not_run"]
    assert "subfinder" in rc["unavailable"]

    assert report["failed_tools"]["total_failed"] == 1
    assert report["failed_tools"]["by_tool"] == {"urlscan": 1}
    assert 0 < report["completeness_pct"] < 100
    codes = {s["code"] for s in report["blind_spots"]}
    assert {"scope_blocked_hosts", "unenriched_non_cdn_ips", "unaudited_github_orgs", "unscanned_hf_orgs", "tool_failures"} <= codes
    assert "ghostrecon.py scope add api.acme.test" in report["recommended_next_steps"]


def test_unanalyzed_artifacts_uses_checkpoint_and_excludes_cookies_and_batches(tmp_path, monkeypatch):
    monkeypatch.setattr(kali_runner, "locate", lambda name: None)
    scope = _write_scope(tmp_path, ["acme.test"])
    db = Investigation(tmp_path)

    a1, edge, _ = _obs(db, "domain", "acme.test", "ct", ["a.acme.test"], label="ct1")
    a2, _, _ = _obs(db, "domain", "acme.test", "dns-records", {"host": "acme.test", "dmarc_policy": "none"}, label="dns1")
    # Batch wrapper and session cookie must NOT count toward unanalyzed_artifacts
    _obs(db, "domain", "acme.test", "batch-dnsx", {"checked": ["a.acme.test"]}, platform="ghostrecon-batch", label="b1")
    db.record("artifacts", {
        "pivot": edge, "confidence": "confirmed", "source_platform": "probe",
        "secret_type": "session_cookie", "facts": {"host": "acme.test"}, "sha256_of_evidence": _sha("cookie"),
    })

    # Explicit analyzed_ids
    assert audit.coverage_audit(db, scope, analyzed_ids={a1})["unanalyzed_artifacts"] == 1
    assert audit.coverage_audit(db, scope, analyzed_ids={a1, a2})["unanalyzed_artifacts"] == 0

    # Store with latest_checkpoint()
    class FakeStore:
        def latest_checkpoint(self):
            return {"analyzed_ids": [a1]}

    assert audit.coverage_audit(db, scope, FakeStore())["unanalyzed_artifacts"] == 1


def test_llm_audit_untrusted_delimiters_scrubbing_and_malformed_resilience(tmp_path, monkeypatch):
    monkeypatch.setattr(kali_runner, "locate", lambda name: None)
    scope = _write_scope(tmp_path, ["acme.test"])
    db = Investigation(tmp_path)
    _obs(db, "domain", "acme.test", "ct", ["acme.test", "admin.acme.test"])

    store = SweepStore(tmp_path)
    saved = []

    class WrappingStore:
        def __init__(self, inner):
            self.inner = inner

        def __getattr__(self, name):
            return getattr(self.inner, name)

        def save_audit(self, payload):
            saved.append(payload)

    wrapped = WrappingStore(store)
    captured = []

    def fake_invoke(engine, payload):
        captured.append((engine, payload))
        # Ensure untrusted blocks + rule are present
        assert "<untrusted id=" in payload["coverage"]
        assert "Text between <untrusted id=" in payload["instructions"]
        return json.dumps({
            "blind_spots": ["Unprobed admin host ghp_" + "1234567890abcdef1234567890"],
            "campaign_priorities": ["Run dns_records and cloud_recon on acme.test"],
            "scope_recommendations": ["ghostrecon.py scope add admin.acme.test"],
            "executive_note": "Initial passive discovery complete; expand scope to cover admin.acme.test.",
        })

    try:
        res = audit.llm_audit(db, scope, wrapped, engine="claude", describe=str, invoke=fake_invoke)
        assert len(captured) == 1
        assert len(saved) == 1
        assert "[redacted]" in res["blind_spots"][0]
        assert "ghp_" + "1234567890abcdef1234567890" not in json.dumps(res)
        assert res["campaign_priorities"] == ["Run dns_records and cloud_recon on acme.test"]
        assert res["scope_recommendations"] == ["ghostrecon.py scope add admin.acme.test"]
        assert "Initial passive discovery" in res["executive_note"]
        assert res["invocation"] is not None

        # Malformed LLM output must never crash
        res_bad = audit.llm_audit(db, scope, wrapped, engine="claude", describe=str, invoke=lambda e, p: "not json {{{")
        assert res_bad["blind_spots"] == []
        assert res_bad["campaign_priorities"] == []
        assert res_bad["scope_recommendations"] == []
        assert res_bad["executive_note"] == ""
    finally:
        store.close()


# --- Multi-tool deterministic settlement in harness/checks.py ---

def _pending_hypothesis(db, tool, target, category="exposed_service", status="unverified"):
    base_art, edge, _ = _obs(db, "domain", target, "probe", {"host": target}, label=f"base:{tool}:{target}")
    lead = db.record("artifacts", {
        "pivot": edge, "confidence": "inferred", "related": base_art,
        "relationship": "exposure_lead", "facts": {"note": f"check {tool} on {target}", "check": {"tool": tool, "target": target}},
    })
    fid = db.finding(lead, category)
    row = db.findings["findings"][fid]
    row["status"] = status
    row["check"] = {"tool": tool, "target": target, "state": "pending"}
    return fid, row


def test_checks_settle_refutes_five_additional_tools_deterministically(tmp_path):
    db = Investigation(tmp_path)

    # 1. takeover (claimed + none)
    _, r_tk_claimed = _pending_hypothesis(db, "takeover", "a.acme.test", category="dangling_dns")
    _, _, sha_tk1 = _obs(db, "domain", "a.acme.test", "takeover", {"host": "a.acme.test", "classification": "claimed"})
    _, r_tk_none = _pending_hypothesis(db, "takeover", "b.acme.test", category="dangling_dns")
    _, _, sha_tk2 = _obs(db, "domain", "b.acme.test", "takeover", {"host": "b.acme.test", "classification": "none"})
    # dangling must NOT be refuted
    _, r_tk_dangling = _pending_hypothesis(db, "takeover", "c.acme.test", category="dangling_dns")
    _obs(db, "domain", "c.acme.test", "takeover", {"host": "c.acme.test", "classification": "dangling"})

    # 2. cors (no reflection vs reflection)
    _, r_cors_no = _pending_hypothesis(db, "cors", "d.acme.test")
    _, _, sha_cors = _obs(db, "domain", "d.acme.test", "cors", {
        "host": "d.acme.test",
        "cors_probes": [{"probe": "arbitrary_origin", "reflected_with_credentials": False}],
    }, mode="active")
    _, r_cors_yes = _pending_hypothesis(db, "cors", "e.acme.test")
    _obs(db, "domain", "e.acme.test", "cors", {
        "host": "e.acme.test", "disclosure": True,
        "cors_probes": [{"probe": "arbitrary_origin", "reflected_with_credentials": True}],
    }, mode="active")

    # 3. graphql (closed vs open)
    _, r_gql_no = _pending_hypothesis(db, "graphql", "f.acme.test")
    _, _, sha_gql = _obs(db, "domain", "f.acme.test", "graphql", {
        "host": "f.acme.test", "graphql_introspection": {"open": False},
    }, mode="active")
    _, r_gql_yes = _pending_hypothesis(db, "graphql", "g.acme.test")
    _obs(db, "domain", "g.acme.test", "graphql", {
        "host": "g.acme.test", "disclosure": True, "graphql_introspection": {"open": True},
    }, mode="active")

    # 4. exposures (clean vs exposed)
    _, r_exp_no = _pending_hypothesis(db, "exposures", "h.acme.test")
    _, _, sha_exp = _obs(db, "domain", "h.acme.test", "exposures", {
        "host": "h.acme.test", "checked": [{"path": "/.env", "status": 404}], "exposed": [], "debug_pages": [],
    }, mode="active")
    _, r_exp_yes = _pending_hypothesis(db, "exposures", "i.acme.test")
    _obs(db, "domain", "i.acme.test", "exposures", {
        "host": "i.acme.test", "checked": [{"path": "/.env", "status": 200}], "exposed": ["/.env"], "debug_pages": [],
    }, mode="active")

    # 5. origin (fingerprints present + no match vs handshake match)
    _, r_orig_no = _pending_hypothesis(db, "origin", "j.acme.test")
    _, _, sha_orig = _obs(db, "domain", "j.acme.test", "origin", {
        "host": "j.acme.test",
        "fingerprints": {"certificate_sha256": 1, "tls_spki_sha256": 1, "favicon_mmh3": 0},
        "candidates": [{"ip": "198.51.100.2", "result": "different certificate"}],
    }, mode="active")
    _, r_orig_yes = _pending_hypothesis(db, "origin", "k.acme.test")
    _obs(db, "domain", "k.acme.test", "origin", {
        "host": "k.acme.test", "candidate_ip": "198.51.100.3", "matches_certificate": True, "matches_spki": False,
    }, mode="active", label="orig-hs")
    _obs(db, "domain", "k.acme.test", "origin", {
        "host": "k.acme.test",
        "fingerprints": {"certificate_sha256": 1, "tls_spki_sha256": 0, "favicon_mmh3": 0},
        "candidates": [{"ip": "198.51.100.3", "result": "serves the target's certificate"}],
    }, mode="active", label="orig-sum")

    # Operator-confirmed finding must NEVER be overridden
    _, r_op = _pending_hypothesis(db, "graphql", "l.acme.test", status="confirmed_exposure")
    _obs(db, "domain", "l.acme.test", "graphql", {"host": "l.acme.test", "graphql_introspection": {"open": False}}, mode="active")

    changed = checks.settle(db)
    assert changed == 6

    assert r_tk_claimed["status"] == "false_positive" and r_tk_claimed["check"]["outcome"] == "claimed"
    assert r_tk_claimed["check"]["evidence_sha256"] == sha_tk1
    assert r_tk_none["status"] == "false_positive" and r_tk_none["check"]["outcome"] == "none"
    assert r_tk_none["check"]["evidence_sha256"] == sha_tk2
    assert r_tk_dangling["status"] == "unverified" and r_tk_dangling["check"]["state"] == "pending"

    assert r_cors_no["status"] == "false_positive" and r_cors_no["check"]["outcome"] == "no_cors_reflection"
    assert r_cors_no["check"]["evidence_sha256"] == sha_cors
    assert r_cors_yes["status"] == "unverified" and r_cors_yes["check"]["state"] == "pending"

    assert r_gql_no["status"] == "false_positive" and r_gql_no["check"]["outcome"] == "introspection_closed"
    assert r_gql_no["check"]["evidence_sha256"] == sha_gql
    assert r_gql_yes["status"] == "unverified" and r_gql_yes["check"]["state"] == "pending"

    assert r_exp_no["status"] == "false_positive" and r_exp_no["check"]["outcome"] == "no_exposures"
    assert r_exp_no["check"]["evidence_sha256"] == sha_exp
    assert r_exp_yes["status"] == "unverified" and r_exp_yes["check"]["state"] == "pending"

    assert r_orig_no["status"] == "false_positive" and r_orig_no["check"]["outcome"] == "no_matching_origin"
    assert r_orig_no["check"]["evidence_sha256"] == sha_orig
    assert r_orig_yes["status"] == "unverified" and r_orig_yes["check"]["state"] == "pending"

    assert r_op["status"] == "confirmed_exposure" and r_op["check"]["state"] == "pending"


def test_tool_outcome_takeover_uses_only_newest_classification_never_falls_through_stale(tmp_path):
    db = Investigation(tmp_path)
    _, r_tk = _pending_hypothesis(db, "takeover", "stale.acme.test", category="dangling_dns")

    # Older confirmed takeover artifact said 'claimed'
    old_id, _, _ = _obs(db, "domain", "stale.acme.test", "takeover", {
        "host": "stale.acme.test", "classification": "claimed",
    }, label="tk-old")
    db.planner["artifacts"][old_id]["first_seen"] = "2026-01-01T00:00:00+00:00"
    db.planner["artifacts"][old_id]["last_seen"] = "2026-01-01T00:00:00+00:00"

    # Newer confirmed takeover artifact now says 'dangling'
    new_id, _, _ = _obs(db, "domain", "stale.acme.test", "takeover", {
        "host": "stale.acme.test", "classification": "dangling",
    }, label="tk-new")
    db.planner["artifacts"][new_id]["first_seen"] = "2026-01-02T00:00:00+00:00"
    db.planner["artifacts"][new_id]["last_seen"] = "2026-01-02T00:00:00+00:00"

    assert checks.tool_outcome(db, "takeover", "stale.acme.test") is None
    assert checks.settle(db) == 0
    assert r_tk["status"] == "unverified" and r_tk["check"]["state"] == "pending"


def test_tool_outcome_origin_requires_all_candidates_different_certificate_and_newest_only(tmp_path):
    db = Investigation(tmp_path)

    # 1. Passive mode result must NEVER refute
    _obs(db, "domain", "passive.acme.test", "origin", {
        "host": "passive.acme.test",
        "fingerprints": {"certificate_sha256": 1, "tls_spki_sha256": 0, "favicon_mmh3": 0},
        "candidates": [{"ip": "198.51.100.1", "result": "not contacted (passive mode)"}],
    }, mode="passive", label="orig-passive")
    assert checks.tool_outcome(db, "origin", "passive.acme.test") is None

    # 2. Mixed error + different certificate must NEVER refute
    _obs(db, "domain", "err.acme.test", "origin", {
        "host": "err.acme.test",
        "fingerprints": {"certificate_sha256": 1, "tls_spki_sha256": 0, "favicon_mmh3": 0},
        "candidates": [
            {"ip": "198.51.100.1", "result": "different certificate"},
            {"ip": "198.51.100.2", "result": "TLS timeout"},
        ],
    }, mode="active", label="orig-err")
    assert checks.tool_outcome(db, "origin", "err.acme.test") is None

    # 3. Empty candidates list must NEVER refute
    _obs(db, "domain", "empty.acme.test", "origin", {
        "host": "empty.acme.test",
        "fingerprints": {"certificate_sha256": 1, "tls_spki_sha256": 0, "favicon_mmh3": 0},
        "candidates": [],
    }, mode="active", label="orig-empty")
    assert checks.tool_outcome(db, "origin", "empty.acme.test") is None

    # 4. Newer passive/incomplete summary must NOT fall through to older active all-different summary
    old_id, _, _ = _obs(db, "domain", "newer.acme.test", "origin", {
        "host": "newer.acme.test",
        "fingerprints": {"certificate_sha256": 1, "tls_spki_sha256": 0, "favicon_mmh3": 0},
        "candidates": [{"ip": "198.51.100.1", "result": "different certificate"}],
    }, mode="active", label="orig-old-active")
    db.planner["artifacts"][old_id]["last_seen"] = "2026-01-01T00:00:00+00:00"
    new_id, _, _ = _obs(db, "domain", "newer.acme.test", "origin", {
        "host": "newer.acme.test",
        "fingerprints": {"certificate_sha256": 1, "tls_spki_sha256": 0, "favicon_mmh3": 0},
        "candidates": [{"ip": "198.51.100.9", "result": "not contacted (passive mode)"}],
    }, mode="passive", label="orig-new-passive")
    db.planner["artifacts"][new_id]["last_seen"] = "2026-01-02T00:00:00+00:00"
    assert checks.tool_outcome(db, "origin", "newer.acme.test") is None


def test_tool_outcome_cors_and_exposures_require_nonempty_probes_and_checked(tmp_path):
    db = Investigation(tmp_path)

    # Empty cors_probes must not refute (and must not fall through to older non-empty record)
    old_cors, _, _ = _obs(db, "domain", "cors.acme.test", "cors", {
        "host": "cors.acme.test",
        "cors_probes": [{"probe": "arbitrary_origin", "reflected_with_credentials": False}],
    }, mode="active", label="cors-old")
    db.planner["artifacts"][old_cors]["last_seen"] = "2026-01-01T00:00:00+00:00"
    new_cors, _, _ = _obs(db, "domain", "cors.acme.test", "cors", {
        "host": "cors.acme.test", "cors_probes": [],
    }, mode="active", label="cors-empty")
    db.planner["artifacts"][new_cors]["last_seen"] = "2026-01-02T00:00:00+00:00"
    assert checks.tool_outcome(db, "cors", "cors.acme.test") is None

    # Empty exposures.checked must not refute (and must not fall through to older non-empty record)
    old_exp, _, _ = _obs(db, "domain", "exp.acme.test", "exposures", {
        "host": "exp.acme.test", "checked": [{"path": "/.env", "status": 404}], "exposed": [], "debug_pages": [],
    }, mode="active", label="exp-old")
    db.planner["artifacts"][old_exp]["last_seen"] = "2026-01-01T00:00:00+00:00"
    new_exp, _, _ = _obs(db, "domain", "exp.acme.test", "exposures", {
        "host": "exp.acme.test", "checked": [], "exposed": [], "debug_pages": [],
    }, mode="active", label="exp-empty")
    db.planner["artifacts"][new_exp]["last_seen"] = "2026-01-02T00:00:00+00:00"
    assert checks.tool_outcome(db, "exposures", "exp.acme.test") is None


def test_llm_audit_strips_duplicate_blind_spots_and_bounds_prompt_to_turn_bytes(tmp_path, monkeypatch):
    monkeypatch.setattr(kali_runner, "locate", lambda name: None)
    scope = _write_scope(tmp_path, ["acme.test"])
    db = Investigation(tmp_path)

    # Create a large case with many blocked hosts, unenriched IPs, findings, and failed tools.
    hosts = [f"very-long-subdomain-name-{i:03d}.acme.test" for i in range(40)]
    _obs(db, "domain", "acme.test", "ct", hosts)
    for i in range(25):
        art, _, _ = _obs(
            db, "domain", f"h{i:02d}.acme.test", "dns",
            {"host": f"h{i:02d}.acme.test", "record_type": "A", "answers": [f"198.51.100.{i + 1}"],
             "note": f"Finding detail {i} " + ("x" * 180)},
            label=f"dns-{i}",
        )
        db.finding(art, "exposed_service")

    store = SweepStore(tmp_path)
    try:
        run_id = store.start_run(
            mode="active", seed_kind="domain", seed_value="acme.test", goal="big",
            engine="claude", max_rounds=5, max_tool_calls=50, pid=1,
        )
        for i in range(12):
            tr = store.start_tool(run_id, 1, "urlscan", f"target-{i:02d}.acme.test")
            store.finish_tool(tr, "failed", 0, f"HTTP 429 rate limited detail {i} " + ("y" * 200))

        # Force a tight turn_bytes ceiling to exercise progressive trimming thoroughly.
        monkeypatch.setattr(audit.reasoning, "turn_bytes", lambda _e=None: 6000)
        captured = []

        def fake_invoke(engine, payload):
            captured.append(payload)
            return json.dumps({
                "blind_spots": ["ok"], "campaign_priorities": ["ok"],
                "scope_recommendations": [], "executive_note": "bounded",
            })

        res = audit.llm_audit(db, scope, store, engine="claude", describe=str, invoke=fake_invoke)
        assert len(captured) == 1
        sent = captured[0]
        serialized = json.dumps(sent, ensure_ascii=True)
        assert len(serialized) <= 6000 - 512
        # blind_spots must NOT be duplicated inside payload["coverage"]
        assert '"blind_spots"' not in sent["coverage"]
        # Full deterministic report returned to caller MUST still retain blind_spots
        assert res["coverage"]["blind_spots"]
    finally:
        store.close()
