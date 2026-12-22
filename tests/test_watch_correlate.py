"""Deterministic tests for Wave 3B watch active cors/graphql dispatch, watch exposure-chain
correlation alerts, and CLI correlate / audit / --case subparser wiring."""

import hashlib
import json
import threading

import pytest

import ghostrecon
from harness import reasoning, watch
from harness.collectors import kali_runner
from harness.scope import Scope
from harness.state import Investigation, lock
from harness.sweep_store import SweepStore


@pytest.fixture
def case(tmp_path, monkeypatch):
    (tmp_path / "scope.json").write_text(json.dumps({
        "investigation": "fixture",
        "allow": ["example.test", "*.example.test"],
        "exclude": ["excluded.example.test"],
    }))
    monkeypatch.setattr(ghostrecon, "rate_limit", lambda *a, **kw: lambda *x, **y: None)
    monkeypatch.setattr(kali_runner, "locate", lambda name: None)
    return tmp_path


def _record(directory, kind, seed_val, source, facts, *, mode="passive", rows=()):
    with lock(directory):
        db = Investigation(directory)
        edge = ghostrecon.pivot(db, kind, seed_val, source, mode)
        sha = hashlib.sha256(json.dumps([source, seed_val, facts], sort_keys=True).encode()).hexdigest()
        res = ghostrecon.observe(db, edge, "fixture", facts, sha, rows)
        db.save()
    return res


def test_watch_active_auto_sweep_dispatches_cors_and_graphql(case, monkeypatch):
    monkeypatch.setattr(
        watch.ct_live, "filter_stream_lines",
        lambda *a, **kw: (["api.example.test"], [], "f" * 64),
    )
    dispatched = []

    def fake_exec(cmd):
        dispatched.append(cmd)
        if cmd[0] == "cors":
            return {"artifacts": ["a1"], "findings": ["f-cors"]}
        if cmd[0] == "graphql":
            return {"artifacts": ["a2"], "findings": ["f-gql"]}
        return {"artifacts": [], "findings": []}

    result = watch.run_watch(
        case, named=False, scope=Scope(case / "scope.json"),
        domains=[], mode="active", auto_sweep=True,
        ct_stream_lines=[], execute_command=fake_exec,
    )
    tools_run = [cmd[2] if cmd[0] == "collect" else cmd[0] for cmd in dispatched]
    assert tools_run == ["dnsx", "takeover", "probe", "exposures", "cors", "graphql"]
    exposure_sources = {a["source"] for a in result["alerts"] if a["type"] == "new_exposure"}
    assert exposure_sources == {"cors", "graphql"}


def test_watch_emits_deduplicated_exposure_chain_alerts_for_fresh_hosts(case, monkeypatch):
    # Pre-existing leaked credential tied to example.test root.
    _record(
        case, "domain", "example.test", "github-search",
        {"host": "example.test"},
        rows=[{
            "secret_type": "aws_access_key",
            "secret_value_hash": "a" * 64,
            "masked_preview": "AKIA****XXXX",
            "severity": "critical",
            "repo_or_url": "https://github.com/acme/web",
            "file_path": ".env",
        }],
    )
    # Pre-existing unrelated surface on old.example.test (must NOT trigger alert when fresh host is newapi.example.test).
    _record(
        case, "domain", "old.example.test", "cors",
        {"host": "old.example.test", "disclosure": True,
         "cors_probes": [{"origin": "https://evil.invalid", "reflected_with_credentials": True}]},
        mode="active",
    )

    # Fresh subdomain newapi.example.test arrives and active auto_sweep records credentialed CORS on it.
    fresh_batches = iter([["newapi.example.test"], ["newapi.example.test"]])
    monkeypatch.setattr(
        watch.ct_live, "poll_delta",
        lambda net, root, **kw: ({"hostnames": []}, "b" * 64, "certspotter", "c1", next(fresh_batches)),
    )

    def fake_exec(cmd):
        if cmd[0] == "cors":
            _record(
                case, "domain", "newapi.example.test", "cors",
                {"host": "newapi.example.test", "disclosure": True,
                 "cors_probes": [{"origin": "https://evil.invalid", "reflected_with_credentials": True}]},
                mode="active",
            )
        return {"artifacts": [], "findings": []}

    first = watch.run_watch(
        case, named=False, scope=Scope(case / "scope.json"),
        domains=["example.test"], mode="active", auto_sweep=True, execute_command=fake_exec,
    )
    chain_alerts = [a for a in first["alerts"] if a["type"] == "exposure_chain"]
    assert len(chain_alerts) == 1
    assert chain_alerts[0]["chain_type"] == "secret_to_surface_chain"
    assert "newapi.example.test" in chain_alerts[0]["affected_assets"]
    assert "old.example.test" not in chain_alerts[0]["affected_assets"]

    state = watch.load_watch_state(case)
    assert chain_alerts[0]["chain_id"] in state["seen_chain_ids"]

    # Force same host fresh again in a second cycle: seen_chain_ids deduplicates it!
    state["known_hosts"] = []
    watch.save_watch_state(case, state)
    second = watch.run_watch(
        case, named=False, scope=Scope(case / "scope.json"),
        domains=["example.test"], mode="active", auto_sweep=False,
    )
    assert [a for a in second["alerts"] if a["type"] == "exposure_chain"] == []


def test_cli_correlate_audit_and_case_subparsers(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(kali_runner, "locate", lambda name: None)
    state_dir = tmp_path / "state"
    cases_dir = tmp_path / "cases"
    base = ["--state-dir", str(state_dir), "--cases-dir", str(cases_dir)]

    assert ghostrecon.main([*base, "case", "create", "demo-case", "--type", "client-surface"]) == 0
    capsys.readouterr()
    assert ghostrecon.main([*base, "scope", "add", "acme.test", "*.acme.test", "--case", "demo-case"]) == 0
    capsys.readouterr()

    case_dir = cases_dir / "demo-case"
    _record(
        case_dir, "domain", "acme.test", "github-search",
        {"host": "acme.test"},
        rows=[{
            "secret_type": "stripe_secret",
            "secret_value_hash": "c" * 64,
            "masked_preview": "sk_l****1234",
            "severity": "critical",
            "repo_or_url": "https://github.com/acme/api",
        }],
    )
    _record(
        case_dir, "domain", "api.acme.test", "graphql",
        {"host": "api.acme.test", "path": "/graphql", "disclosure": True,
         "graphql_introspection": {"open": True, "type_count": 42}},
        mode="active",
    )

    # 1. `correlate --case` is READ_ONLY (does not block behind case lock) and returns chains.
    held, release = threading.Event(), threading.Event()

    def hold_lock():
        with lock(case_dir):
            held.set()
            release.wait(5)

    holder = threading.Thread(target=hold_lock)
    holder.start()
    held.wait(5)
    try:
        rc = ghostrecon.main([*base, "correlate", "--case", "demo-case"])
    finally:
        release.set()
        holder.join()
    assert rc == 0
    corr = json.loads(capsys.readouterr().out)
    assert corr["summary"]["total_chains"] >= 1
    assert corr["chains"][0]["type"] == "secret_to_surface_chain"

    # 2. Deterministic `audit --case` computes coverage and persists to sweep_audits.
    assert ghostrecon.main([*base, "audit", "--case", "demo-case"]) == 0
    cov = json.loads(capsys.readouterr().out)
    assert cov["root_domain"] == "acme.test"
    assert cov["domains"]["graphql_checked"] == 1

    store = SweepStore(case_dir)
    try:
        saved = store.latest_audit()
        assert saved is not None and saved["completeness_pct"] == cov["completeness_pct"]
    finally:
        store.close()

    # 3. `audit --llm --case` passes role="auditor" and persists invocation + audit.
    seen_roles = []

    def fake_invoke(engine, payload, *, model=None, role=None):
        seen_roles.append((engine, model, role))
        return json.dumps({
            "blind_spots": ["Run dns_records on acme.test"],
            "campaign_priorities": ["Disable GraphQL introspection on api.acme.test"],
            "scope_recommendations": [],
            "executive_note": "One secret-to-surface chain was detected on api.acme.test.",
        })

    monkeypatch.setattr(reasoning, "invoke", fake_invoke)
    assert ghostrecon.main([*base, "audit", "--llm", "--engine", "claude", "--model", "sonnet", "--case", "demo-case"]) == 0
    llm_out = json.loads(capsys.readouterr().out)
    assert seen_roles == [("claude", "sonnet", "auditor")]
    assert llm_out["executive_note"].startswith("One secret-to-surface chain")
    store = SweepStore(case_dir)
    try:
        inv = store.invocation(llm_out["invocation"])
        assert inv["role"] == "auditor"
    finally:
        store.close()

    # 4. Verify --case parses cleanly on all newly registered subcommands.
    parser = ghostrecon.register_parser()
    for argv in (
        ["correlate", "--case", "demo-case"],
        ["audit", "--case", "demo-case"],
        ["cors", "--target", "api.acme.test", "--case", "demo-case"],
        ["graphql", "--target", "api.acme.test", "--case", "demo-case"],
        ["finding-report", "a" * 64, "--case", "demo-case"],
        ["exchanges", "--case", "demo-case"],
        ["github-actions", "--org", "acme", "--case", "demo-case"],
    ):
        parsed = parser.parse_args(argv)
        assert parsed.case_slug == "demo-case"
