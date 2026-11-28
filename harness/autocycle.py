"""Orchestrator: chain the harness phases into one autonomous cycle.

A cycle, per program:
  1. monitor   - re-fetch the watchlist (data/<prog>_watch.txt), detect changes,
                 harvest new endpoints from JS.
  2. authz     - if an identities file exists, replay stored endpoints (+ probe
                 variants) across A/B/anon, with semantic leak detection; flag
                 interesting results as hypotheses.
  3. digest    - summarize the top leads.

What it NEVER does autonomously:
  - submit anything (programs DQ unvalidated automated reports),
  - send state-changing requests (writes need approve_writes + a human),
  - act outside scope or above the rate limit (the guarded client enforces both).

Run one cycle with `python -m harness auto <program>`, or on a schedule via the
`loop` / `schedule` skills. Sessions in the identities file expire, so the authz
phase is only as fresh as the cookies you last supplied.
"""
from __future__ import annotations

from pathlib import Path

import yaml

from . import db, digest as digest_mod
from .authz import ANON, AuthzDiffer, Identity
from .client import GuardedClient
from .importer import CapturedRequest
from .monitor import monitor
from .scope import Scope
from .variants import gen_variants


def run_cycle(conn, program_file: str, *, data_dir: str = "data",
              approve_writes: bool = False, use_variants: bool = True,
              agent_name: str | None = None) -> dict:
    scope = Scope.load(program_file)
    agent = agent_name or f"cycle-{scope.name}"
    summary = {"program": scope.name, "changes": [], "new_endpoints": 0,
               "flagged": 0, "skipped": []}
    db.heartbeat(conn, agent, program=scope.name, role="autocycle",
                 status="running", task="starting cycle")

    if not scope.automation_allowed:
        summary["skipped"].append("automation_allowed is false; monitor/authz not run")
        summary["digest"] = digest_mod.build(conn, scope.name)
        db.heartbeat(conn, agent, status="done", task="automation off - digest only")
        return summary

    data = Path(data_dir)
    watch = data / f"{scope.name}_watch.txt"
    ids_file = data.parent / f"identities.{scope.name}.yaml"

    client = GuardedClient(scope, conn)
    try:
        # Phase 1: change monitoring + endpoint harvest
        if watch.exists():
            db.heartbeat(conn, agent, status="running", task="monitoring watchlist")
            urls = [ln.strip() for ln in watch.read_text(encoding="utf-8").splitlines()
                    if ln.strip() and not ln.startswith("#")]
            changes = monitor(conn, client, urls)
            summary["changes"] = [(c.url, c.state) for c in changes if c.state != "same"]
            summary["new_endpoints"] = sum(len(c.new_endpoints) for c in changes)
        else:
            summary["skipped"].append(f"no watchlist at {watch} (monitor skipped)")

        # Phase 2: authz differential (only if we have sessions)
        if ids_file.exists():
            db.heartbeat(conn, agent, status="running", task="authz differ")
            cfg = yaml.safe_load(ids_file.read_text(encoding="utf-8"))
            owner = Identity(cfg["owner"]["label"], cfg["owner"]["headers"])
            others = [Identity(o["label"], o.get("headers", {})) for o in cfg.get("others", [])]
            if cfg.get("include_anon", True):
                others.append(ANON)
            id_map = cfg.get("id_map", {})
            rows = conn.execute(
                "SELECT value FROM assets WHERE program=? AND kind='endpoint'",
                (scope.name,)).fetchall()
            reqs = []
            for r in rows:
                method, _, url = r["value"].partition(" ")
                base = CapturedRequest(method=method, url=url, headers={})
                reqs.append(base)
                if use_variants:
                    reqs.extend(v for _, v in gen_variants(base, id_map or None))
            results = AuthzDiffer(client, owner, others, approve_writes=approve_writes,
                                  owner_markers=cfg.get("owner_markers", [])).run(reqs)
            for res in results:
                if not res.interesting:
                    continue
                db.add_hypothesis(
                    conn, scope.name,
                    title=f"[{res.verdict}] {res.request.method} "
                          f"{res.request.path_template or res.request.url}",
                    detail=f"{res.note}\nstatuses: {res.status}", source="authz-auto")
                summary["flagged"] += 1
        else:
            summary["skipped"].append(
                f"no {ids_file.name} (authz skipped - add sessions to enable)")
    finally:
        client.close()

    summary["digest"] = digest_mod.build(conn, scope.name)
    db.heartbeat(conn, agent, status="done",
                 task=f"cycle complete: +{summary['new_endpoints']} endpoints, "
                      f"{summary['flagged']} flagged")
    return summary


def format_summary(s: dict) -> str:
    lines = [f"=== cycle: {s['program']} ==="]
    for url, state in s["changes"]:
        lines.append(f"  {state.upper()}  {url}")
    if s["new_endpoints"]:
        lines.append(f"  + {s['new_endpoints']} new endpoint(s) harvested")
    if s["flagged"]:
        lines.append(f"  ! {s['flagged']} authz result(s) flagged as hypotheses")
    for sk in s["skipped"]:
        lines.append(f"  (skipped) {sk}")
    lines.append("")
    lines.append(s["digest"])
    return "\n".join(lines)
