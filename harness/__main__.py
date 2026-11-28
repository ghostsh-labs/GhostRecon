"""CLI:  python -m harness <command>        (terminal home is `ghostbounty.py`; see README)

These are the individual jobs GhostBounty and you draw on directly.

CODEX WORKER - read-only breadth sweeps -> hypotheses to verify
  worker [--once] [--dry-run]           runs queued read-only Codex sweeps

WEB TESTING - live in-scope targets; every request is scope-checked and logged
  check   <program.yaml> <url>          is this URL in scope?
  fetch   <program.yaml> <url>          scope-checked GET
  import  <program.yaml> <file.har>     load captured browser traffic
  pw capture | pw identities ...        log in through a browser, capture the session
  sessions <program> A.har B:B.har      build identities.<program>.yaml from HARs
  authz   <program.yaml> <ids.yaml>     replay endpoints as each account, diff for leaks
  monitor <program.yaml> <urls.txt>     re-fetch tracked assets, report changes
  auto    <program.yaml>                one cycle: monitor + authz + digest
  sourcemap | graphql | discover <program.yaml> <url>     recon helpers
  subdomains <program> <domain>         passive subdomain list
  analyze <program> <bodyfile>          passive-scan a saved response (no requests)
  endpoints [program]                   list stored endpoints

CODE / CONTRACT AUDITING - local; untrusted repos are read, never executed
  web3 init | map | reach | delta | ki | lint | slither | test | checklist | report

LEADS -> FINDINGS - the evidence gate; nothing is ever auto-submitted
  hyp add | list | set                  leads to test
  task | step | goal set | tasks        log work so it shows in the console
  finding <program> <title> --evidence ... [--poc CMD]    draft a finding
  retest  <finding_id> [--verified]     re-run the PoC; verified only if it reproduces
  report  <finding_id>                  paste-ready writeup draft
  poc     <kind>                        PoC scaffolds
  digest [program] | status [program]   what needs your attention
"""
from __future__ import annotations

import argparse
import sys

import yaml

from . import db, digest as digest_mod, report as report_mod
from .authz import ANON, AuthzDiffer, Identity
from .client import GuardedClient
from .importer import CapturedRequest, dedupe, import_har, parse_har
from .scope import Scope, ScopeError
from .variants import gen_variants


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="harness")
    p.add_argument("--db", default="data/harness.db")
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("check", "fetch"):
        s = sub.add_parser(name)
        s.add_argument("program")
        s.add_argument("url")
    s = sub.add_parser("import")
    s.add_argument("program")
    s.add_argument("har")
    s = sub.add_parser("authz")
    s.add_argument("program")
    s.add_argument("identities")
    s.add_argument("--approve-writes", action="store_true",
                   help="also replay POST/PUT/PATCH/DELETE (sends state-changing requests)")
    s.add_argument("--no-variants", action="store_true",
                   help="replay only the captured requests, skip generated probe variants")
    s = sub.add_parser("monitor")
    s.add_argument("program")
    s.add_argument("urls", help="text file, one URL per line")
    s = sub.add_parser("endpoints")
    s.add_argument("program", nargs="?")
    hp = sub.add_parser("hyp")
    hpsub = hp.add_subparsers(dest="hypcmd", required=True)
    a = hpsub.add_parser("add")
    a.add_argument("program")
    a.add_argument("title")
    a.add_argument("--detail", default=None)
    a.add_argument("--source", default="claude-code")
    a.add_argument("--status", default="open", choices=["open", "testing", "disproved", "confirmed"])
    hl = hpsub.add_parser("list")
    hl.add_argument("program", nargs="?")
    hs = hpsub.add_parser("set")
    hs.add_argument("id", type=int)
    hs.add_argument("status", choices=["open", "testing", "disproved", "confirmed"])
    # --- task mode (goal->loop logged to the DB; me as the engine) ---
    tk = sub.add_parser("task")
    tk.add_argument("program"); tk.add_argument("goal")
    tk.add_argument("--agent", default=None)
    tk.add_argument("--priority", type=int, default=1)
    stp = sub.add_parser("step")
    stp.add_argument("program"); stp.add_argument("agent"); stp.add_argument("action"); stp.add_argument("detail")
    stp.add_argument("--result", default=None); stp.add_argument("--signal", default=None)
    stp.add_argument("--hyp", type=int, default=None); stp.add_argument("--status", default="running")
    fd = sub.add_parser("finding")
    fd.add_argument("program"); fd.add_argument("title")
    fd.add_argument("--evidence", required=True, help="concrete proof / PoC (required)")
    fd.add_argument("--severity", default=None, choices=["critical", "high", "medium", "low", "info"])
    fd.add_argument("--hyp", type=int, default=None)
    fd.add_argument("--poc", default=None, help="reproducing command that `retest` can re-run")
    rt = sub.add_parser("retest")
    rt.add_argument("finding_id", type=int)
    rt.add_argument("--timeout", type=int, default=120)
    rt.add_argument("--verified", action="store_true",
                    help="stamp the finding 'verified' if the PoC runs clean")
    rt.add_argument("--force", action="store_true",
                    help="run a PoC the command-guard flags (only for your own authorized PoC)")
    gl = sub.add_parser("goal")
    glsub = gl.add_subparsers(dest="goalcmd", required=True)
    gset = glsub.add_parser("set")
    gset.add_argument("id", type=int)
    gset.add_argument("status", choices=["pending", "active", "proven", "disproven", "exhausted"])
    gset.add_argument("--verdict", default=None)
    s = sub.add_parser("tasks"); s.add_argument("program", nargs="?")
    s = sub.add_parser("subdomains")
    s.add_argument("program")
    s.add_argument("domain", help="apex domain, e.g. wolt.com")
    s.add_argument("--live", action="store_true", help="also probe liveness (hits in-scope hosts)")
    s = sub.add_parser("poc")
    s.add_argument("kind")
    s.add_argument("--base", default="https://TARGET"); s.add_argument("--path", default="PATH")
    s.add_argument("--contract", default="Target")
    s = sub.add_parser("sessions")
    s.add_argument("program")
    s.add_argument("owner_har", help="HAR captured while logged in as the owner account")
    s.add_argument("others", nargs="*", help="LABEL:path.har for each other account")
    s.add_argument("--host", default=None)
    s.add_argument("--marker", action="append", default=[], help="owner identifier (repeatable)")
    for name in ("sourcemap", "graphql", "discover"):
        sp = sub.add_parser(name)
        sp.add_argument("program")
        sp.add_argument("url")
    s = sub.add_parser("analyze")
    s.add_argument("program")
    s.add_argument("bodyfile", help="file with the response body (and optional headers)")
    s.add_argument("--url", default="(captured)")
    s.add_argument("--status", type=int, default=0)
    s.add_argument("--marker", default=None, help="a value you injected, to detect reflection")
    s = sub.add_parser("auto")
    s.add_argument("program")
    s.add_argument("--approve-writes", action="store_true")
    s.add_argument("--no-variants", action="store_true")
    s = sub.add_parser("digest")
    s.add_argument("program", nargs="?")
    s = sub.add_parser("worker", aliases=["orchestrate"])
    s.add_argument("--poll", type=int, default=6)
    s.add_argument("--once", action="store_true")
    s.add_argument("--dry-run", action="store_true")
    s.add_argument("--codex", default=None)
    s.add_argument("--target", default=None)
    s = sub.add_parser("report")
    s.add_argument("finding_id", type=int)
    # playwright capture: you log in, the harness grabs the session + endpoints
    p2 = sub.add_parser("pw")
    pw2 = p2.add_subparsers(dest="pwcmd", required=True)
    pc = pw2.add_parser("capture")
    pc.add_argument("program"); pc.add_argument("start_url")
    pc.add_argument("--label", default="A")
    pc.add_argument("--headless", action="store_true", help="(login needs headed; default headed)")
    pid = pw2.add_parser("identities")
    pid.add_argument("program"); pid.add_argument("--domain", required=True)
    pid.add_argument("--owner", default="A"); pid.add_argument("--others", nargs="*", default=["B"])
    pid.add_argument("--marker", action="append", default=[])
    # web3 audit track (local Solidity / Foundry; no HTTP scope needed)
    w = sub.add_parser("web3")
    w3 = w.add_subparsers(dest="w3cmd", required=True)
    wi = w3.add_parser("init"); wi.add_argument("contest"); wi.add_argument("--git", default=None)
    wi.add_argument("--commit", default=None, help="pin to an exact commit (competition commit)")
    wm = w3.add_parser("map"); wm.add_argument("contest"); wm.add_argument("src")
    wt = w3.add_parser("test"); wt.add_argument("repo"); wt.add_argument("--match", default=None)
    wt.add_argument("--contract", default=None); wt.add_argument("--fork", default=None)
    ws = w3.add_parser("slither"); ws.add_argument("contest"); ws.add_argument("repo")
    w3.add_parser("checklist")
    wrch = w3.add_parser("reach"); wrch.add_argument("src")
    wrch.add_argument("--all", action="store_true", help="list every external fn, not just permissionless sinks")
    wki = w3.add_parser("ki")
    wki.add_argument("action", choices=["import", "check", "list"])
    wki.add_argument("contest")
    wki.add_argument("rest", nargs="*", help="import: <file>; check: <hypothesis text>")
    wdl = w3.add_parser("delta"); wdl.add_argument("ours"); wdl.add_argument("upstream")
    wln = w3.add_parser("lint"); wln.add_argument("src")
    wln.add_argument("--sev", choices=["high", "medium", "low"], default="low")
    wr = w3.add_parser("report"); wr.add_argument("finding_id", type=int)
    s = sub.add_parser("status")
    s.add_argument("program", nargs="?")
    args = p.parse_args(argv)

    conn = db.connect(args.db)

    if args.cmd == "check":
        scope = Scope.load(args.program)
        try:
            scope.check(args.url)
            print(f"IN SCOPE   {args.url}")
            return 0
        except ScopeError as e:
            print(f"BLOCKED    {args.url}\n  reason: {e}")
            return 1

    if args.cmd == "fetch":
        scope = Scope.load(args.program)
        if not scope.automation_allowed:
            print("Refusing: automation_allowed is false in the program file. "
                  "Read the program rules and set it to true only if they permit automated testing.")
            return 2
        client = GuardedClient(scope, conn)
        try:
            r = client.get(args.url, identity="anon")
            print(f"{r.status_code}  {len(r.content)} bytes  {r.url}")
            return 0
        except ScopeError as e:
            print(f"BLOCKED: {e}")
            return 1
        finally:
            client.close()

    if args.cmd == "import":
        scope = Scope.load(args.program)
        summary = import_har(conn, scope, args.har)
        print(f"parsed {summary['total']} unique requests: "
              f"{summary['in_scope']} in scope, {summary['out_of_scope']} skipped (out of scope)")
        return 0

    if args.cmd == "authz":
        scope = Scope.load(args.program)
        if not scope.automation_allowed:
            print("Refusing: automation_allowed is false in the program file. "
                  "Confirm the program permits automated testing, then set it to true.")
            return 2
        cfg = yaml.safe_load(open(args.identities, encoding="utf-8"))
        owner = Identity(cfg["owner"]["label"], cfg["owner"]["headers"])
        others = [Identity(o["label"], o.get("headers", {})) for o in cfg.get("others", [])]
        if cfg.get("include_anon", True):
            others.append(ANON)
        owner_markers = cfg.get("owner_markers", [])   # A's ids/email to detect leaks of
        id_map = cfg.get("id_map", {})                 # A's id -> B's id, for id-swap variants
        # replay the endpoints captured for this program
        rows = conn.execute(
            "SELECT value FROM assets WHERE program=? AND kind='endpoint'", (scope.name,)
        ).fetchall()
        reqs = []
        for row in rows:
            method, _, url = row["value"].partition(" ")
            base = CapturedRequest(method=method, url=url, headers={})
            reqs.append(base)
            if not args.no_variants:
                reqs.extend(v for _, v in gen_variants(base, id_map or None))
        if not reqs:
            print("No stored endpoints. Run `import` on a HAR first.")
            return 1
        print(f"testing {len(reqs)} requests (incl. variants) across "
              f"{len(others)+1} identities...")
        client = GuardedClient(scope, conn)
        try:
            results = AuthzDiffer(client, owner, others,
                                  approve_writes=args.approve_writes,
                                  owner_markers=owner_markers).run(reqs)
        finally:
            client.close()
        flagged = 0
        for r in results:
            if not r.interesting:
                continue
            flagged += 1
            hid = db.add_hypothesis(
                conn, scope.name,
                title=f"[{r.verdict}] {r.request.method} {r.request.path_template or r.request.url}",
                detail=f"{r.note}\nstatuses: {r.status}", source="authz")
            print(f"  #{hid}  {r.verdict:<20} {r.request.method} {r.request.url}\n"
                  f"        {r.note}")
        print(f"\n{len(results)} endpoints replayed, {flagged} flagged as hypotheses. "
              f"Review with `status {scope.name}`. Verify by hand before trusting any of them.")
        return 0

    if args.cmd == "monitor":
        scope = Scope.load(args.program)
        if not scope.automation_allowed:
            print("Refusing: automation_allowed is false in the program file.")
            return 2
        from .monitor import monitor
        urls = [ln.strip() for ln in open(args.urls, encoding="utf-8")
                if ln.strip() and not ln.startswith("#")]
        client = GuardedClient(scope, conn)
        try:
            changes = monitor(conn, client, urls)
        except ScopeError as e:
            print(f"BLOCKED: {e}")
            return 1
        finally:
            client.close()
        for c in changes:
            tag = {"new": "NEW    ", "changed": "CHANGED", "same": "same   "}[c.state]
            print(f"  {tag} {c.url}")
            for ep in c.new_endpoints:
                print(f"           + endpoint {ep}")
            if c.secret_hits:
                print(f"           ! {c.secret_hits} secret-like string(s) present - inspect by hand")
        return 0

    if args.cmd == "endpoints":
        if args.program:
            sql = ("SELECT program, kind, value FROM assets "
                   "WHERE program=? AND kind IN ('endpoint','js') ORDER BY value")
            params = (args.program,)
        else:
            sql = ("SELECT program, kind, value FROM assets "
                   "WHERE kind IN ('endpoint','js') ORDER BY program, value")
            params = ()
        rows = conn.execute(sql, params).fetchall()
        for r in rows:
            print(f"  [{r['program']}] {r['kind']:<9} {r['value']}")
        print(f"\n{len(rows)} endpoint(s)/script(s) stored.")
        return 0

    if args.cmd == "hyp":
        if args.hypcmd == "add":
            hid = db.add_hypothesis(conn, args.program, args.title,
                                    detail=args.detail, source=args.source)
            if args.status != "open":
                conn.execute("UPDATE hypotheses SET status=? WHERE id=?", (args.status, hid))
                conn.commit()
            print(f"added hypothesis #{hid} [{args.status}] {args.title}")
            return 0
        if args.hypcmd == "list":
            where, params = ("WHERE program=?", (args.program,)) if args.program else ("", ())
            rows = conn.execute(
                f"SELECT id, program, status, source, title FROM hypotheses {where} "
                "ORDER BY id DESC", params).fetchall()
            for r in rows:
                print(f"  #{r['id']:<4} [{r['program']}] {r['status']:<10} ({r['source']}) {r['title']}")
            print(f"\n{len(rows)} hypothesis(es).")
            return 0
        if args.hypcmd == "set":
            cur = conn.execute("UPDATE hypotheses SET status=? WHERE id=?",
                               (args.status, args.id))
            conn.commit()
            print(f"#{args.id} -> {args.status}" if cur.rowcount else f"no hypothesis #{args.id}")
            return 0 if cur.rowcount else 1

    if args.cmd == "task":
        agent = args.agent or f"task-{args.program}"
        db.heartbeat(conn, agent, program=args.program, role="task",
                     status="planning", task=args.goal[:80], model="claude-code")
        gid = db.add_goal(conn, args.program, args.goal, priority=args.priority)
        db.set_goal_status(conn, gid, "active")
        # seed sub-goals from open hypotheses not already goals (backend-free)
        rows = conn.execute(
            "SELECT id, title FROM hypotheses WHERE program=? AND status='open' "
            "AND id NOT IN (SELECT hypothesis_id FROM goals WHERE hypothesis_id IS NOT NULL)",
            (args.program,)).fetchall()
        for r in rows:
            db.add_goal(conn, args.program, r["title"], hypothesis_id=r["id"], priority=3)
        db.log_step(conn, args.program, agent, "task", args.goal, result=f"task started; goal #{gid}")
        db.log_step(conn, args.program, agent, "plan",
                    f"seeded {len(rows)} sub-goal(s) from open hypotheses")
        db.heartbeat(conn, agent, status="running")
        print(f"TASK #{gid} started for '{args.program}'  (agent: {agent})")
        print(f"  goal: {args.goal}")
        print(f"  seeded {len(rows)} sub-goal(s) from open hypotheses")
        print("  log progress as you work:")
        print(f"    python -m harness step {args.program} {agent} <action> \"<detail>\" [--signal ...]")
        print(f"    python -m harness finding {args.program} \"<title>\" --evidence \"<PoC>\" --severity high")
        print(f"    python -m harness goal set <id> proven --verdict \"...\"")
        return 0

    if args.cmd == "step":
        sid = db.log_step(conn, args.program, args.agent, args.action, args.detail,
                          result=args.result, signal=args.signal, hypothesis_id=args.hyp)
        db.heartbeat(conn, args.agent, program=args.program, status=args.status,
                     task=args.detail[:80])
        print(f"step #{sid} [{args.agent}] {args.action}: {args.detail}"
              + (f"  !{args.signal}" if args.signal else ""))
        return 0

    if args.cmd == "finding":
        fid = db.add_finding(conn, args.program, args.title, args.evidence,
                             severity=args.severity, hypothesis_id=args.hyp, poc=args.poc)
        print(f"DRAFT finding #{fid} [{args.severity or 'none'}] {args.title}")
        if args.poc:
            print(f"  PoC stored — re-confirm anytime with: python -m harness retest {fid}")
        print("  draft only — verify the PoC, then submit manually; the harness never auto-submits")
        return 0

    if args.cmd == "retest":
        f = conn.execute("SELECT * FROM findings WHERE id=?", (args.finding_id,)).fetchone()
        if not f:
            print(f"no finding #{args.finding_id}")
            return 1
        poc = f["poc"] if "poc" in f.keys() else None
        if not poc:
            print(f"finding #{args.finding_id} has no stored PoC. "
                  f'Add one: finding ... --poc "<reproducing command>"')
            return 1
        print(f"retesting #{args.finding_id} [{f['severity'] or 'none'}] {f['title']}")
        from . import cmdguard
        ok, why = cmdguard.check_command(poc)
        if not ok and not args.force:
            print(f"  REFUSED by command-guard: {why}")
            print("  a PoC should be read-only + in-scope. If this is your own authorized PoC, re-run with --force.")
            db.log_step(conn, f["program"], "retester", "retest",
                        f"#{args.finding_id} {f['title']}", result=f"refused: {why}", signal="blocked")
            return 2
        print(f"  $ {poc}")
        import subprocess
        try:
            # Run the PoC in bash so `VAR=val cmd`, pipes and `;` work (our probe
            # scripts / forge tests are bash-style); fall back to the platform shell.
            try:
                r = subprocess.run(["bash", "-c", poc], capture_output=True, text=True,
                                   timeout=args.timeout, cwd=".")
            except FileNotFoundError:
                r = subprocess.run(poc, shell=True, capture_output=True, text=True,
                                   timeout=args.timeout, cwd=".")
            out = ((r.stdout or "") + (r.stderr or "")).strip()
            tail = "\n".join(out.splitlines()[-15:])
            print("  --- output tail ---\n" + ("\n".join("  " + ln for ln in tail.splitlines()) or "  (no output)"))
            ok = r.returncode == 0
            db.log_step(conn, f["program"], "retester", "retest",
                        f"#{args.finding_id} {f['title']}", result=f"exit {r.returncode}",
                        signal=None if ok else "stale")
            print(f"  exit {r.returncode} — " +
                  ("PoC ran clean" if ok else "PoC did NOT run clean (fixed/stale? re-verify before submitting)"))
            if args.verified and ok:
                conn.execute("UPDATE findings SET status='verified' WHERE id=?", (args.finding_id,))
                conn.commit()
                print(f"  finding #{args.finding_id} -> verified")
            return 0 if ok else 1
        except subprocess.TimeoutExpired:
            print(f"  TIMEOUT after {args.timeout}s")
            db.log_step(conn, f["program"], "retester", "retest",
                        f"#{args.finding_id} {f['title']}", result="timeout", signal="stale")
            return 1

    if args.cmd == "goal":
        if args.goalcmd == "set":
            db.set_goal_status(conn, args.id, args.status, verdict=args.verdict)
            print(f"goal #{args.id} -> {args.status}" + (f"  ({args.verdict})" if args.verdict else ""))
            return 0

    if args.cmd == "tasks":
        where, params = ("WHERE program=?", (args.program,)) if args.program else ("", ())
        goals = conn.execute(
            f"SELECT id, program, title, status, verdict FROM goals {where} "
            "ORDER BY CASE status WHEN 'active' THEN 0 WHEN 'pending' THEN 1 ELSE 2 END, id DESC "
            "LIMIT 40", params).fetchall()
        for g in goals:
            v = f"  [{g['verdict']}]" if g["verdict"] else ""
            print(f"#{g['id']:<4} {g['status']:<10} {g['program']:<16} {g['title']}{v}")
        ags = conn.execute(
            f"SELECT name, status, task, model FROM agents {where} ORDER BY updated DESC LIMIT 12",
            params).fetchall()
        if ags:
            print("\nagents:")
            for a in ags:
                print(f"  [{a['status']:<8}] {a['name']:<20} {a['model'] or '':<14} {a['task'] or ''}")
        print(f"\n{len(goals)} goal(s).")
        return 0

    if args.cmd == "subdomains":
        from . import subdomains as sd
        scope = Scope.load(args.program)
        found = sd.from_crtsh(args.domain)
        scoped = sd.in_scope(found, scope)
        print(f"crt.sh: {len(found)} subdomains, {len(scoped)} in scope")
        for h in scoped:
            db.upsert_asset(conn, scope.name, "host", h)
            print(f"  {h}")
        if args.live and scope.automation_allowed:
            client = GuardedClient(scope, conn)
            try:
                for h, st in sd.liveness(client, scoped):
                    print(f"  LIVE {st}  {h}")
            finally:
                client.close()
        return 0

    if args.cmd == "poc":
        from . import pocs
        try:
            print(pocs.scaffold(args.kind, base=args.base, path=args.path, contract=args.contract))
        except ValueError as e:
            print(f"{e}")
            return 1
        return 0

    if args.cmd == "sessions":
        from .sessions import sessions_to_identities, write_identities
        others = {}
        for spec in args.others:
            if ":" not in spec:
                print(f"bad --other spec (want LABEL:path.har): {spec}")
                return 1
            lbl, path = spec.split(":", 1)
            others[lbl] = path
        try:
            cfg = sessions_to_identities(args.owner_har, others, host=args.host,
                                         owner_markers=args.marker or None)
        except (ValueError, FileNotFoundError) as e:
            print(e)
            return 1
        out = f"identities.{Scope.load(args.program).name}.yaml" if args.program.endswith(".yaml") \
            else f"identities.{args.program}.yaml"
        write_identities(out, cfg)
        print(f"wrote {out}: owner + {len(others)} other(s). "
              f"Review it, then run `authz`/`plan`.")
        return 0

    if args.cmd in ("sourcemap", "graphql", "discover"):
        scope = Scope.load(args.program)
        if not scope.automation_allowed:
            print("Refusing: automation_allowed is false in the program file.")
            return 2
        client = GuardedClient(scope, conn)
        try:
            if args.cmd == "sourcemap":
                from .sourcemaps import discover as sm_discover
                r = sm_discover(client, args.url)
                if not r.available:
                    print("No source map found.")
                    return 0
                print(f"source map: {r.map_url}\n{len(r.sources)} sources, "
                      f"{len(r.endpoints)} endpoints, {len(r.secrets)} secret-like")
                for e in r.endpoints[:40]:
                    print(f"  endpoint {e}")
                for s in r.secrets[:10]:
                    print(f"  ! secret {s}")
            elif args.cmd == "graphql":
                from .graphql import introspect
                s = introspect(client, args.url)
                if not s.enabled:
                    print("GraphQL introspection off or not a GraphQL endpoint.")
                    return 0
                print(f"queries ({len(s.queries)}): " + ", ".join(n for n, _ in s.queries))
                print(f"mutations ({len(s.mutations)}): " + ", ".join(n for n, _ in s.mutations))
                print("sensitive (test authz): " + ", ".join(s.sensitive))
            else:  # discover
                from .discovery import discover_content, discover_params
                for h in discover_params(client, args.url):
                    print(f"  param {h.value}  ({h.status}) {h.note}")
                for h in discover_content(client, args.url):
                    print(f"  path  /{h.value}  ({h.status}) {h.note}")
        except ScopeError as e:
            print(f"BLOCKED: {e}")
            return 1
        finally:
            client.close()
        return 0

    if args.cmd == "analyze":
        from .checks import analyze_response, rank
        raw = open(args.bodyfile, "rb").read()
        sigs = rank(analyze_response(args.url, args.status, {}, raw, sent_marker=args.marker))
        if not sigs:
            print("No signals. (Passive check only - absence of signal is not proof of safety.)")
            return 0
        kept = 0
        for s in sigs:
            print(f"  [{s.severity:<6}] {s.name:<18} {s.detail}")
            if s.evidence:
                print(f"            evidence: {s.evidence}")
            if s.severity in ("high", "medium"):
                db.add_hypothesis(
                    conn, args.program,
                    title=f"[{s.severity}:{s.name}] {s.detail}",
                    detail=f"from {args.url}\nevidence: {s.evidence}", source="analyze")
                kept += 1
        print(f"\n{len(sigs)} signal(s); {kept} recorded as hypotheses. "
              f"Verify every one by hand before trusting it.")
        return 0

    if args.cmd == "auto":
        from .autocycle import format_summary, run_cycle
        s = run_cycle(conn, args.program, approve_writes=args.approve_writes,
                      use_variants=not args.no_variants)
        print(format_summary(s))
        return 0

    if args.cmd == "digest":
        print(digest_mod.build(conn, args.program))
        return 0

    if args.cmd in ("worker", "orchestrate"):
        from . import worker
        conn.close()
        worker.run(db_path=args.db, codex_path=args.codex or worker.DEFAULT_CODEX,
                      poll=args.poll, once=args.once, dry_run=args.dry_run,
                      target_override=args.target)
        return 0

    if args.cmd == "report":
        try:
            print(report_mod.draft_report(conn, args.finding_id))
        except ValueError as e:
            print(e)
            return 1
        return 0

    if args.cmd == "pw":
        from . import pwbrowser
        if not pwbrowser.have_playwright():
            print("Playwright not installed. Run: pip install playwright && playwright install chromium")
            return 2
        name = args.program.replace(".yaml", "").split("/")[-1] if args.program.endswith(".yaml") \
            else args.program
        if args.pwcmd == "capture":
            state = f"data/{name}_{args.label}_state.json"
            print(f"Opening a browser at {args.start_url} — log in as account '{args.label}'.")
            r = pwbrowser.capture(args.start_url, state, program=name, db_path=args.db,
                                  headed=not args.headless)
            print(f"captured session -> {r['state']} | HAR -> {r['har']} | "
                  f"{r['endpoints']} endpoints harvested for '{name}'")
            print(f"when you have all accounts, run:  python -m harness pw identities {name} "
                  f"--domain <host> --owner {args.label} --others <other labels>")
            return 0
        if args.pwcmd == "identities":
            from .sessions import sessions_to_identities, write_identities
            # Build from the captured HARs (handles Cookie + Authorization/Bearer + CSRF),
            # falling back to storage_state cookies if a HAR is missing.
            owner_har = f"data/{name}_{args.owner}.har"
            others_har = {lbl: f"data/{name}_{lbl}.har" for lbl in args.others}
            try:
                if Path(owner_har).exists():
                    cfg = sessions_to_identities(owner_har, others_har, host=args.domain,
                                                 owner_markers=args.marker or None)
                else:
                    owner_state = f"data/{name}_{args.owner}_state.json"
                    others_state = {lbl: f"data/{name}_{lbl}_state.json" for lbl in args.others}
                    cfg = pwbrowser.build_identities_from_states(
                        owner_state, others_state, args.domain, owner_markers=args.marker or None)
            except (ValueError, FileNotFoundError) as e:
                print(e)
                return 1
            out = f"identities.{name}.yaml"
            write_identities(out, cfg)
            print(f"wrote {out} from captured sessions ({args.owner} + {len(others_har)} other). "
                  f"Now run `authz`/`plan`.")
            return 0
        return 1

    if args.cmd == "web3":
        from .web3 import consts, foundry, solmap, workspace
        if args.w3cmd == "init":
            r = workspace.init_contest(args.contest, args.git, commit=args.commit)
            print(f"{args.contest}: {r['path']}  ({'cloned' if r['cloned'] else r['note']})")
            print("Reminder: the contest repo is untrusted - only `forge build/test` runs on it.")
            return 0
        if args.w3cmd == "map":
            m = solmap.map_repo(args.src)
            risky = solmap.risky_functions(m)
            for c in m["contracts"]:
                db.upsert_asset(conn, args.contest, "contract", f"{c['name']} [{c['file']}]")
            for inv in m["invariants"]:
                db.add_hypothesis(conn, args.contest, f"invariant: {inv['text']}",
                                  detail=inv["file"], source="invariant")
            seeded = 0
            for f in risky:
                db.add_hypothesis(
                    conn, args.contest,
                    title=f"review {f['contract']}.{f['name']}() - {', '.join(f['risks'])}",
                    detail=f"{f['file']} | {f['visibility']} {f['mutability']} "
                           f"mods={f['modifiers']}", source="solmap")
                seeded += 1
            print(f"mapped {m['files']} file(s), {len(m['contracts'])} contract(s). "
                  f"{len(m['invariants'])} invariant note(s), {seeded} risky function(s) "
                  f"seeded as hypotheses for '{args.contest}'.")
            for f in risky[:20]:
                print(f"  {f['contract']}.{f['name']}  [{', '.join(f['risks'])}]")
            return 0
        if args.w3cmd == "test":
            if not foundry.have_forge():
                print("forge not found. Install Foundry: https://getfoundry.sh then `foundryup`.")
                return 2
            res = foundry.test(args.repo, match_test=args.match,
                               match_contract=args.contract, fork_url=args.fork)
            print(res.output[-4000:])
            print(f"\n==> {'PASS' if res.ok else 'FAIL'}  ({res.passed} passed, {res.failed} failed)")
            return 0 if res.ok else 1
        if args.w3cmd == "slither":
            from .web3 import slither
            if not slither.have_slither():
                print("slither not found. pip install slither-analyzer")
                return 2
            try:
                hits = slither.analyze(args.repo)
            except RuntimeError as e:
                print(e)
                return 2
            for h in hits:
                db.add_hypothesis(conn, args.contest,
                                  title=f"[slither:{h.impact}/{h.confidence}] {h.check}",
                                  detail=h.description, source="slither")
            print(f"slither: {len(hits)} High/Medium/Low detector hit(s) seeded for '{args.contest}'")
            for h in hits[:20]:
                print(f"  {h.impact:<7} {h.check}: {h.description[:90]}")
            return 0
        if args.w3cmd == "checklist":
            for slug, desc in consts.VULN_CHECKLIST:
                print(f"  [{slug}] {desc}")
            return 0
        if args.w3cmd == "reach":
            from .web3 import reach
            contracts = reach.map_src(args.src)
            rows = reach.classify(contracts)
            perm = [r for r in rows if not r["gated"]]
            print(f"parsed {len(contracts)} contract(s), {len(rows)} external/public fn(s); "
                  f"{len(perm)} permissionless, {len(rows) - len(perm)} gated.")
            if args.all:
                for r in sorted(rows, key=lambda x: (x["contract"], x["function"])):
                    tag = "PERMISSIONLESS" if not r["gated"] else "gated"
                    print(f"  [{tag:14}] {r['contract']}.{r['function']}  ({r['how']})")
            print("\n== permissionless entrypoints reaching risky sinks ==")
            hits = reach.reachable_sinks(contracts)
            if not hits:
                print("  (none)")
            for h in sorted(hits, key=lambda x: (x["contract"], x["function"])):
                via = "  via " + ", ".join(f"{s}<-{v}" for s, v in h["via"].items()) if h["via"] else ""
                print(f"  {h['contract']}.{h['function']}  -> {', '.join(h['sinks'])}{via}  [{h['file']}]")
            print("\nLeads, not findings — verify reachability + impact by reading.")
            return 0
        if args.w3cmd == "ki":
            from .web3 import knownissues as ki
            if args.action == "import":
                if not args.rest:
                    print("usage: web3 ki import <contest> <file>")
                    return 1
                issues = ki.ingest_file(args.contest, args.rest[0])
                print(f"imported {len(issues)} known issue(s) -> {ki._path(args.contest)}")
            elif args.action == "list":
                issues = ki.load(args.contest)
                print(f"{len(issues)} known issue(s) for '{args.contest}':")
                for it in issues:
                    print(f"  {it.get('id','?'):8} {it.get('title','')[:80]}")
            elif args.action == "check":
                q = " ".join(args.rest)
                issues = ki.load(args.contest)
                if not issues:
                    print(f"no known issues stored for '{args.contest}'. "
                          f"Run `web3 ki import {args.contest} <file>` first.")
                    return 1
                hits = ki.match(q, issues)
                if not hits:
                    print("no lexical overlap with any known issue — looks novel "
                          "(still verify against the live scope page).")
                    return 0
                print(f"top matches for: {q[:70]}")
                for h in hits:
                    print(f"  {h['score']:.2f}  {h['id']:8} {h['title'][:55]:55}  shared={h['shared'][:8]}")
                print("\nverdict:", ki.verdict(hits[0]["score"]))
            return 0
        if args.w3cmd == "delta":
            from .web3 import deltadiff
            r = deltadiff.diff_trees(args.ours, args.upstream)
            if r.get("error"):
                print(f"delta aborted: {r['error']}")
                return 1
            c = r["counts"]
            print(f"NEW {c['new']}  CHANGED {c['changed']}  UNCHANGED {c['unchanged']}")
            print("\n== NEW (fork-native, audit fully) ==")
            for f in r["new"]:
                print(f"  + {f}")
            print("\n== CHANGED (fork modified upstream — HIGH PRIORITY) ==")
            for ch in r["changed"]:
                print(f"  ~ {ch['file']}  (vs {ch['upstream']})")
                if ch["modified"]:
                    print(f"      modified fns: {', '.join(ch['modified'][:12])}")
                if ch["added"]:
                    print(f"      added fns:    {', '.join(ch['added'][:12])}")
                if ch["removed"]:
                    print(f"      removed fns:  {', '.join(ch['removed'][:12])}")
            print(f"\n(unchanged: {c['unchanged']} files — upstream, deprioritize)")
            return 0
        if args.w3cmd == "lint":
            from .web3 import patterns
            hits = patterns.lint_repo(args.src, min_sev=args.sev)
            by_sev = {}
            for h in hits:
                by_sev.setdefault(h["sev"], 0)
                by_sev[h["sev"]] += 1
            print(f"{len(hits)} hit(s): " + ", ".join(f"{k}={v}" for k, v in by_sev.items()))
            for h in hits:
                print(f"  [{h['sev']:6}] {h['rule']:26} {h['file']}:{h['line']}  {h['note']}")
                print(f"           {h['code']}")
            print("\nLeads, not findings — each is a shape to read + confirm.")
            return 0
        if args.w3cmd == "report":
            f = conn.execute("SELECT * FROM findings WHERE id=?", (args.finding_id,)).fetchone()
            if not f:
                print(f"no finding #{args.finding_id}")
                return 1
            print(consts.SC_REPORT_TEMPLATE.format(
                title=f["title"], program=f["program"], severity=f["severity"] or "TBD",
                status=f["status"], affected="<contract.function>",
                poc="<your Foundry PoC test>", evidence=f["evidence"]))
            return 0
        return 1

    if args.cmd == "status":
        where, params = ("WHERE program=?", (args.program,)) if args.program else ("", ())
        for table in ("assets", "requests", "hypotheses", "findings"):
            n = conn.execute(f"SELECT COUNT(*) FROM {table} {where}", params).fetchone()[0]
            print(f"{table:<11} {n}")
        rows = conn.execute(
            f"SELECT ts, method, url, status, blocked_reason FROM requests {where} "
            "ORDER BY id DESC LIMIT 10", params).fetchall()
        if rows:
            print("\nlast requests:")
            for r in rows:
                tag = f"BLOCKED ({r['blocked_reason']})" if r["blocked_reason"] else r["status"]
                print(f"  {r['ts']}  {r['method']:<6} {r['url']}  {tag}")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
