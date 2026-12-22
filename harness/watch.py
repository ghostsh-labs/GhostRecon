"""Continuous first-to-know leak & attack-surface watcher.

Polls incremental Certificate Transparency issuances, live CT firehose JSONL streams, and GitHub
public push/force-push/repo-visibility events, maintaining atomic cursors in ``watch_state.json``
and emitting structured alerts to ``alerts.jsonl``. When ``auto_sweep`` is enabled, newly minted
subdomains automatically trigger delta recon (``dnsx`` + ``takeover``, plus ``probe`` and
``exposures`` in active mode for in-scope hosts).
"""

import http.client
import json
import os
import socket
import ssl
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from . import correlate
from .collectors import ct_live, github_events
from .recon import Network
from .scope import domain, ip
from .secrets import scrub
from .state import Investigation

STATE_FILE = "watch_state.json"
ALERTS_FILE = "alerts.jsonl"
STOP_FILE = "watch.stop"
SEEN_COMMIT_CAP = 500
SEEN_CHAIN_CAP = 500
SEEN_EVENT_CAP = 2000


def now():
    return datetime.now(timezone.utc).isoformat()


def request_stop(directory):
    (Path(directory) / STOP_FILE).write_text(now(), encoding="ascii")
    return {"stop_requested": True}


def load_watch_state(directory):
    path = Path(directory) / STATE_FILE
    default = {
        "version": 1,
        "ct_cursors": {},
        "github_etags": {},
        "seen_commits": [],
        "seen_events": [],
        "seen_chain_ids": [],
        "known_hosts": [],
        "known_lookalikes": [],
        "script_digests": {},
        "updated_at": "",
    }
    if not path.exists():
        return default
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("version") != 1:
        return default
    for key, value in default.items():
        data.setdefault(key, value)
    return data


def save_watch_state(directory, state):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    state["updated_at"] = now()
    fd, temp_name = tempfile.mkstemp(dir=directory, prefix=".ghostrecon-watch-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(json.dumps(state, sort_keys=True, ensure_ascii=True).encode("ascii") + b"\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, directory / STATE_FILE)
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)


def append_alerts(directory, alerts, offset=None):
    if not alerts:
        return
    path = Path(directory) / ALERTS_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = "".join(json.dumps(alert, sort_keys=True, ensure_ascii=True) + "\n" for alert in alerts).encode("ascii")
    with open(path, "a+b") as handle:
        written = 0
        if offset is not None:
            # A preceding process may have flushed part or all of this batch before it stopped.
            written = handle.seek(0, os.SEEK_END) - offset
            if not 0 <= written <= len(lines):
                raise ValueError("Alert log length changed during recovery")
            handle.seek(offset)
            if handle.read(written) != lines[:written]:
                raise ValueError("Alert log differs from pending batch")
        handle.write(lines[written:])
        handle.flush()
        os.fsync(handle.fileno())


def flush_alerts(directory, state, webhook_url):
    """Finish a journaled local append. Never replay an uncertain external delivery."""
    pending = state.get("pending_alerts")
    if not pending:
        return []
    alerts = pending["alerts"]
    append_alerts(directory, alerts, pending["offset"])
    del state["pending_alerts"]
    health = state["health"]
    health["storage"] = "saved"
    health["last_saved_at"] = now()
    if pending["notify"]:
        health["webhook"] = "unknown"
    save_watch_state(directory, state)
    if pending["notify"] and webhook_url:
        try:
            delivered = send_webhook(webhook_url, alerts)
        except Exception:
            delivered = False
        health["webhook"] = "delivered" if delivered else "failed"
        health["webhook_at"] = now()
        save_watch_state(directory, state)
    return alerts


def validate_webhook_url(url):
    """Require an https:// webhook URL with a public destination IP (anti-SSRF)."""
    if not isinstance(url, str) or not url.strip() or len(url) > 500:
        raise ValueError("Expected an https:// webhook URL")
    parts = urlsplit(url.strip())
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password or parts.port not in (None, 443):
        raise ValueError("Webhook URL must use https:// on port 443 without embedded credentials")
    host = parts.hostname.lower()
    if host in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("Webhook URL cannot target a loopback address")
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    return host, path


def send_webhook(url, alerts):
    """Send a credential-masked alert digest to an operator HTTPS webhook (Slack/Discord/SIEM)."""
    if not url or not alerts:
        return False
    host, path = validate_webhook_url(url)
    address = None
    for row in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM):
        candidate = ip(row[4][0])
        if candidate.is_global and not candidate.is_multicast and not candidate.is_reserved:
            address = candidate
            break
    if address is None:
        raise ValueError("Webhook host does not resolve to a public IP address")
    lines = [
        f"GhostRecon watch: {len(alerts)} alert(s)",
        *[
            f"- [{a.get('type', 'alert')}] {scrub(str(a.get('target') or a.get('repo') or ''))[:140]}"
            + (f" ({a.get('secret_type')}, {a.get('severity')})" if a.get("secret_type") else "")
            for a in alerts[:15]
        ],
    ]
    summary_text = "\n".join(lines)
    payload = json.dumps({
        "text": summary_text,
        "content": summary_text,
        "alerts": alerts[:25],
    }, ensure_ascii=True).encode("ascii")
    ctx = ssl.create_default_context()
    with socket.create_connection((str(address), 443), timeout=10) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as sock:
            conn = http.client.HTTPSConnection(host, 443, timeout=10, context=ctx)
            conn.sock = sock
            try:
                conn.request("POST", path, body=payload, headers={
                    "Host": host, "User-Agent": "GhostRecon/1", "Content-Type": "application/json",
                })
                with conn.getresponse() as resp:
                    resp.read(4096)
                    return 200 <= resp.status < 300
            finally:
                conn.close()


def _chain_touches_hosts(chain, fresh_set):
    if not fresh_set or not isinstance(chain, dict):
        return False
    assets = list(chain.get("affected_assets") or [])
    for hop in chain.get("hops") or []:
        if isinstance(hop, dict) and isinstance(hop.get("asset"), str):
            assets.append(hop["asset"])
    for asset in assets:
        if not isinstance(asset, str) or not asset:
            continue
        low = asset.strip().lower()
        if low in fresh_set:
            return True
        if "://" in low:
            host = (urlsplit(low).hostname or "").lower()
            if host in fresh_set:
                return True
        elif "/" in low and low.split("/", 1)[0] in fresh_set:
            return True
    return False


def existing_case_hosts(db, root_domains):
    """Subdomains already recorded in confirmed case evidence."""
    hosts = set()
    for artifact in db.planner["artifacts"].values():
        if artifact.get("confidence") != "confirmed":
            continue
        facts = artifact.get("facts")
        candidates = facts if isinstance(facts, list) else []
        if isinstance(facts, dict):
            if isinstance(facts.get("host"), str):
                candidates = [*candidates, facts["host"]]
            if isinstance(facts.get("hostnames"), list):
                candidates = [*candidates, *facts["hostnames"]]
        for item in candidates:
            if not isinstance(item, str):
                continue
            try:
                clean = domain(item)
            except ValueError:
                continue
            if not root_domains or any(clean == root or clean.endswith("." + root) for root in root_domains):
                hosts.add(clean)
    return hosts


def current_script_digests(db):
    """{(host, script_path): sha256_of_evidence} from the latest recorded probe observations."""
    latest = {}
    for artifact in db.planner["artifacts"].values():
        facts = artifact.get("facts")
        if (artifact.get("confidence") != "confirmed" or not isinstance(facts, dict)
                or not isinstance(facts.get("script_path"), str) or not isinstance(facts.get("host"), str)):
            continue
        key = f"{facts['host']}{facts['script_path']}"
        stamp = artifact.get("last_seen") or artifact.get("first_seen") or ""
        if key not in latest or stamp >= latest[key][0]:
            latest[key] = (stamp, artifact.get("sha256_of_evidence", ""))
    return {key: sha for key, (_, sha) in latest.items() if sha}


def run_watch(
    directory,
    *,
    named,
    scope,
    domains=(),
    orgs=(),
    brands=(),
    mode="passive",
    auto_sweep=False,
    reprobe_hosts=(),
    ct_stream_lines=None,
    webhook_url=None,
    interval=60,
    max_cycles=1,
    rate_limiter=None,
    record_observation=None,
    execute_command=None,
    echo=None,
):
    """Execute one or more continuous monitoring cycles and return the aggregated summary."""
    directory = Path(directory)
    (directory / STOP_FILE).unlink(missing_ok=True)
    roots = [domain(item) for item in domains]
    watched_orgs = [item.strip() for item in orgs if item and item.strip()]
    reprobe = [domain(item) for item in reprobe_hosts]
    state = load_watch_state(directory)
    db = Investigation(directory, named=named)
    known_hosts = set(state.get("known_hosts", [])) | existing_case_hosts(db, roots)
    known_lookalikes = set(state.get("known_lookalikes", []))
    seen_commits = list(state.get("seen_commits", []))
    seen_events = list(state.get("seen_events", []))
    seen_chain_ids = list(state.setdefault("seen_chain_ids", []))
    script_digests = dict(state.get("script_digests", {})) or current_script_digests(db)

    health = state.setdefault("health", {"storage": "none", "webhook": "none"})
    # A restart can have a different webhook destination. Recover only the local log.
    total_alerts = flush_alerts(directory, state, None)
    recovered = len(total_alerts)
    cycles_run = 0
    auto_dispatches = 0
    failures = 0

    def check(name, target, action=None, *, required=False, automatic=False):
        nonlocal failures, auto_dispatches
        row = {"check": name, "target": scrub(target), "status": "skipped"}
        health["checks"].append(row)
        key = name + " " + row["target"]
        last = health.setdefault("last_success", {})
        if action is None:
            return
        try:
            result = action()
        except Exception:
            failures += 1
            row["status"] = "failed"
            if echo:
                echo(f"[watch] {key} failed")
            if required:
                # Retain committed cursors only. Earlier results in this cycle are not durable yet.
                saved = load_watch_state(directory)
                saved["health"] = health
                save_watch_state(directory, saved)
                raise
            return
        row["status"] = "completed"
        last[key] = now()
        if automatic:
            auto_dispatches += 1
            return result if isinstance(result, dict) else {}
        return result

    def dispatch(cmd, host):
        name = cmd[2] if cmd[0] == "collect" else cmd[0]
        return check(name, host, lambda: execute_command(cmd), automatic=True)

    def commit(alerts):
        """Persist cursors and everything already seen, together with the alerts they produced."""
        for items, cap in ((seen_commits, SEEN_COMMIT_CAP), (seen_events, SEEN_EVENT_CAP),
                           (seen_chain_ids, SEEN_CHAIN_CAP)):
            del items[:-cap]
        state["known_hosts"] = sorted(known_hosts)[:5000]
        state["known_lookalikes"] = sorted(known_lookalikes)[:1000]
        state["seen_commits"] = list(seen_commits)
        state["seen_events"] = list(seen_events)
        state["seen_chain_ids"] = list(seen_chain_ids)
        state["script_digests"] = script_digests
        if alerts:
            log = directory / ALERTS_FILE
            state["pending_alerts"] = {"alerts": alerts, "offset": log.stat().st_size if log.exists() else 0,
                                       "notify": bool(webhook_url)}
            health["storage"] = "pending"
            health["webhook"] = "pending" if webhook_url else "disabled"
            health.pop("webhook_at", None)
        save_watch_state(directory, state)
        flush_alerts(directory, state, webhook_url)
        total_alerts.extend(alerts)

    def stopping():
        return (directory / STOP_FILE).exists()

    while True:
        if stopping():
            break
        cycles_run += 1
        health["checks"] = []
        cycle_alerts = []
        passive_net = Network(scope, "passive", rate_limiter or (lambda: None))

        # 1. Optional CertStream / CT firehose JSONL batch (consumed on first cycle if piped).
        if ct_stream_lines is not None and cycles_run == 1:
            stream_hosts, lookalikes, stream_sha = check("stream", "stdin", lambda: ct_live.filter_stream_lines(
                ct_stream_lines, watched_domains=roots, brand_keywords=brands, scope=scope
            ), required=True)
            fresh_stream = [host for host in stream_hosts if host not in known_hosts]
            fresh_lookalikes = [host for host in lookalikes if host not in known_lookalikes]
            if (stream_hosts or lookalikes) and record_observation is not None:
                seed_val = roots[0] if roots else (brands[0] if brands else "ct-stream")
                seed_kind = "domain" if roots else "organization"
                record_observation(seed_kind, seed_val, "ct", "passive", "certstream", {
                    "hostnames": stream_hosts,
                    "new_hostnames": fresh_stream,
                    "lookalike_domains": fresh_lookalikes,
                }, stream_sha, [])
            for host in fresh_stream:
                known_hosts.add(host)
                cycle_alerts.append({"at": now(), "type": "new_subdomain", "source": "ct_stream", "target": host})
            for host in fresh_lookalikes:
                known_lookalikes.add(host)
                cycle_alerts.append({"at": now(), "type": "lookalike_certificate", "source": "ct_stream", "target": host})

        # 2. Incremental CT issuance polling per watched domain.
        fresh_domains = [item["target"] for item in cycle_alerts if item["type"] == "new_subdomain"]
        for root in roots:
            cursor = state["ct_cursors"].get(root)

            def poll_ct():
                polled = ct_live.poll_delta(passive_net, root, after_id=cursor, known_hosts=known_hosts)
                facts, sha256, platform, _, fresh = polled
                if record_observation is not None and (fresh or not cursor):
                    record_observation("domain", root, "ct", "passive", platform, facts, sha256, [])
                return polled

            # One provider being down must not stop the other checks. Its cursor stays put for the next cycle.
            polled = check("ct", root, poll_ct)
            if polled is None:
                continue
            _, _, platform, next_cursor, fresh = polled
            if next_cursor:
                state["ct_cursors"][root] = next_cursor
            for host in fresh:
                if host not in known_hosts:
                    known_hosts.add(host)
                    fresh_domains.append(host)
                    cycle_alerts.append({"at": now(), "type": "new_subdomain", "source": platform,
                                         "root": root, "target": host})

        # 3. GitHub public events & commit/force-push diff secret scanning.
        for org in watched_orgs:
            etag = state["github_etags"].get(org)

            def poll_events():
                polled = github_events.collect(passive_net, org, organization=True, etag=etag,
                                               seen_commits=seen_commits, seen_events=seen_events)
                recorded = [record_observation("organization", org, "github-events", "passive", platform, facts,
                                               sha256, rows) if record_observation is not None else {}
                            for facts, sha256, rows, platform in polled[0]]
                return polled, recorded

            result = check("events", org, poll_events)
            if result is None:
                continue
            (observations, new_etag, _, inspected, summary, handled), recorded = result
            seen_events.extend(handled)
            if new_etag:
                state["github_etags"][org] = new_etag
            for sha in inspected:
                if sha not in seen_commits:
                    seen_commits.append(sha)
            if record_observation is not None:
                for (_, _, rows, _), rec in zip(observations, recorded):
                    if rows:
                        for row in rows:
                            cycle_alerts.append({
                                "at": now(),
                                "type": "leaked_credential",
                                "source": "github_events",
                                "org": org,
                                "repo": row.get("repo_or_url", ""),
                                "commit": row.get("commit_sha", ""),
                                "file": row.get("file_path", ""),
                                "secret_type": row.get("secret_type", ""),
                                "severity": row.get("severity", "high"),
                                "masked_preview": row.get("masked_preview", ""),
                                "findings": rec.get("findings", []) if isinstance(rec, dict) else [],
                            })
            for repo in summary.get("newly_public_repos", []):
                cycle_alerts.append({"at": now(), "type": "newly_public_repo", "source": "github_events",
                                     "org": org, "target": repo})
            for pushed in summary.get("force_pushes", []):
                cycle_alerts.append({"at": now(), "type": "force_pushed_commit", "source": "github_events",
                                     "org": org, "repo": pushed["repo"], "overwritten_sha": pushed["overwritten_sha"]})

        # Save now: the recon below can run for minutes, and hosts it records would count as known after a restart.
        if cycle_alerts:
            commit(cycle_alerts)
        early_alerts, cycle_alerts = cycle_alerts, []

        # 4. Automated delta micro-sweeps on newly discovered subdomains & watched JS bundle deployments.
        if auto_sweep and execute_command is not None:
            for host in dict.fromkeys(fresh_domains):
                if scope.excluded(host):
                    continue
                for cmd in (["collect", "--tool", "dnsx", "--target", host, "--builtin"],
                            ["takeover", "--target", host, "--mode", "passive"]):
                    dispatch(cmd, host)
                if mode == "active" and scope.includes(host):
                    for cmd in (["probe", "--mode", "active", "--target", host],
                                ["exposures", "--mode", "active", "--target", host],
                                ["cors", "--mode", "active", "--target", host],
                                ["graphql", "--mode", "active", "--target", host]):
                        res = dispatch(cmd, host)
                        if res and res.get("findings"):
                            cycle_alerts.append({"at": now(), "type": "new_exposure", "source": cmd[0],
                                                 "target": host, "findings": res["findings"]})

        if fresh_domains:
            fresh_set = {h.lower() for h in fresh_domains if isinstance(h, str)}
            corr = check("correlate", "case", lambda: correlate.correlate(Investigation(directory, named=named))) or {}
            for chain in corr.get("chains") or []:
                cid = str(chain.get("id") or "")
                if not cid or cid in seen_chain_ids or not _chain_touches_hosts(chain, fresh_set):
                    continue
                seen_chain_ids.append(cid)
                cycle_alerts.append({
                    "at": now(),
                    "type": "exposure_chain",
                    "source": "correlate",
                    "chain_id": cid,
                    "chain_type": chain.get("type", ""),
                    "severity": chain.get("severity", "medium"),
                    "blast_radius_score": chain.get("blast_radius_score", 0),
                    "target": scrub(str((chain.get("affected_assets") or [""])[0]))[:200],
                    "affected_assets": list(chain.get("affected_assets") or [])[:10],
                    "title": chain.get("title", ""),
                    "remediation": chain.get("remediation", ""),
                    "findings": list(chain.get("finding_ids") or []),
                })

        if reprobe:
            for host in reprobe:
                if mode != "active" or execute_command is None or scope.excluded(host) or not scope.includes(host):
                    check("probe", host)
                    continue
                res = dispatch(["probe", "--mode", "active", "--target", host], host)
                if res is None:
                    continue
                updated_db = Investigation(directory, named=named)
                latest_scripts = current_script_digests(updated_db)
                for script_key, new_sha in latest_scripts.items():
                    if not script_key.startswith(host + "/"):
                        continue
                    if script_digests.get(script_key) not in (None, new_sha):
                        cycle_alerts.append({
                            "at": now(), "type": "changed_js_bundle", "source": "probe",
                            "target": script_key, "previous_sha256": script_digests[script_key],
                            "new_sha256": new_sha,
                            "findings": res.get("findings", []) if isinstance(res, dict) else [],
                        })
                    script_digests[script_key] = new_sha

        commit(cycle_alerts)
        cycle_alerts = early_alerts + cycle_alerts

        if echo:
            echo(f"[watch cycle {cycles_run}] {len(cycle_alerts)} alert(s) recorded")
            if cycle_alerts and health["webhook"] == "failed":
                echo("[watch] Webhook delivery failed. Alerts saved locally.")
            for alert in cycle_alerts:
                echo(f"  ! {alert['type']}: {scrub(str(alert.get('target') or alert.get('repo') or ''))}")

        if max_cycles > 0 and cycles_run >= max_cycles:
            break
        deadline = time.monotonic() + max(1, interval)
        while time.monotonic() < deadline:
            if stopping():
                break
            time.sleep(min(1.0, max(0.0, deadline - time.monotonic())))
        if stopping():
            break

    (directory / STOP_FILE).unlink(missing_ok=True)
    return {
        "cycles": cycles_run,
        "alerts_count": len(total_alerts),
        "alerts": total_alerts,
        "known_hosts_count": len(known_hosts),
        "seen_commits_count": len(seen_commits),
        "auto_dispatches": auto_dispatches,
        "failed_checks": failures,
        "recovered_alerts": recovered,
        "health": health,
    }
