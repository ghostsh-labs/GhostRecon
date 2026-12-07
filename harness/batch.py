"""Batch host checks: run one tool across every unchecked host in a case's inventory.

The planner used to spend one tool call per host on dnsx, httpx and probe. A batch run takes the
case's discovered host inventory, drops excluded (and, for active tools, out-of-scope) hosts and
hosts that tool already checked, and checks the rest in one dispatch. Every host still gets its own
content-addressed evidence artifact, so the graph, dedup and overlaps work exactly as before.
"""

import json
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

from .collectors import active_probe, kali_runner, kali_wrappers
from .ioc_export import indicators, normalize
from .recon import clean_domain
from .scope import endpoint, ip

TOOLS = ("dnsx", "httpx", "probe")
# Pivot sources that count as "this tool already checked this host".
CHECKED_SOURCES = {"dnsx": {"dns", "run-dnsx", "import-dnsx"},
                   "httpx": {"run-httpx", "import-httpx", "headers"},
                   "probe": {"probe"}}
WORKERS = 4
MAX_HOSTS = 500


def family(name, root):
    return root is None or name == root or name.endswith("." + root)


def inventory(db, root=None):
    """Domain hosts named by confirmed evidence, oldest first, limited to the root's family."""
    hosts = {}
    if root:
        hosts[root] = None
    planner = db.planner
    for artifact in sorted(planner["artifacts"].values(), key=lambda row: row.get("first_seen") or ""):
        if artifact.get("confidence") != "confirmed" or "masked_preview" in artifact:
            continue
        pivot = planner["pivots"].get(artifact.get("pivot"))
        if not pivot or pivot["source"].startswith("batch-"):
            continue
        for kind, value, _ in indicators(pivot["source"], artifact.get("facts", {})):
            item = normalize("host" if kind in {"domain", "ip", "host"} else kind, value)
            if item and item[0] == "domain" and family(item[1], root):
                hosts.setdefault(item[1], None)
    return list(hosts)


def checked_hosts(db, tool):
    """Hosts this tool already covered: per-host pivots plus every host a batch summary attempted."""
    planner = db.planner
    done = set()
    for artifact in planner["artifacts"].values():
        pivot = planner["pivots"].get(artifact.get("pivot"))
        if not pivot or artifact.get("confidence") != "confirmed":
            continue
        if pivot["source"] in CHECKED_SOURCES[tool]:
            done.add(planner["seeds"][pivot["seed"]]["value"])
        elif pivot["source"] == f"batch-{tool}" and isinstance(artifact.get("facts"), dict):
            done.update(artifact["facts"].get("checked", []))
    return done


# Pivot sources whose facts name a host's CNAME targets, and the fact that holds them.
ALIAS_FACTS = {"dns": "hostnames", "run-dnsx": "hostnames", "import-dnsx": "hostnames", "takeover": "cname_chain"}


def aliases(db):
    """{host: [CNAME targets]} as recorded by DNS lookups, dnsx and the takeover check."""
    planner = db.planner
    found = {}
    for artifact in planner["artifacts"].values():
        facts = artifact.get("facts")
        pivot = planner["pivots"].get(artifact.get("pivot"))
        if artifact.get("confidence") != "confirmed" or not isinstance(facts, dict) or not pivot:
            continue
        key = ALIAS_FACTS.get(pivot["source"])
        seed = planner["seeds"].get(pivot["seed"], {})
        if not key or seed.get("kind") != "domain" or not isinstance(facts.get(key), list):
            continue
        host = clean_domain(seed["value"])
        names = found.setdefault(host, [])
        for value in facts[key]:
            if isinstance(value, str) and (name := clean_domain(value)) and name != host and name not in names:
                names.append(name)
    return {host: names for host, names in found.items() if names}


def offscope_alias(scope, recorded, host):
    """The first CNAME target of ``host`` the scope does not cover: active requests to the host would reach it."""
    return next((name for name in recorded.get(host, ()) if scope.excluded(name) or not scope.includes(name)), None)


def pending_hosts(db, scope, tool, *, root=None, force=False):
    """(hosts to check, number skipped because the tool already checked them)."""
    hosts = [host for host in inventory(db, root) if not scope.excluded(host)]
    if tool in {"httpx", "probe"} or root is None:
        # Active tools only touch authorized hosts; without a root, the scope itself defines the estate. A host that
        # is an alias for a third party's name outside scope would send the requests to that party's servers.
        recorded = aliases(db)
        hosts = [host for host in hosts if scope.includes(host) and not offscope_alias(scope, recorded, host)]
    if force:
        return hosts, 0
    done = checked_hosts(db, tool)
    remaining = [host for host in hosts if host not in done]
    return remaining, len(hosts) - len(remaining)


def batch_timeout(tool, count):
    base = kali_runner.TOOLS[tool].timeout
    return min(kali_runner.MAX_TIMEOUT, base + 3 * count)


def group_lines(raw, key):
    """Split a JSONL stream into per-host chunks using ``key(record)`` to name the host."""
    grouped = {}
    for line in raw.splitlines():
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except (json.JSONDecodeError, UnicodeDecodeError):
            continue
        host = key(record) if isinstance(record, dict) else None
        if host:
            grouped.setdefault(host, []).append(line)
    return {host: b"\n".join(lines) + b"\n" for host, lines in grouped.items()}


def pooled(hosts, check, describe):
    """Run ``check(host)`` with bounded concurrency; each result is an observation list or an error."""
    def one(host):
        try:
            return host, check(host), ""
        except Exception as error:  # Reported per host; one bad host never sinks the batch.
            return host, [], describe(error)

    with ThreadPoolExecutor(max_workers=WORKERS, thread_name_prefix="ghostrecon-batch") as pool:
        return list(pool.map(one, hosts))


def results(rows, source, mode):
    return [{"host": host, "source": source, "mode": mode, "observations": observations, "error": error}
            for host, observations, error in rows]


def run_dnsx(hosts, scope, network, describe, executable=None):
    """Resolve every host: the installed dnsx in one list run, or the DNS-over-HTTPS resolver."""
    if executable:
        raw, meta = kali_runner.run("dnsx", "batch", executable=executable, targets=hosts,
                                    timeout=batch_timeout("dnsx", len(hosts)))
        chunks = group_lines(raw, lambda record: clean_domain(str(record.get("host", ""))))
        rows = []
        for host in hosts:
            if host not in chunks:
                rows.append((host, [], "no DNS records returned"))
                continue
            try:
                facts, sha256, found, platform = kali_wrappers.import_evidence("dnsx", scope, host, chunks[host])
                rows.append((host, [(facts, sha256, found, platform)], ""))
            except Exception as error:
                rows.append((host, [], describe(error)))
        return results(rows, "run-dnsx", "passive"), f"dnsx ({meta['seconds']}s)"
    rows = pooled(hosts, lambda host: [kali_wrappers.dns_observation(network, host)], describe)
    return results(rows, "dns", "passive"), "built-in DNS-over-HTTPS resolver"


def reachable(hosts, network, describe):
    """Anti-SSRF pre-check before anything connects: in-scope CNAME chain and a public address."""
    ready, refused = [], []
    for host in hosts:
        try:
            address = network.address(host)
            if not address.is_global:
                raise ValueError("Resolved address is not public")
            ready.append(host)
        except Exception as error:
            refused.append((host, [], describe(error)))
    return ready, refused


def run_httpx(hosts, scope, network, describe, executable=None):
    """Fingerprint each host's HTTPS root: installed httpx in one list run, or a guarded HEAD /."""
    ready, refused = reachable(hosts, network, describe)
    if not ready:
        return results(refused, "run-httpx" if executable else "headers", "active"), "none (no host passed the pre-check)"
    if executable:
        raw, meta = kali_runner.run("httpx", "batch", executable=executable, targets=ready,
                                    timeout=batch_timeout("httpx", len(ready)))

        def host_of(record):
            try:
                return endpoint(urlsplit(record.get("input") or record.get("url") or "").hostname or "")
            except ValueError:
                return None

        chunks = group_lines(raw, host_of)
        rows = []
        for host in ready:
            if host not in chunks:
                rows.append((host, [], "no HTTPS response"))
                continue
            try:
                facts, sha256, found, platform = kali_wrappers.import_evidence(
                    "httpx", scope, host, chunks[host], network=network)
                rows.append((host, [(facts, sha256, found, platform)], ""))
            except Exception as error:
                rows.append((host, [], describe(error)))
        return results(rows + refused, "run-httpx", "active"), f"httpx ({meta['seconds']}s)"

    def head(host):
        kind = "ip" if is_ip(host) else "domain"
        return [network.active("headers", kind, host, "A")]

    rows = pooled(ready, head, describe)
    return results(rows + refused, "headers", "active"), "built-in HTTPS HEAD /"


def run_probe(hosts, scope, network, describe):
    """GhostRecon's probe (TLS, /, robots, sitemap, security.txt, favicon) on each host."""
    rows = pooled(hosts, lambda host: list(active_probe.collect(network, host)), describe)
    return results(rows, "probe", "active"), "built-in probe"


def is_ip(value):
    try:
        ip(value)
        return True
    except ValueError:
        return False
