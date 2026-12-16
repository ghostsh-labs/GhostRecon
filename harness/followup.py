"""Follow-up collectors that act on leads: verify one URL, check fixed exposure paths, find a CDN origin.

Every request goes through recon.Network, so each one is scope-checked before any I/O: the host and its
whole CNAME chain must be authorized, the address must be public and not excluded, the connection is
pinned to that address with verified TLS, only GET is used (HEAD for files named like backups or data
exports, so their contents are never downloaded), and redirects are recorded, never followed.
Response bodies stay in memory; only typed, credential-masked facts and a SHA-256 of the raw exchange
are persisted.
"""

import ipaddress
import json
import re
import secrets as random_tokens
from urllib.parse import urlsplit

from . import web_posture
from .collectors.active_probe import SAFE_PATH, Title, action_named
from .pivots import certificate_pivots
from .recon import clean_facts, observation
from .scope import endpoint, ip
from .secrets import digest, scrub

SNIPPET = 300
LOGIN_FORM = re.compile(r"(?is)<input[^>]+type\s*=\s*[\"']?password|<form[^>]+action\s*=\s*[\"'][^\"']*"
                        r"(?:login|log-in|signin|sign-in|sso|auth)")
LOGIN_TEXT = re.compile(r"(?i)\b(?:sign in|log in|login required|unauthori[sz]ed|access denied)\b")

# Fixed, deterministic exposure checks. No wordlists, no guessing beyond this list.
# path -> (severity, signature that proves the file is what its name says)
EXPOSURE_PATHS = {
    "/.git/HEAD": ("high", re.compile(r"^(?:ref: refs/|[0-9a-f]{40}\s*$)")),
    "/.git/config": ("high", re.compile(r"(?m)^\[(?:core|remote\s+\"[^\"]+\")\]")),
    "/.env": ("high", re.compile(r"(?m)^[A-Z][A-Z0-9_]{1,63}=")),
    "/.env.production": ("high", re.compile(r"(?m)^[A-Z][A-Z0-9_]{1,63}=")),
    "/docker-compose.yml": ("high", re.compile(r"(?m)^(?:services|version)\s*:")),
    "/server-status": ("high", re.compile(r"(?i)Apache Server Status|Server Version:")),
    "/swagger.json": ("medium", re.compile(r"\"(?:swagger|openapi)\"\s*:")),
    "/openapi.json": ("medium", re.compile(r"\"(?:swagger|openapi)\"\s*:")),
    "/v2/api-docs": ("medium", re.compile(r"\"(?:swagger|openapi)\"\s*:")),
    "/v3/api-docs": ("medium", re.compile(r"\"(?:swagger|openapi)\"\s*:")),
    "/graphql": ("medium", re.compile(r"(?i)graphql|\"errors\"\s*:\s*\[|\"data\"\s*:")),
    "/.well-known/openid-configuration": ("info", re.compile(r"\"issuer\"\s*:")),
    "/.well-known/jwks.json": ("info", re.compile(r"\"keys\"\s*:\s*\[")),
    "/.well-known/agent.json": ("medium", re.compile(r"\"(?:capabilities|skills)\"\s*:")),
    "/.well-known/ai-plugin.json": ("info", re.compile(r"\"schema_version\"\s*:")),
    "/api/tags": ("high", re.compile(r"\"models\"\s*:\s*\[")),
    "/v1/models": ("high", re.compile(
        r"\"object\"\s*:\s*\"list\"[\s\S]{0,400}\"data\"\s*:\s*\[|\"data\"\s*:\s*\[[\s\S]{0,400}\"object\"\s*:\s*\"model\""
    )),
    "/mcp": ("high", re.compile(r"\"jsonrpc\"\s*:\s*\"2\.0\"|^event:\s*endpoint", re.M)),
    "/actuator/health": ("info", re.compile(r"\"status\"\s*:")),
    "/actuator/env": ("high", re.compile(r"\"(?:propertySources|activeProfiles)\"\s*:")),
    "/actuator/heapdump": ("critical", None),
    "/metrics": ("medium", re.compile(r"(?m)^# (?:HELP|TYPE) ")),
    "/phpinfo.php": ("high", re.compile(r"(?i)phpinfo\(\)|PHP Version")),
    "/debug/vars": ("high", re.compile(r"\"(?:memstats|cmdline)\"\s*:")),
}
# Never store a preview of these bodies: they are where raw secrets live. /.env* keeps variable names only.
SENSITIVE = {"/.env", "/.env.production", "/.git/config", "/docker-compose.yml", "/actuator/env",
             "/actuator/heapdump", "/phpinfo.php", "/debug/vars", "/server-status"}
ENV_PATHS = {"/.env", "/.env.production"}
HEAD_ONLY_EXPOSURES = {"/actuator/heapdump"}
OPENAPI_PATHS = {"/swagger.json", "/openapi.json", "/v2/api-docs", "/v3/api-docs"}
INTERNAL_HOST = re.compile(r"(?i)(?:\.(?:internal|local|corp|lan|cluster\.local|elb\.amazonaws\.com|svc)$|^10\.|^192\.168\.|^172\.(?:1[6-9]|2\d|3[01])\.)")


def openapi_facts(network, host, text):
    """Extract in-scope server hostnames, internal server URL disclosures, and auth-free concrete GET routes
    from an already-fetched OpenAPI / Swagger JSON document (zero extra HTTP requests)."""
    try:
        spec = json.loads(text)
    except ValueError:
        return {}
    if not isinstance(spec, dict):
        return {}
    in_scope_hosts = set()
    internal_servers = set()
    base_prefix = ""
    if isinstance(spec.get("basePath"), str) and spec["basePath"].startswith("/"):
        base_prefix = spec["basePath"].rstrip("/")
    server_urls = []
    if isinstance(spec.get("host"), str) and spec["host"]:
        server_urls.append("https://" + spec["host"].strip())
    for item in (spec.get("servers") or [])[:15] if isinstance(spec.get("servers"), list) else []:
        if isinstance(item, dict) and isinstance(item.get("url"), str):
            raw_url = item["url"].strip()
            if raw_url.startswith("/") and not base_prefix:
                base_prefix = raw_url.rstrip("/")
            elif "://" in raw_url:
                server_urls.append(raw_url)
    for raw_url in server_urls:
        try:
            parts = urlsplit(raw_url)
            srv_host = (parts.hostname or "").strip().lower()
        except ValueError:
            continue
        if not srv_host:
            continue
        if INTERNAL_HOST.search(srv_host):
            internal_servers.add(srv_host[:160])
            continue
        try:
            clean = endpoint(srv_host)
        except ValueError:
            continue
        if not base_prefix and parts.path not in ("", "/"):
            base_prefix = parts.path.rstrip("/")
        if clean != host and network.scope.includes(clean) and not network.scope.excluded(clean):
            in_scope_hosts.add(clean)

    global_sec = spec.get("security")
    global_unauth = not global_sec
    paths_obj = spec.get("paths") if isinstance(spec.get("paths"), dict) else {}
    authority = f"[{host}]" if ":" in host else host
    unauth_urls = []
    for raw_route, methods in list(paths_obj.items())[:200]:
        if not isinstance(raw_route, str) or not raw_route.startswith("/") or "{" in raw_route or "}" in raw_route:
            continue
        if not isinstance(methods, dict) or not isinstance(methods.get("get"), dict):
            continue
        op = methods["get"]
        op_sec = op.get("security")
        is_unauth = (op_sec == []) if op_sec is not None else global_unauth
        full_path = (base_prefix + raw_route) if base_prefix and not raw_route.startswith(base_prefix + "/") else raw_route
        if not is_unauth or action_named(full_path) or not SAFE_PATH.fullmatch(full_path) or "/../" in full_path + "/":
            continue
        unauth_urls.append(f"https://{authority}{full_path}")
        if len(unauth_urls) >= 15:
            break

    extracted = {}
    if in_scope_hosts:
        extracted["hostnames"] = sorted(in_scope_hosts)[:25]
    if internal_servers:
        extracted["internal_servers"] = sorted(internal_servers)[:20]
    if unauth_urls:
        extracted["url_references"] = sorted(set(unauth_urls))[:15]
        extracted["unauthenticated_get_routes"] = len(extracted["url_references"])
    return extracted
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# Published Cloudflare and Fastly edge ranges. Other CDNs are recognized through InternetDB tags and ASNs.
CDN_RANGES = tuple(ipaddress.ip_network(value) for value in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
    "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "151.101.0.0/16", "199.232.0.0/16", "146.75.0.0/16"))
MAX_CANDIDATES = 10
# Paths named like backups, dumps, keys or data exports. verify asks for their headers only (HEAD): whether the
# file is served, its type and size answer the question, and its contents are never downloaded.
DATA_FILES = (".bak", ".old", ".orig", ".save", ".swp", ".sql", ".zip", ".tar", ".gz", ".tgz", ".rar", ".7z",
              ".db", ".sqlite", ".pem", ".key", ".csv", ".xls", ".xlsx", ".log")


def header(headers, name):
    return next((value for key, value in headers if key.lower() == name), "")


def text_of(body):
    return body.decode("utf-8", errors="replace")


def snippet(text, known=()):
    return " ".join(scrub(text[:2000], known).split())[:SNIPPET]


def parse_url(url):
    """An https URL on port 443 with a path and no credentials, query or fragment."""
    if not isinstance(url, str) or len(url) > 400:
        raise ValueError("Expected an https:// URL")
    parts = urlsplit(url.strip())
    if parts.scheme != "https" or parts.username or parts.password or parts.query or parts.fragment:
        raise ValueError("verify takes an https:// URL without credentials, query string or fragment")
    if parts.port not in (None, 443):
        raise ValueError("verify only connects to port 443")
    host = endpoint(parts.hostname or "")
    path = parts.path or "/"
    if not re.fullmatch(r"/[A-Za-z0-9_./~%:@!$&'()*+,;=-]{0,300}", path) or "/../" in path + "/":
        raise ValueError("Unsupported URL path")
    authority = f"[{host}]" if ":" in host else host
    return host, path, f"https://{authority}{path}"


def guarded_get(network, host, path, method="GET"):
    """Scope-checked address, pinned and TLS-verified GET (or HEAD); redirects are returned, never followed."""
    network.require_active(host)
    address = network.address(host)
    if not address.is_global:
        raise ValueError("The destination address is not public")
    network.scope.require_address(host, address)
    return address, network.request(host, address, method, path)


def verify(network, url):
    """One request for a URL the evidence already published: GET, or HEAD for a data file. Returns an
    observation tuple."""
    host, path, normalized = parse_url(url)
    method = "HEAD" if path.lower().endswith(DATA_FILES) else "GET"
    address, exchange = guarded_get(network, host, path, method)
    status, headers, body = exchange
    text = text_of(body)
    content_type = header(headers, "content-type").split(";")[0].strip().lower()[:80]
    length = header(headers, "content-length").strip()
    facts = {"url": normalized, "host": host, "address": str(address), "http_status": status,
             "content_type": content_type, "method": method,
             "content_length": int(length) if method == "HEAD" and length.isdigit() else len(body)}
    if 300 <= status < 400 and header(headers, "location"):
        facts["redirect_location"] = header(headers, "location")[:300]  # recorded, not followed
    if "html" in content_type:
        title = Title()
        title.feed(text[:200000])
        if title.text:
            facts["title"] = " ".join("".join(title.text).split())[:200]
    auth = header(headers, "www-authenticate")
    login = status in (401, 403) or bool(auth) or bool(LOGIN_FORM.search(text)) or bool(
        LOGIN_TEXT.search(facts.get("title", "")))
    facts["auth_wall"] = login
    if auth:
        facts["www_authenticate"] = auth.split()[0][:40]  # the scheme only
    facts["headers"] = {key.lower(): value[:200] for key, value in headers
                        if key.lower() in {"server", "x-powered-by", "content-security-policy",
                                           "strict-transport-security", "x-frame-options", "access-control-allow-origin"}}
    facts["body_snippet"] = snippet(text)
    facts.update(network.chain_facts(host))
    web_posture.annotate(facts, status, headers, body)
    return observation(host, exchange, facts)


def soft_404(baseline, status, content_type, length):
    """A catch-all page answers every path the same way; compare with the random-path baseline."""
    base_status, base_type, base_length = baseline
    return (status == base_status and content_type == base_type
            and abs(length - base_length) <= max(64, base_length * 0.05))


def exposures(network, host):
    """Check the fixed exposure paths on one host. Returns (observations, summary facts)."""
    host = endpoint(host)
    probe_path = f"/ghostrecon-{random_tokens.token_hex(8)}-not-found"
    address, exchange = guarded_get(network, host, probe_path)
    status, headers, body = exchange
    baseline = (status, header(headers, "content-type").split(";")[0].strip().lower(), len(body))
    # The page the host serves for a path that cannot exist. When it is a 2xx, the host answers every path with
    # it, and checks.py treats the same page elsewhere on this host as that catch-all, never as content.
    page = {"status": status, "content_type": baseline[1][:80], "length": len(body)}
    if "html" in baseline[1]:
        title = Title()
        title.feed(text_of(body)[:200000])
        if title.text:
            page["title"] = " ".join("".join(title.text).split())[:200]
    found, checked = [], []
    # Debug pages usually show on error responses, which the path checks below skip. The not-found page and the
    # first error page that shows one are recorded; one record per run is enough to make the point.
    disclosed = error_page(host, address, probe_path, exchange)
    if disclosed:
        found.append(disclosed)
    for path, (severity, signature) in EXPOSURE_PATHS.items():
        network.scope.require_address(host, address)
        method = "HEAD" if path in HEAD_ONLY_EXPOSURES else "GET"
        exchange = network.request(host, address, method, path)
        status, headers, body = exchange
        content_type = header(headers, "content-type").split(";")[0].strip().lower()[:80]
        checked.append({"path": path, "status": status})
        if method == "HEAD":
            length_hdr = header(headers, "content-length").strip()
            size = int(length_hdr) if length_hdr.isdigit() else 0
            binary_dump = ("octet-stream" in content_type or "gzip" in content_type or "x-tar" in content_type)
            matched = (status == 200 and not (200 <= baseline[0] < 300) and binary_dump and size >= 65536)
            if not matched:
                continue
            facts = {"host": host, "address": str(address), "path": path, "url": f"https://{host}{path}",
                     "http_status": status, "method": "HEAD", "content_type": content_type,
                     "content_length": size, "signature_matched": True, "severity": severity}
            found.append(observation(host, exchange, facts))
            continue
        if body and status not in (404, 410) and status < 500 and soft_404(baseline, status, content_type, len(body)):
            checked[-1]["catch_all_page"] = True  # same answer as the random path: nothing here
        if status in (404, 410) or status >= 500 or not body or soft_404(baseline, status, content_type, len(body)):
            if not disclosed:
                disclosed = error_page(host, address, path, exchange)
                if disclosed:
                    found.append(disclosed)
            continue
        text = text_of(body)
        matched = bool(signature.search(text[:20000]))
        facts = {"host": host, "address": str(address), "path": path, "url": f"https://{host}{path}",
                 "http_status": status, "content_type": content_type, "content_length": len(body),
                 "signature_matched": matched, "severity": severity if matched else "info"}
        if path in ENV_PATHS and matched:
            facts["variables"] = sorted(set(re.findall(r"(?m)^([A-Z][A-Z0-9_]{1,63})=", text)))[:50]
        elif path not in SENSITIVE:
            facts["preview"] = snippet(text)
        if path in OPENAPI_PATHS and matched:
            facts.update(openapi_facts(network, host, text))
        web_posture.annotate(facts, status, headers, body)
        found.append(observation(host, exchange, facts))
    summary = {"host": host, "address": str(address), "baseline_status": baseline[0], "baseline": page,
               "catch_all": 200 <= baseline[0] < 300,
               "checked": checked, "exposed": [obs[0]["path"] for obs in found if obs[0].get("signature_matched")],
               "debug_pages": [obs[0]["path"] for obs in found if obs[0].get("disclosure")],
               **network.chain_facts(host)}
    return found, summary


def error_page(host, address, path, exchange):
    """An observation of an error or not-found response that shows a debug page or stack trace, else None."""
    status, headers, body = exchange
    facts = web_posture.annotate({}, status, headers, body)
    if not facts.get("disclosure"):
        return None
    facts.update({"host": host, "address": str(address), "path": path, "url": f"https://{host}{path}",
                  "http_status": status, "content_type": header(headers, "content-type").split(";")[0].strip()[:80],
                  "content_length": len(body), "signature_matched": False})
    return observation(host, exchange, facts)


def reportable(facts):
    return facts.get("signature_matched") and SEVERITY_RANK.get(facts.get("severity"), 0) >= SEVERITY_RANK["medium"]


# Origin discovery -------------------------------------------------------------------------------

def in_cdn(address, cdn_ips=()):
    address = ip(str(address))
    return str(address) in cdn_ips or any(address in network for network in CDN_RANGES)


def host_fingerprints(db, host):
    """Certificate, SPKI and favicon fingerprints recorded for this host in confirmed evidence."""
    found = {"certificate_sha256": set(), "tls_spki_sha256": set(), "favicon_mmh3": set()}
    planner = db.planner
    for artifact in planner["artifacts"].values():
        facts = artifact.get("facts")
        if artifact.get("confidence") != "confirmed" or not isinstance(facts, dict):
            continue
        pivot = planner["pivots"].get(artifact.get("pivot"))
        seed = planner["seeds"][pivot["seed"]]["value"] if pivot else ""
        rows = [facts, *[row for row in facts.get("observations", []) if isinstance(row, dict)]]
        # An origin handshake records what a candidate server presented, which is not the host's own certificate.
        if (facts.get("host") != host and seed != host) or "candidate_ip" in facts:
            continue
        for row in rows:
            for key in found:
                if row.get(key) not in (None, ""):
                    found[key].add(row[key])
    return found


def local_candidates(db, fingerprints, cdn_ips):
    """Non-CDN addresses in this case's evidence that serve one of the target's fingerprints."""
    candidates = {}
    for artifact in db.planner["artifacts"].values():
        facts = artifact.get("facts")
        if artifact.get("confidence") != "confirmed" or not isinstance(facts, dict):
            continue
        for row in [facts, *[item for item in facts.get("observations", []) if isinstance(item, dict)]]:
            address = row.get("address") or row.get("ip")
            if not address:
                continue
            matched = [key for key, values in fingerprints.items() if row.get(key) in values]
            try:
                usable = matched and ip(address).is_global and not in_cdn(address, cdn_ips)
            except ValueError:
                usable = False
            if usable:
                candidates.setdefault(str(ip(address)), set()).update(f"case:{key}" for key in matched)
    return candidates


def dns_candidates(db, host):
    """({address: sources}, in-family mail hosts) from the dns-records evidence of the host's own domain.

    A small site often sends mail from the server that also hosts it, so SPF sender addresses and the
    domain's own mail servers are worth one TLS handshake each when looking for the origin behind a CDN."""
    addresses, mail = {}, set()
    planner = db.planner
    for artifact in planner["artifacts"].values():
        facts = artifact.get("facts")
        pivot = planner["pivots"].get(artifact.get("pivot"))
        if (artifact.get("confidence") != "confirmed" or not isinstance(facts, dict) or not pivot
                or pivot["source"] != "dns-records"):
            continue
        root = facts.get("host")
        if not isinstance(root, str) or not (host == root or host.endswith("." + root)):
            continue
        for value in facts.get("spf_addresses", []):
            if isinstance(value, str):
                addresses.setdefault(value, set()).add("dns:spf")
        mail.update(name for name in facts.get("mx", [])
                    if isinstance(name, str) and (name == root or name.endswith("." + root)))
    return addresses, sorted(mail)


def origin_inputs(db, host):
    """Everything the origin check works from, as one digest. When it changes, an earlier origin run that found
    nothing is worth repeating (for example, origin ran before the probe recorded the host's certificate)."""
    fingerprints = host_fingerprints(db, host)
    addresses, mail = dns_candidates(db, host)
    return json_digest([{key: sorted(map(str, values)) for key, values in fingerprints.items()},
                        sorted(addresses), mail])


def has_fingerprint(db, host):
    fingerprints = host_fingerprints(db, host)
    return bool(fingerprints["certificate_sha256"] or fingerprints["tls_spki_sha256"] or fingerprints["favicon_mmh3"])


def confirm_origin(network, host, candidate, fingerprints):
    """TLS handshake to the candidate with the target's SNI; compare what it serves with the target's."""
    address = ip(candidate)
    cert, der, version = network.tls_certificate(host, address)
    pivots = certificate_pivots(der)
    sha256 = digest(der)
    facts = {"host": host, "candidate_ip": str(address), "tls_version": version, "certificate_sha256": sha256,
             "tls_spki_sha256": pivots.get("tls_spki_sha256", ""),
             "matches_certificate": sha256 in fingerprints["certificate_sha256"],
             "matches_spki": pivots.get("tls_spki_sha256") in fingerprints["tls_spki_sha256"]}
    return clean_facts(facts), sha256


def json_digest(value):
    return digest(json.dumps(value, sort_keys=True, ensure_ascii=True).encode("ascii"))


GRAPHQL_PATHS = ("/graphql", "/api/graphql", "/v1/graphql")
GRAPHQL_GET_QUERY = "?query=%7B__schema%7BqueryType%7Bname%7DmutationType%7Bname%7Dtypes%7Bname%20kind%7D%7D%7D"


def cors_check(network, host):
    """Deterministic read-only CORS check: tests 3 untrusted Origin headers on GET / and flags ONLY
    credentialed reflection (Access-Control-Allow-Credentials: true with reflected untrusted Origin).
    Benign ACAO: * without credentials is never flagged."""
    host = endpoint(host)
    network.require_active(host)
    address = network.address(host)
    probes = (
        ("arbitrary_origin", "https://evil.example", "high"),
        ("prefix_bypass", f"https://{host}.evil.example", "medium"),
        ("null_origin", "null", "medium"),
    )
    results = []
    worst = None
    for label, origin_val, severity in probes:
        network.scope.require_address(host, address)
        exchange = network.request(host, address, "GET", "/", origin=origin_val)
        status, headers, _ = exchange
        names = {k.lower(): v.strip() for k, v in headers}
        acao = names.get("access-control-allow-origin", "")
        acac = names.get("access-control-allow-credentials", "").lower()
        reflected = acac == "true" and acao.lower() == origin_val.lower()
        entry = {
            "probe": label,
            "origin": origin_val,
            "http_status": status,
            "allow_origin": scrub(acao)[:120],
            "allow_credentials": acac == "true",
            "reflected_with_credentials": reflected,
        }
        results.append(entry)
        if reflected and (worst is None or (severity == "high" and worst[0] != "high")):
            worst = (severity, label, origin_val, status, exchange)
    facts = {"host": host, "address": str(address), "path": "/", "cors_probes": results}
    if worst is not None:
        severity, label, origin_val, status, exchange = worst
        web_posture.flag(
            facts, severity,
            f"Credentialed CORS reflection ({label}): Origin {origin_val} reflected with "
            f"Access-Control-Allow-Credentials: true (HTTP {status}).",
        )
        return observation(host, exchange, facts)
    return clean_facts(facts), json_digest(facts), [], host


def graphql_check(network, host):
    """Deterministic read-only GraphQL introspection check on standard paths (/graphql, /api/graphql,
    /v1/graphql). Uses GET introspection first and falls back to a single fixed read-only POST
    __schema query if HTTP 405 is returned; never invokes mutations."""
    host = endpoint(host)
    network.require_active(host)
    address = network.address(host)
    checked = []
    for path in GRAPHQL_PATHS:
        network.scope.require_address(host, address)
        exchange = network.request(host, address, "GET", path + GRAPHQL_GET_QUERY)
        status, _, body = exchange
        if status == 405 or (status in (400, 415) and b"graphql" in body.lower()):
            network.scope.require_address(host, address)
            exchange = network.request(host, address, "POST", path, graphql_introspect=True)
            status, _, body = exchange
        schema = None
        if 200 <= status < 300:
            try:
                parsed = json.loads(body.decode("utf-8", errors="replace"))
                if isinstance(parsed, dict) and isinstance(parsed.get("data"), dict):
                    candidate = parsed["data"].get("__schema")
                    if isinstance(candidate, dict) and isinstance(candidate.get("types"), list):
                        schema = candidate
            except ValueError:
                schema = None
        checked.append({"path": path, "http_status": status, "introspection_open": schema is not None})
        if schema is not None:
            types = [t for t in schema.get("types", []) if isinstance(t, dict) and not str(t.get("name", "")).startswith("__")]
            query_type = (schema.get("queryType") or {}).get("name") if isinstance(schema.get("queryType"), dict) else ""
            mutation_type = (schema.get("mutationType") or {}).get("name") if isinstance(schema.get("mutationType"), dict) else ""
            facts = {
                "host": host,
                "address": str(address),
                "path": path,
                "http_status": status,
                "graphql_introspection": {
                    "open": True,
                    "query_type": scrub(str(query_type or ""))[:64],
                    "mutation_type": scrub(str(mutation_type or ""))[:64],
                    "user_type_count": len(types),
                    "sample_types": [scrub(str(t.get("name", "")))[:64] for t in types[:15]],
                },
                "checked_paths": checked,
            }
            web_posture.flag(
                facts, "medium",
                f"Public GraphQL schema introspection enabled at {path} ({len(types)} non-internal types"
                + (f", mutation root {mutation_type}" if mutation_type else "") + ").",
            )
            return observation(host, exchange, facts)
    facts = {"host": host, "address": str(address), "graphql_introspection": {"open": False}, "checked_paths": checked}
    return clean_facts(facts), json_digest(facts), [], host
