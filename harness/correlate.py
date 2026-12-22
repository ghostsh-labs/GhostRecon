"""Deterministic attack-path & blast-radius correlator over masked case state.

Strictly read-only, stdlib-only, zero network I/O, and never reads vault.json.
Synthesizes multi-hop exposure chains from evidence and open findings already
recorded in planner.json / findings.json, computes blast-radius scores (1..100),
and identifies the single highest-leverage remediation that severs the most risk.
"""

import re
from urllib.parse import urlsplit

from . import followup, priority
from .secrets import digest, scrub
from .state import encoded

MAX_CHAINS = 50
MAX_ASSETS_PER_CHAIN = 25

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SEVERITY_WEIGHT = {"low": 1, "medium": 2, "high": 3, "critical": 4}
CLOSED_STATUSES = frozenset({"false_positive", "remediated"})

CDN_ASNS = frozenset({"AS13335", "AS209242", "AS54113", "AS20940", "AS16625", "AS60068", "AS13414"})
SHARED_HOSTS = re.compile(
    r"\b(?:cloudflare|amazon|google|microsoft|azure|fastly|akamai|digitalocean|linode|ovh|hetzner|godaddy|"
    r"namecheap|squarespace|wix|shopify|heroku|vercel|netlify|oracle|alibaba|tencent|incapsula|imperva|"
    r"leaseweb|contabo|vultr|choopa|scaleway|ionos|hostinger|automattic|github|flyio)",
    re.I,
)
AI_EXPOSURE_PATHS = frozenset({
    "/mcp", "/mcp/sse", "/.well-known/mcp.json", "/.well-known/agent.json",
    "/.well-known/agent-card.json", "/.well-known/ai-plugin.json",
    "/api/tags", "/api/ps", "/v1/models", "/api/v1/heartbeat",
    "/collections", "/v1/schema",
})
AI_RISKY_PORTS = frozenset({11434, 6333, 6334, 19530, 8265, 8888, 5000})
LEAK_PLATFORMS = frozenset({"github", "github-events", "github-search", "github-actions", "huggingface", "npm", "pypi"})
LEAK_SOURCES = frozenset({
    "github-events", "github-search", "github-pivot", "github-actions",
    "huggingface", "packages", "secrets", "trufflehog",
})
UNCLAIMED_RELS = frozenset({"unclaimed_scoped_package", "unclaimed_package", "unclaimed_pypi_package"})
SECOND_LEVEL_TLDS = frozenset({"co", "com", "org", "net", "gov", "edu", "ac"})


def _unpack(db):
    """Extract (planner, findings_map) from an Investigation instance or snapshot dict."""
    if isinstance(db, dict):
        planner = db.get("planner") if isinstance(db.get("planner"), dict) else {}
        raw_findings = db.get("findings")
        if isinstance(raw_findings, dict) and isinstance(raw_findings.get("findings"), dict) and "version" in raw_findings:
            findings = raw_findings["findings"]
        elif isinstance(raw_findings, dict):
            findings = raw_findings
        else:
            findings = {}
        return planner, findings
    planner = getattr(db, "planner", None)
    planner = planner if isinstance(planner, dict) else {}
    raw_findings = getattr(db, "findings", None)
    if isinstance(raw_findings, dict):
        findings = raw_findings.get("findings") if isinstance(raw_findings.get("findings"), dict) else raw_findings
    else:
        findings = {}
    return planner, findings


def _facts(artifact):
    facts = artifact.get("facts") if isinstance(artifact, dict) else None
    return facts if isinstance(facts, dict) else {}


def _is_ip(value):
    if not isinstance(value, str) or not value:
        return False
    try:
        followup.ip(value)
        return True
    except ValueError:
        return False


def _host_from_url(value):
    if not isinstance(value, str) or not value:
        return ""
    candidate = value if "://" in value else f"https://{value}"
    try:
        return (urlsplit(candidate).hostname or "").strip().lower()
    except ValueError:
        return ""


def _root_of(host, known_roots=()):
    if not isinstance(host, str) or not host or _is_ip(host):
        return ""
    low = host.strip().lower().rstrip(".")
    for root in known_roots:
        if low == root or low.endswith("." + root):
            return root
    parts = [p for p in low.split(".") if p]
    if len(parts) < 2:
        return ""
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in SECOND_LEVEL_TLDS:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _stem_of(value):
    if not isinstance(value, str) or not value:
        return ""
    token = value.strip().lower().split(".")[0]
    token = re.sub(r"[^a-z0-9-]", "", token)
    for suffix in ("-default-rtdb", "-backups", "-backup", "-public", "-prod", "-staging", "-stage", "-dev", "-assets"):
        if token.endswith(suffix) and len(token) - len(suffix) >= 3:
            token = token[:-len(suffix)]
            break
    return token if len(token) >= 3 else ""


def _clamp_score(value):
    return max(1, min(100, int(round(value))))


def _scrub_str(value, limit=300):
    return scrub(str(value or "")).strip()[:limit]


class _Index:
    """Read-only indexes over planner artifacts and open findings."""

    def __init__(self, planner, findings):
        self.planner = planner
        self.artifacts = planner.get("artifacts") if isinstance(planner.get("artifacts"), dict) else {}
        self.pivots = planner.get("pivots") if isinstance(planner.get("pivots"), dict) else {}
        self.seeds = planner.get("seeds") if isinstance(planner.get("seeds"), dict) else {}

        self.open_findings = {}
        self.closed_artifact_ids = set()
        self.open_artifact_ids = set()
        self.findings_by_artifact = {}

        for fid, row in (findings or {}).items():
            if not isinstance(row, dict):
                continue
            art_id = row.get("artifact") or ""
            if row.get("status") in CLOSED_STATUSES:
                if art_id:
                    self.closed_artifact_ids.add(art_id)
                continue
            self.open_findings[fid] = row
            if art_id:
                self.open_artifact_ids.add(art_id)
                self.findings_by_artifact.setdefault(art_id, []).append(fid)
                art = self.artifacts.get(art_id)
                if isinstance(art, dict) and isinstance(art.get("related"), str):
                    self.findings_by_artifact.setdefault(art["related"], []).append(fid)

        # Known root domains (shortest first so subdomains map to their apex)
        domain_seeds = sorted(
            {
                s["value"].lower()
                for s in self.seeds.values()
                if isinstance(s, dict) and s.get("kind") == "domain" and isinstance(s.get("value"), str)
            },
            key=lambda d: (d.count("."), len(d), d),
        )
        self.known_roots = tuple(domain_seeds)

        # CDN IP set
        self.cdn_ips = set()
        self.ip_asn = {}
        self.asn_holder = {}
        self.host_ips = {}
        self.ip_hosts = {}
        self.org_roots = {}

        for uid, art in self.artifacts.items():
            if not isinstance(art, dict) or art.get("confidence") != "confirmed":
                continue
            facts = _facts(art)
            ip_val = facts.get("ip") if isinstance(facts.get("ip"), str) else ""
            if ip_val and _is_ip(ip_val):
                tags = {str(t).lower() for t in (facts.get("tags") or [])}
                asns = {str(a).upper() for a in (facts.get("asns") or []) if isinstance(a, str)}
                if isinstance(facts.get("asn"), str) and facts["asn"]:
                    asn_val = facts["asn"].upper()
                    asns.add(asn_val)
                    self.ip_asn[ip_val] = asn_val
                    if isinstance(facts.get("holder"), str) and facts["holder"]:
                        self.asn_holder[asn_val] = facts["holder"]
                if "cdn" in tags or (asns & CDN_ASNS):
                    self.cdn_ips.add(ip_val)

            host = self.asset_host(art)
            addrs = []
            if facts.get("record_type") in {"A", "AAAA"} and isinstance(facts.get("answers"), list):
                addrs.extend(v for v in facts["answers"] if isinstance(v, str))
            for key in ("a", "aaaa"):
                if isinstance(facts.get(key), list):
                    addrs.extend(v for v in facts[key] if isinstance(v, str))
            for key in ("address", "candidate_ip"):
                if isinstance(facts.get(key), str):
                    addrs.append(facts[key])
            for row in facts.get("observations") or []:
                if isinstance(row, dict) and isinstance(row.get("address"), str):
                    addrs.append(row["address"])
            if host and not _is_ip(host):
                for addr in addrs:
                    if _is_ip(addr):
                        self.host_ips.setdefault(host, set()).add(addr)
                        self.ip_hosts.setdefault(addr, set()).add(host)

            # Map discovered GitHub/HF orgs to the root domain they were observed on
            root = _root_of(host, self.known_roots)
            if root:
                for key in ("github_orgs", "huggingface_orgs"):
                    for handle in facts.get(key) or []:
                        if isinstance(handle, str) and handle.strip():
                            self.org_roots.setdefault(handle.strip().lower(), set()).add(root)

    def is_exclusively_closed(self, art_id):
        return art_id in self.closed_artifact_ids and art_id not in self.open_artifact_ids

    def pivot_of(self, art):
        pid = art.get("pivot") if isinstance(art, dict) else None
        return self.pivots.get(pid) if isinstance(pid, str) else None

    def source_of(self, art):
        pivot = self.pivot_of(art)
        return str(pivot.get("source") or "") if isinstance(pivot, dict) else ""

    def seed_of(self, art):
        pivot = self.pivot_of(art)
        if not isinstance(pivot, dict):
            return ""
        seed = self.seeds.get(pivot.get("seed"))
        return str(seed.get("value") or "") if isinstance(seed, dict) else ""

    def seed_kind_of(self, art):
        pivot = self.pivot_of(art)
        if not isinstance(pivot, dict):
            return ""
        seed = self.seeds.get(pivot.get("seed"))
        return str(seed.get("kind") or "") if isinstance(seed, dict) else ""

    def sha_of(self, art):
        if not isinstance(art, dict):
            return ""
        sha = art.get("sha256_of_evidence")
        if isinstance(sha, str) and sha:
            return sha
        rel = art.get("related")
        if isinstance(rel, str) and isinstance(self.artifacts.get(rel), dict):
            return str(self.artifacts[rel].get("sha256_of_evidence") or "")
        return ""

    def asset_host(self, art):
        facts = _facts(art)
        for key in ("host", "domain"):
            val = facts.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip().lower()
        for key in ("url",):
            val = facts.get(key)
            if isinstance(val, str) and val.strip():
                h = _host_from_url(val)
                if h:
                    return h
        for key in ("ip", "candidate_ip", "address"):
            val = facts.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip().lower()
        repo = art.get("repo_or_url")
        if isinstance(repo, str) and repo.strip():
            h = _host_from_url(repo)
            if h and h not in ("github.com", "huggingface.co", "www.npmjs.com", "pypi.org"):
                return h
            return repo.strip()
        seed = self.seed_of(art)
        if seed:
            if "://" in seed:
                return _host_from_url(seed) or seed
            return seed.lower()
        return ""

    def is_cdn_ip(self, addr):
        if not _is_ip(addr):
            return False
        try:
            return followup.in_cdn(addr, self.cdn_ips)
        except ValueError:
            return False

    def org_to_roots(self, org_name):
        if not isinstance(org_name, str) or not org_name.strip():
            return set()
        low = org_name.strip().lower()
        roots = set(self.org_roots.get(low, set()))
        for root in self.known_roots:
            stem = _stem_of(root)
            if stem and (low == stem or low.startswith(stem + "-") or stem.startswith(low + "-")):
                roots.add(root)
        if not roots and len(self.known_roots) == 1:
            roots.add(self.known_roots[0])
        return roots

    def fids_for(self, *art_ids):
        out = set()
        for aid in art_ids:
            if aid:
                out.update(self.findings_by_artifact.get(aid, ()))
        return sorted(out)


def _make_hop(step, role, asset, summary, artifact_id, evidence_sha256):
    return {
        "step": int(step),
        "role": _scrub_str(role, 64),
        "asset": _scrub_str(asset, 200),
        "summary": _scrub_str(summary, 300),
        "artifact_id": str(artifact_id or ""),
        "evidence_sha256": str(evidence_sha256 or ""),
    }


def _make_chain(chain_type, severity, score, title, affected_assets, finding_ids, hops, remediation, fix_key):
    clean_assets = sorted({_scrub_str(a, 200) for a in affected_assets if isinstance(a, str) and a.strip()})[:MAX_ASSETS_PER_CHAIN]
    clean_fids = sorted({str(fid) for fid in finding_ids if fid})
    clean_hops = [
        _make_hop(i, h["role"], h["asset"], h["summary"], h["artifact_id"], h["evidence_sha256"])
        for i, h in enumerate(hops, 1)
    ]
    identity_payload = [
        chain_type,
        clean_assets,
        [(h["role"], h["asset"], h["artifact_id"], h["evidence_sha256"]) for h in clean_hops],
    ]
    chain_id = digest(encoded(identity_payload))[:16]
    sev = severity if severity in SEVERITY_RANK else "medium"
    return {
        "id": chain_id,
        "type": chain_type,
        "severity": sev,
        "blast_radius_score": _clamp_score(score),
        "title": _scrub_str(title, 200),
        "affected_assets": clean_assets,
        "finding_ids": clean_fids,
        "hops": clean_hops,
        "remediation": _scrub_str(remediation, 400),
        "fix_key": _scrub_str(fix_key, 160),
    }


# 1. Origin Bypass Chain -------------------------------------------------------------------

def _synth_origin_bypass(idx):
    chains = []
    # Find confirmed origin handshake matches
    origins = []
    for uid, art in sorted(idx.artifacts.items()):
        if not isinstance(art, dict) or art.get("confidence") != "confirmed" or idx.is_exclusively_closed(uid):
            continue
        facts = _facts(art)
        cand_ip = facts.get("candidate_ip")
        host = facts.get("host")
        if (isinstance(cand_ip, str) and _is_ip(cand_ip) and isinstance(host, str) and host
                and (facts.get("matches_certificate") is True or facts.get("matches_spki") is True)):
            origins.append((uid, art, host.lower(), cand_ip))

    for orig_uid, orig_art, host, cand_ip in origins:
        secondary = []
        has_kev = False
        has_crit_port = False
        has_high_svc = False
        art_ids = [orig_uid]
        related_hosts = {host, cand_ip} | set(idx.ip_hosts.get(cand_ip, set()))

        for uid, art in sorted(idx.artifacts.items()):
            if uid == orig_uid or not isinstance(art, dict) or idx.is_exclusively_closed(uid):
                continue
            facts = _facts(art)
            asset = idx.asset_host(art)
            hosts_list = [h.lower() for h in (facts.get("hosts") or []) if isinstance(h, str)]
            on_target = asset in {cand_ip, host} or host in hosts_list or cand_ip in hosts_list

            # (a) Confirmed risky_ports
            if art.get("confidence") == "confirmed" and on_target and isinstance(facts.get("risky_ports"), list) and facts["risky_ports"]:
                ports = [p for p in facts["risky_ports"] if isinstance(p, dict)]
                if ports:
                    if any(p.get("severity") == "critical" for p in ports):
                        has_crit_port = True
                    desc = ", ".join(f"{p.get('port')}/{p.get('service', '')}" for p in ports[:5])
                    secondary.append((
                        "origin_risky_ports",
                        cand_ip if asset == cand_ip else host,
                        f"Direct origin exposes high-risk port(s): {desc}",
                        uid,
                        idx.sha_of(art),
                    ))
                    art_ids.append(uid)
                    continue

            # (b) KEV CVE
            kev = facts.get("kev")
            kev_total = facts.get("kev_total", 0)
            is_kev = ((isinstance(kev, list) and len(kev) > 0)
                      or (isinstance(kev_total, int) and not isinstance(kev_total, bool) and kev_total > 0))
            if is_kev and on_target:
                fids_here = idx.fids_for(uid)
                if fids_here or art.get("confidence") == "confirmed":
                    has_kev = True
                    product = f"{facts.get('product', 'software')} {facts.get('version', '')}".strip()
                    secondary.append((
                        "origin_kev_cve",
                        host,
                        f"Origin runs {product} with CISA KEV CVE(s)",
                        uid,
                        idx.sha_of(art),
                    ))
                    art_ids.append(uid)
                    continue

            # (c) Exposed service (disclosure or signature_matched)
            if (art.get("confidence") == "confirmed" and on_target
                    and "candidate_ip" not in facts
                    and (facts.get("disclosure") is True or facts.get("signature_matched") is True)):
                sev = str(facts.get("severity") or "medium")
                if sev in ("critical", "high"):
                    has_high_svc = True
                path = facts.get("path") or facts.get("url") or "service"
                secondary.append((
                    "origin_exposed_service",
                    asset,
                    f"Exposed service/disclosure on origin ({path})",
                    uid,
                    idx.sha_of(art),
                ))
                art_ids.append(uid)

        if not secondary:
            continue

        hops = [{
            "role": "origin_discovery",
            "asset": cand_ip,
            "summary": f"Origin IP {cand_ip} answers TLS SNI for {host} with matching certificate/SPKI (bypasses CDN/WAF)",
            "artifact_id": orig_uid,
            "evidence_sha256": idx.sha_of(orig_art),
        }]
        for role, asset, summary, uid, sha in secondary[:6]:
            hops.append({
                "role": role,
                "asset": asset,
                "summary": summary,
                "artifact_id": uid,
                "evidence_sha256": sha,
            })

        severity = "critical" if (has_kev or has_crit_port or has_high_svc) else "high"
        score = 72 + (14 if has_kev else 0) + (14 if has_crit_port else 0) + (8 if has_high_svc else 0) + min(10, (len(secondary) - 1) * 4)
        chains.append(_make_chain(
            "origin_bypass_chain",
            severity,
            score,
            f"Direct CDN origin bypass on {host} ({cand_ip}) reaches exposed services",
            related_hosts,
            idx.fids_for(*art_ids),
            hops,
            f"Restrict direct ingress on origin IP {cand_ip} to verified CDN edge IP ranges only, and close or patch exposed origin services.",
            f"origin_lockdown:{cand_ip}",
        ))
    return chains


# 2. Secret-to-Surface Chain ---------------------------------------------------------------

def _leak_tokens(idx, uid, art):
    """Return (hosts, roots, stems, label, dedup_key, sev_rank) for a leak artifact."""
    facts = _facts(art)
    hosts, roots, stems = set(), set(), set()

    def add_host(h):
        if not h or _is_ip(h):
            return
        hosts.add(h)
        r = _root_of(h, idx.known_roots)
        if r:
            roots.add(r)
            s = _stem_of(r)
            if s:
                stems.add(s)

    h = idx.asset_host(art)
    if h and "." in h and "://" not in h and "/" not in h:
        add_host(h)
    repo = str(art.get("repo_or_url") or "")
    if repo:
        rh = _host_from_url(repo)
        if rh and rh not in ("github.com", "huggingface.co", "www.npmjs.com", "pypi.org"):
            add_host(rh)
        m = re.search(r"(?i)(?:github\.com|huggingface\.co)/([A-Za-z0-9_-]{2,40})", repo)
        if m:
            org = m.group(1).lower()
            stems.add(org)
            roots.update(idx.org_to_roots(org))
    seed = idx.seed_of(art)
    seed_kind = idx.seed_kind_of(art)
    if seed_kind == "domain" and seed:
        add_host(seed.lower())
    elif seed_kind in ("organization", "github_org") and seed:
        stems.add(seed.lower())
        roots.update(idx.org_to_roots(seed.lower()))
    if isinstance(facts.get("org"), str) and facts["org"]:
        stems.add(facts["org"].lower())
        roots.update(idx.org_to_roots(facts["org"].lower()))
    if isinstance(facts.get("domain"), str) and facts["domain"]:
        add_host(facts["domain"].lower())
    for val in facts.get("hostnames") or []:
        if isinstance(val, str):
            add_host(val.lower())
    for val in facts.get("external_cloud_urls") or []:
        if isinstance(val, str):
            ch = _host_from_url(val)
            st = _stem_of(ch)
            if st:
                stems.add(st)

    if not roots and not stems and len(idx.known_roots) == 1:
        r0 = idx.known_roots[0]
        roots.add(r0)
        s0 = _stem_of(r0)
        if s0:
            stems.add(s0)
    return hosts, roots, stems


def _synth_secret_to_surface(idx):
    chains = []
    leaks = []
    surfaces = []

    for uid, art in sorted(idx.artifacts.items()):
        if not isinstance(art, dict) or idx.is_exclusively_closed(uid):
            continue
        facts = _facts(art)
        src = idx.source_of(art)
        platform = str(art.get("source_platform") or "").lower()
        is_conf = art.get("confidence") == "confirmed"
        fids = idx.fids_for(uid)

        # Leak candidates
        sec_type = str(art.get("secret_type") or "")
        classification = str(art.get("classification") or "")
        if (sec_type and sec_type != "session_cookie"
                and classification not in ("public_client_key", "issued_session")
                and (is_conf or fids)):
            hosts, roots, stems = _leak_tokens(idx, uid, art)
            sev = str(art.get("severity") or "high")
            dedup = f"rotate_credential:{str(art.get('secret_value_hash') or uid)[:12]}"
            leaks.append({
                "uid": uid, "art": art, "kind": "leaked_credential",
                "asset": idx.asset_host(art) or str(art.get("repo_or_url") or "credential"),
                "summary": f"Leaked {sec_type} credential ({art.get('masked_preview', 'masked')})",
                "hosts": hosts, "roots": roots, "stems": stems,
                "severity": sev, "fix_key": dedup,
                "remediation_prefix": f"Revoke and rotate leaked {sec_type} credential",
            })
        elif is_conf and isinstance(facts.get("source_map_path"), str) and facts["source_map_path"]:
            status = facts.get("http_status")
            if status is None or (isinstance(status, int) and 200 <= status < 300):
                hosts, roots, stems = _leak_tokens(idx, uid, art)
                host = idx.asset_host(art)
                leaks.append({
                    "uid": uid, "art": art, "kind": "source_map",
                    "asset": host,
                    "summary": f"Served JavaScript source map {facts['source_map_path']} exposes client/API internals",
                    "hosts": hosts, "roots": roots, "stems": stems,
                    "severity": "medium", "fix_key": f"disable_sourcemaps:{host}",
                    "remediation_prefix": f"Remove public source map {facts['source_map_path']} on {host}",
                })
        elif is_conf and (platform in LEAK_PLATFORMS or src in LEAK_SOURCES):
            has_pkg_leak = bool(facts.get("packaged_sensitive_files"))
            has_hf_leak = bool(facts.get("leaked_files") or facts.get("sensitive_files"))
            has_hits = isinstance(facts.get("secret_hits"), int) and facts["secret_hits"] > 0
            if has_pkg_leak or has_hf_leak or has_hits:
                hosts, roots, stems = _leak_tokens(idx, uid, art)
                asset = idx.asset_host(art) or idx.seed_of(art) or platform or src
                leaks.append({
                    "uid": uid, "art": art, "kind": "code_leak",
                    "asset": asset,
                    "summary": f"Public {platform or src} artifact leaks sensitive files or secrets",
                    "hosts": hosts, "roots": roots, "stems": stems,
                    "severity": "high", "fix_key": f"purge_public_leak:{asset}",
                    "remediation_prefix": f"Purge leaked sensitive files/secrets from {asset} and rotate exposed tokens",
                })

        # Surface candidates (must be confirmed or open exposed_storage)
        host = idx.asset_host(art)
        root = _root_of(host, idx.known_roots)
        stem = _stem_of(host) or (_stem_of(root) if root else "")

        # (a) Open storage
        if is_conf and isinstance(facts.get("cloud_assets"), list):
            for ca in facts["cloud_assets"]:
                if isinstance(ca, dict) and ca.get("access") == "open":
                    b_url = str(ca.get("url") or ca.get("name") or host)
                    b_stem = _stem_of(str(ca.get("name") or _host_from_url(b_url)))
                    surfaces.append({
                        "uid": uid, "art": art, "kind": "exposed_storage",
                        "asset": b_url, "host": host, "root": root,
                        "stems": {s for s in (stem, b_stem) if s},
                        "summary": f"Open {ca.get('service', 'cloud')} storage ({b_url})",
                        "high_impact": True,
                    })
        if (fids and any(idx.open_findings[f].get("category") == "exposed_storage" for f in fids)
                and (facts.get("access") == "open" or facts.get("verified_open") is True
                     or (facts.get("posture") or {}).get("open_bucket_listing"))):
            b_url = str(facts.get("url") or host)
            b_stem = _stem_of(str(facts.get("name") or _host_from_url(b_url)))
            surfaces.append({
                "uid": uid, "art": art, "kind": "exposed_storage",
                "asset": b_url, "host": host, "root": root,
                "stems": {s for s in (stem, b_stem) if s},
                "summary": f"Publicly readable storage exposure at {b_url}",
                "high_impact": True,
            })

        if not is_conf:
            continue

        # (b) Credentialed CORS reflection
        cors_probes = facts.get("cors_probes")
        if ((isinstance(cors_probes, list) and any(isinstance(p, dict) and p.get("reflected_with_credentials") is True for p in cors_probes))
                or (src == "cors" and facts.get("disclosure") is True)):
            surfaces.append({
                "uid": uid, "art": art, "kind": "cors_reflection",
                "asset": host, "host": host, "root": root,
                "stems": {s for s in (stem,) if s},
                "summary": f"Credentialed CORS origin reflection on {host}",
                "high_impact": True,
            })

        # (c) GraphQL open introspection
        gql = facts.get("graphql_introspection")
        if isinstance(gql, dict) and gql.get("open") is True:
            surfaces.append({
                "uid": uid, "art": art, "kind": "graphql_introspection",
                "asset": host, "host": host, "root": root,
                "stems": {s for s in (stem,) if s},
                "summary": f"Open GraphQL schema introspection at {facts.get('path', '/graphql')} on {host}",
                "high_impact": False,
            })

        # (d) OpenAPI unauthenticated GET routes
        unauth_routes = facts.get("unauthenticated_get_routes")
        if isinstance(unauth_routes, int) and not isinstance(unauth_routes, bool) and unauth_routes > 0:
            surfaces.append({
                "uid": uid, "art": art, "kind": "openapi_unauth_routes",
                "asset": host, "host": host, "root": root,
                "stems": {s for s in (stem,) if s},
                "summary": f"OpenAPI spec exposes {unauth_routes} unauthenticated GET route(s) on {host}",
                "high_impact": False,
            })

        # (e) Exposed config/admin path
        path = facts.get("path")
        if (isinstance(path, str) and path not in ("", "/")
                and (facts.get("signature_matched") is True or facts.get("disclosure") is True)
                and src not in ("cors", "graphql")):
            high_path = str(facts.get("severity") or "") in ("critical", "high")
            surfaces.append({
                "uid": uid, "art": art, "kind": "exposed_path",
                "asset": f"{host}{path}" if host else path, "host": host, "root": root,
                "stems": {s for s in (stem,) if s},
                "summary": f"Exposed configuration/service endpoint {path} on {host}",
                "high_impact": high_path,
            })

    # Deduplicate surfaces by (kind, asset, uid)
    seen_pairs = set()
    for leak in leaks:
        for surf in surfaces:
            if leak["uid"] == surf["uid"]:
                continue
            matched = (
                (surf["host"] and surf["host"] in leak["hosts"])
                or (surf["root"] and surf["root"] in leak["roots"])
                or bool(surf["stems"] & leak["stems"])
            )
            if not matched:
                continue
            pair_key = (leak["fix_key"], surf["kind"], surf["asset"])
            if pair_key in seen_pairs:
                continue
            seen_pairs.add(pair_key)

            is_cred = leak["kind"] == "leaked_credential"
            if is_cred and (leak["severity"] in ("critical", "high") and surf["high_impact"]):
                severity = "critical"
                score = 92 if leak["severity"] == "critical" else 86
            elif is_cred or (leak["kind"] == "code_leak" and surf["high_impact"]):
                severity = "high"
                score = 78 if surf["high_impact"] else 70
            elif surf["high_impact"]:
                severity = "high"
                score = 72
            else:
                severity = "medium"
                score = 58

            hops = [
                {
                    "role": leak["kind"],
                    "asset": leak["asset"],
                    "summary": leak["summary"],
                    "artifact_id": leak["uid"],
                    "evidence_sha256": idx.sha_of(leak["art"]),
                },
                {
                    "role": surf["kind"],
                    "asset": surf["asset"],
                    "summary": surf["summary"],
                    "artifact_id": surf["uid"],
                    "evidence_sha256": idx.sha_of(surf["art"]),
                },
            ]
            assets = [a for a in (leak["asset"], surf["asset"], surf["host"]) if a]
            chains.append(_make_chain(
                "secret_to_surface_chain",
                severity,
                score,
                f"Leaked secret/internals ({leak['kind'].replace('_', ' ')}) pairs with live surface on {surf['asset']}",
                assets,
                idx.fids_for(leak["uid"], surf["uid"]),
                hops,
                f"{leak['remediation_prefix']} and restrict/authenticate {surf['asset']}.",
                leak["fix_key"],
            ))
    return chains


# 3. AI Gateway Compound Chain -------------------------------------------------------------

def _synth_ai_gateway(idx):
    chains = []
    ai_hits = []
    for uid, art in sorted(idx.artifacts.items()):
        if not isinstance(art, dict) or art.get("confidence") != "confirmed" or idx.is_exclusively_closed(uid):
            continue
        facts = _facts(art)
        asset = idx.asset_host(art)
        if not asset:
            continue
        path = facts.get("path")
        posture = facts.get("posture") if isinstance(facts.get("posture"), dict) else {}
        ai_wb = posture.get("ai_workbench") if isinstance(posture.get("ai_workbench"), list) else []
        ai_ports = [
            p for p in (facts.get("risky_ports") or [])
            if isinstance(p, dict) and p.get("port") in AI_RISKY_PORTS
        ]
        if isinstance(path, str) and path in AI_EXPOSURE_PATHS and facts.get("signature_matched") is True:
            ai_hits.append((uid, art, asset, f"Exposed AI/MCP/Vector endpoint {path} on {asset}"))
        elif ai_wb:
            ai_hits.append((uid, art, asset, f"Exposed AI workbench ({', '.join(str(x) for x in ai_wb[:3])}) on {asset}"))
        elif ai_ports:
            desc = ", ".join(f"{p['port']}/{p.get('service', '')}" for p in ai_ports[:4])
            ai_hits.append((uid, art, asset, f"Exposed AI/Vector port(s) {desc} on {asset}"))

    seen = set()
    for ai_uid, ai_art, primary, ai_summary in ai_hits:
        peer_assets = {primary}
        if _is_ip(primary):
            peer_assets.update(idx.ip_hosts.get(primary, set()))
        else:
            peer_assets.update(idx.host_ips.get(primary, set()))
        primary_root = _root_of(primary, idx.known_roots)

        amplifiers = []
        art_ids = [ai_uid]
        has_cred = False
        has_origin = False
        has_crit_port = False

        for uid, art in sorted(idx.artifacts.items()):
            if uid == ai_uid or not isinstance(art, dict) or idx.is_exclusively_closed(uid):
                continue
            facts = _facts(art)
            asset = idx.asset_host(art)
            same_node = asset in peer_assets or (isinstance(facts.get("candidate_ip"), str) and facts["candidate_ip"] in peer_assets)

            # (a) CORS reflection on same node
            cors_probes = facts.get("cors_probes")
            if (art.get("confidence") == "confirmed" and same_node
                    and ((isinstance(cors_probes, list) and any(isinstance(p, dict) and p.get("reflected_with_credentials") is True for p in cors_probes))
                         or (idx.source_of(art) == "cors" and facts.get("disclosure") is True))):
                amplifiers.append(("cors_reflection", asset, f"Credentialed CORS reflection on {asset}", uid, idx.sha_of(art)))
                art_ids.append(uid)
                continue

            # (b) Leaked credential on same node or root
            sec_type = str(art.get("secret_type") or "")
            classification = str(art.get("classification") or "")
            if (sec_type and sec_type != "session_cookie"
                    and classification not in ("public_client_key", "issued_session")
                    and (art.get("confidence") == "confirmed" or idx.fids_for(uid))):
                c_hosts, c_roots, _ = _leak_tokens(idx, uid, art)
                if same_node or (peer_assets & c_hosts) or (primary_root and primary_root in c_roots):
                    has_cred = True
                    amplifiers.append(("leaked_credential", asset or primary, f"Leaked {sec_type} credential compounds AI exposure", uid, idx.sha_of(art)))
                    art_ids.append(uid)
                    continue

            # (c) Risky ports on same node
            if art.get("confidence") == "confirmed" and same_node and isinstance(facts.get("risky_ports"), list) and facts["risky_ports"]:
                ports = [p for p in facts["risky_ports"] if isinstance(p, dict)]
                if ports:
                    if any(p.get("severity") == "critical" for p in ports):
                        has_crit_port = True
                    desc = ", ".join(f"{p.get('port')}/{p.get('service', '')}" for p in ports[:4])
                    amplifiers.append(("risky_ports", asset, f"Additional risky port(s) exposed on AI host: {desc}", uid, idx.sha_of(art)))
                    art_ids.append(uid)
                    continue

            # (d) Direct CDN origin on same node
            if (art.get("confidence") == "confirmed" and same_node
                    and isinstance(facts.get("candidate_ip"), str)
                    and (facts.get("matches_certificate") is True or facts.get("matches_spki") is True)):
                has_origin = True
                amplifiers.append(("origin_bypass", facts["candidate_ip"], f"Direct origin IP {facts['candidate_ip']} bypasses CDN edge for AI host", uid, idx.sha_of(art)))
                art_ids.append(uid)

        if not amplifiers:
            continue
        key = (primary, ai_uid)
        if key in seen:
            continue
        seen.add(key)

        hops = [{
            "role": "ai_surface",
            "asset": primary,
            "summary": ai_summary,
            "artifact_id": ai_uid,
            "evidence_sha256": idx.sha_of(ai_art),
        }]
        for role, asset, summary, uid, sha in amplifiers[:5]:
            hops.append({"role": role, "asset": asset, "summary": summary, "artifact_id": uid, "evidence_sha256": sha})
        severity = "critical" if (has_cred or has_origin or has_crit_port) else "high"
        score = 74 + (14 if has_cred else 0) + (10 if has_origin else 0) + (10 if has_crit_port else 0) + min(8, (len(amplifiers) - 1) * 4)
        chains.append(_make_chain(
            "ai_gateway_compound_chain",
            severity,
            score,
            f"Compound AI/MCP/Vector gateway exposure on {primary}",
            peer_assets | {a[1] for a in amplifiers},
            idx.fids_for(*art_ids),
            hops,
            f"Require authentication and strict origin/network allowlists on AI/MCP/vector endpoints on {primary}, disable credentialed CORS reflection, and rotate any leaked keys.",
            f"ai_gateway_lockdown:{primary}",
        ))
    return chains


# 4. Supply-Chain & Identity Chain ---------------------------------------------------------

def _synth_supply_chain_identity(idx):
    chains = []
    sc_items = []
    id_items = []

    for uid, art in sorted(idx.artifacts.items()):
        if not isinstance(art, dict) or idx.is_exclusively_closed(uid):
            continue
        facts = _facts(art)
        rel = str(art.get("relationship") or "")
        is_conf = art.get("confidence") == "confirmed"
        fids = idx.fids_for(uid)
        host = idx.asset_host(art)
        roots = set()
        r = _root_of(host, idx.known_roots)
        if r:
            roots.add(r)
        if isinstance(facts.get("domain"), str):
            rd = _root_of(facts["domain"], idx.known_roots)
            if rd:
                roots.add(rd)
        if isinstance(facts.get("org"), str):
            roots.update(idx.org_to_roots(facts["org"]))
        seed = idx.seed_of(art)
        if idx.seed_kind_of(art) in ("organization", "github_org"):
            roots.update(idx.org_to_roots(seed))
        elif idx.seed_kind_of(art) == "domain":
            rs = _root_of(seed, idx.known_roots)
            if rs:
                roots.add(rs)
        if not roots and len(idx.known_roots) == 1:
            roots.add(idx.known_roots[0])

        # Supply-chain / dangling triggers
        if rel in UNCLAIMED_RELS and (fids or is_conf):
            pkg = facts.get("package") or "package"
            sc_items.append({
                "uid": uid, "art": art, "kind": "unclaimed_package", "asset": str(pkg),
                "roots": roots, "critical": False,
                "summary": f"Unclaimed package namespace {pkg} (dependency confusion risk)",
            })
        elif is_conf and (facts.get("unclaimed_packages") or facts.get("unclaimed_pypi_packages")):
            pkgs = [*(facts.get("unclaimed_packages") or []), *(facts.get("unclaimed_pypi_packages") or [])]
            if pkgs:
                sc_items.append({
                    "uid": uid, "art": art, "kind": "unclaimed_package", "asset": str(pkgs[0]),
                    "roots": roots, "critical": False,
                    "summary": f"Unclaimed package(s) detected: {', '.join(str(p) for p in pkgs[:3])}",
                })
        elif (rel == "ci_cd_risk" and (fids or is_conf)) or (is_conf and facts.get("ci_cd_risk") is True):
            is_crit = (facts.get("severity") == "critical" or facts.get("kind") == "pwn_request"
                       or any(isinstance(rk, dict) and rk.get("severity") == "critical" for rk in (facts.get("risks") or [])))
            repo = facts.get("repo") or facts.get("org") or host or "ci/cd"
            sc_items.append({
                "uid": uid, "art": art, "kind": "ci_cd_risk", "asset": str(repo),
                "roots": roots, "critical": is_crit,
                "summary": f"High-risk GitHub Actions CI/CD workflow on {repo}",
            })
        elif (is_conf and facts.get("classification") == "dangling") or (fids and any(idx.open_findings[f].get("category") == "dangling_dns" for f in fids)):
            target_h = host or str(facts.get("host") or "")
            sc_items.append({
                "uid": uid, "art": art, "kind": "dangling_dns", "asset": target_h,
                "roots": roots, "critical": False,
                "summary": f"Dangling DNS record on {target_h} -> {facts.get('cname_target', 'unclaimed service')}",
            })

        # Identity / email / storage amplifiers
        if ((is_conf and facts.get("dmarc_policy") in ("missing", "none"))
                or (fids and any(idx.open_findings[f].get("category") == "weak_email_posture" for f in fids))):
            dmarc = facts.get("dmarc_policy") or facts.get("reason") or "weak"
            id_items.append({
                "uid": uid, "art": art, "kind": "weak_email_posture", "asset": host or next(iter(roots), ""),
                "roots": roots, "critical": False,
                "summary": f"Weak email authentication posture ({dmarc}) on {host or next(iter(roots), 'domain')}",
            })
        oidc = facts.get("oidc") if isinstance(facts.get("oidc"), dict) else {}
        if (facts.get("jwks_private_key") is True or rel == "jwks_private_key"
                or art.get("secret_type") == "jwks_private_key"):
            id_items.append({
                "uid": uid, "art": art, "kind": "jwks_private_key", "asset": host,
                "roots": roots, "critical": True,
                "summary": f"JWKS endpoint on {host} exposes private signing key parameters",
            })
        elif is_conf and oidc and (oidc.get("open_registration") or oidc.get("weak_signing_algs") or oidc.get("legacy_grant_types")):
            id_items.append({
                "uid": uid, "art": art, "kind": "oidc_misconfig", "asset": host,
                "roots": roots, "critical": False,
                "summary": f"OIDC discovery misconfiguration on {host}",
            })
        if is_conf and isinstance(facts.get("cloud_assets"), list):
            for ca in facts["cloud_assets"]:
                if isinstance(ca, dict) and ca.get("access") == "open":
                    id_items.append({
                        "uid": uid, "art": art, "kind": "open_storage", "asset": str(ca.get("url") or host),
                        "roots": roots, "critical": False,
                        "summary": f"Open cloud storage ({ca.get('url', ca.get('name', 'bucket'))})",
                    })
        elif fids and any(idx.open_findings[f].get("category") == "exposed_storage" for f in fids):
            if facts.get("access") == "open" or facts.get("verified_open") is True:
                id_items.append({
                    "uid": uid, "art": art, "kind": "open_storage", "asset": str(facts.get("url") or host),
                    "roots": roots, "critical": False,
                    "summary": f"Open storage exposure at {facts.get('url') or host}",
                })

    # Group by shared root domain so each (root, sc_kind, id_kind) emits cleanly
    seen = set()
    for sc in sc_items:
        for amp in id_items:
            if sc["uid"] == amp["uid"]:
                continue
            shared_roots = sorted(sc["roots"] & amp["roots"])
            if not shared_roots:
                continue
            root_key = shared_roots[0]
            dedup = (root_key, sc["kind"], sc["asset"], amp["kind"], amp["asset"])
            if dedup in seen:
                continue
            seen.add(dedup)

            is_crit = sc["critical"] or amp["critical"]
            severity = "critical" if is_crit else "high"
            score = 88 if is_crit else 72
            if sc["kind"] == "ci_cd_risk" and amp["kind"] == "jwks_private_key":
                score = 95
            hops = [
                {
                    "role": sc["kind"],
                    "asset": sc["asset"],
                    "summary": sc["summary"],
                    "artifact_id": sc["uid"],
                    "evidence_sha256": idx.sha_of(sc["art"]),
                },
                {
                    "role": amp["kind"],
                    "asset": amp["asset"],
                    "summary": amp["summary"],
                    "artifact_id": amp["uid"],
                    "evidence_sha256": idx.sha_of(amp["art"]),
                },
            ]
            chains.append(_make_chain(
                "supply_chain_identity_chain",
                severity,
                score,
                f"Supply-chain & identity compound risk on {root_key} ({sc['kind'].replace('_', ' ')} + {amp['kind'].replace('_', ' ')})",
                [root_key, sc["asset"], amp["asset"]],
                idx.fids_for(sc["uid"], amp["uid"]),
                hops,
                f"Harden supply-chain controls for {root_key} (claim packages, fix CI/CD workflows, remove dangling DNS) and remediate {amp['kind'].replace('_', ' ')}.",
                f"supply_chain_hardening:{root_key}",
            ))
    return chains


# 5. Shared Infrastructure Blast Radius ----------------------------------------------------

def _synth_shared_infra(idx):
    chains = []
    clusters = {}  # (pivot_kind, pivot_value) -> {"hosts": set, "pivot_arts": list[(uid, sha, host)]}

    def add_member(pkind, pval, host, uid, sha):
        if not pval or not host or _is_ip(host):
            return
        entry = clusters.setdefault((pkind, str(pval)), {"hosts": set(), "arts": {}})
        entry["hosts"].add(host)
        entry["arts"].setdefault(host, (uid, sha))

    for uid, art in sorted(idx.artifacts.items()):
        if not isinstance(art, dict) or art.get("confidence") != "confirmed":
            continue
        facts = _facts(art)
        host = idx.asset_host(art)
        sha = idx.sha_of(art)
        if not host or _is_ip(host):
            continue

        # Non-CDN IPs
        addrs = set(idx.host_ips.get(host, set()))
        for addr in sorted(addrs):
            if not idx.is_cdn_ip(addr):
                add_member("ip", addr, host, uid, sha)
                asn = idx.ip_asn.get(addr)
                if asn and asn not in CDN_ASNS:
                    holder = idx.asn_holder.get(asn, "")
                    if not holder or not SHARED_HOSTS.search(holder):
                        add_member("asn", asn, host, uid, sha)

        # tls_spki_sha256 (ignore non-matching origin handshakes)
        if "candidate_ip" not in facts:
            spki = facts.get("tls_spki_sha256")
            if isinstance(spki, str) and spki.strip():
                add_member("tls_spki_sha256", spki.strip(), host, uid, sha)

        # favicon_mmh3
        fav = facts.get("favicon_mmh3")
        if fav is not None and fav != "" and not isinstance(fav, bool):
            add_member("favicon_mmh3", str(fav), host, uid, sha)

    # Index open high/critical findings by host / IP
    hc_by_asset = {}
    for fid, row in sorted(idx.open_findings.items()):
        art_id = row.get("artifact") or ""
        art = idx.artifacts.get(art_id, {})
        lvl = priority.tier(row, art)
        if lvl not in ("high", "critical"):
            continue
        asset = idx.asset_host(art)
        if asset:
            hc_by_asset.setdefault(asset, []).append((fid, row, art_id, art, lvl))
        facts = _facts(art)
        for h in facts.get("hosts") or []:
            if isinstance(h, str) and h.strip():
                hc_by_asset.setdefault(h.strip().lower(), []).append((fid, row, art_id, art, lvl))

    for (pkind, pval), entry in sorted(clusters.items()):
        hosts = sorted(entry["hosts"])
        if len(hosts) < 2:
            continue
        matched_findings = []
        seen_fids = set()
        lookup_keys = list(hosts)
        if pkind == "ip":
            lookup_keys.append(pval)
        for key in lookup_keys:
            for item in hc_by_asset.get(key, ()):
                if item[0] not in seen_fids:
                    seen_fids.add(item[0])
                    matched_findings.append(item)
        if not matched_findings:
            continue

        max_lvl = "critical" if any(item[4] == "critical" for item in matched_findings) else "high"
        base = 76 if max_lvl == "critical" else 56
        score = base + min(20, (len(hosts) - 1) * 5) + min(10, (len(matched_findings) - 1) * 3)

        first_host = hosts[0]
        p_uid, p_sha = entry["arts"][first_host]
        hops = [{
            "role": "shared_infra_pivot",
            "asset": pval if pkind in ("ip", "asn") else first_host,
            "summary": f"{len(hosts)} hosts share {pkind} {pval[:32]}",
            "artifact_id": p_uid,
            "evidence_sha256": p_sha,
        }]
        for fid, row, art_id, art, lvl in matched_findings[:5]:
            hops.append({
                "role": f"{lvl}_exposure",
                "asset": idx.asset_host(art) or first_host,
                "summary": f"{lvl.upper()} {row.get('category', 'exposure')} on shared-infra cluster member",
                "artifact_id": art_id,
                "evidence_sha256": idx.sha_of(art),
            })

        affected = list(hosts)
        if pkind == "ip":
            affected.append(pval)
        chains.append(_make_chain(
            "shared_infra_blast_radius",
            max_lvl,
            score,
            f"Shared {pkind} ({pval[:24]}) links {len(hosts)} hosts with {max_lvl} exposure",
            affected,
            [item[0] for item in matched_findings],
            hops,
            f"Isolate and remediate exposed services across the {len(hosts)} hosts sharing {pkind} {pval[:24]} to contain lateral blast radius.",
            f"isolate_shared_infra:{pkind}:{pval[:24]}",
        ))
    return chains


# 6. BaaS Exposure Chain -------------------------------------------------------------------

def _synth_baas_exposure(idx):
    chains = []
    baas_items = []
    open_storage = []
    baas_creds = []

    for uid, art in sorted(idx.artifacts.items()):
        if not isinstance(art, dict) or idx.is_exclusively_closed(uid):
            continue
        facts = _facts(art)
        is_conf = art.get("confidence") == "confirmed"
        fids = idx.fids_for(uid)
        src_host = idx.asset_host(art)
        root = _root_of(src_host, idx.known_roots)

        # (a) BaaS endpoints from JS / probe / cloud-recon / firebase init
        if is_conf:
            for key in ("baas_endpoints", "external_cloud_urls"):
                for raw in facts.get(key) or []:
                    if not isinstance(raw, str):
                        continue
                    bh = _host_from_url(raw)
                    if bh.endswith(".firebaseio.com") or bh.endswith(".supabase.co"):
                        baas_items.append({
                            "uid": uid, "art": art, "baas_host": bh,
                            "stem": _stem_of(bh), "src_host": src_host, "root": root,
                            "summary": f"BaaS endpoint {bh} referenced from {src_host or 'evidence'}",
                        })
            if facts.get("path") == "/__/firebase/init.json" and facts.get("signature_matched") is True:
                baas_items.append({
                    "uid": uid, "art": art, "baas_host": src_host or "firebase",
                    "stem": _stem_of(src_host) or _stem_of(root), "src_host": src_host, "root": root,
                    "summary": f"Firebase client configuration exposed at /__/firebase/init.json on {src_host}",
                })
            for ca in facts.get("cloud_assets") or []:
                if not isinstance(ca, dict):
                    continue
                svc = str(ca.get("service") or "")
                url = str(ca.get("url") or "")
                bh = _host_from_url(url)
                stem = _stem_of(str(ca.get("name") or bh))
                if svc in ("firebase_rtdb", "supabase") or bh.endswith((".firebaseio.com", ".supabase.co")):
                    baas_items.append({
                        "uid": uid, "art": art, "baas_host": bh or str(ca.get("name") or svc),
                        "stem": stem, "src_host": src_host, "root": root,
                        "summary": f"Discovered {svc or 'BaaS'} backend {bh or url}",
                    })
                if ca.get("access") == "open":
                    open_storage.append({
                        "uid": uid, "art": art, "service": svc, "url": url or bh,
                        "host": bh, "stem": stem, "root": root,
                        "is_rtdb": svc == "firebase_rtdb" or bh.endswith(".firebaseio.com"),
                    })

        # Open exposed_storage finding
        if fids and any(idx.open_findings[f].get("category") == "exposed_storage" for f in fids):
            if facts.get("access") == "open" or facts.get("verified_open") is True:
                url = str(facts.get("url") or src_host)
                bh = _host_from_url(url)
                svc = str(facts.get("service") or "")
                open_storage.append({
                    "uid": uid, "art": art, "service": svc, "url": url,
                    "host": bh, "stem": _stem_of(str(facts.get("name") or bh)), "root": root,
                    "is_rtdb": svc == "firebase_rtdb" or bh.endswith(".firebaseio.com"),
                })

        # BaaS / JWT / anon / service credentials (session_cookie excluded)
        sec_type = str(art.get("secret_type") or "")
        if sec_type and sec_type != "session_cookie" and (is_conf or fids):
            claims = art.get("jwt_claims") if isinstance(art.get("jwt_claims"), dict) else {}
            role = str(claims.get("role") or "").lower()
            ref = str(claims.get("ref") or "").lower()
            issuer = str(claims.get("iss") or "").lower()
            classification = str(art.get("classification") or "")
            is_baas_cred = (
                sec_type in ("jwt", "cloud_baas_token", "bundled_env_secret", "service_token")
                or "supabase" in issuer or bool(ref) or role in ("anon", "service_role", "supabase_admin")
                or "firebase" in str(art.get("repo_or_url") or "").lower()
                or "supabase" in str(art.get("repo_or_url") or "").lower()
            )
            if is_baas_cred:
                c_hosts, c_roots, c_stems = _leak_tokens(idx, uid, art)
                if ref:
                    c_stems.add(ref)
                baas_creds.append({
                    "uid": uid, "art": art, "sec_type": sec_type, "role": role, "ref": ref,
                    "classification": classification, "severity": str(art.get("severity") or "high"),
                    "asset": idx.asset_host(art) or str(art.get("repo_or_url") or "credential"),
                    "hosts": c_hosts, "roots": c_roots, "stems": c_stems,
                })

    seen = set()
    for baas in baas_items:
        bh = baas["baas_host"]
        bh_prefix = bh.split(".")[0].lower() if bh else ""
        # Match credentials
        for cred in baas_creds:
            matched = (
                (cred["ref"] and bh_prefix and cred["ref"] == bh_prefix)
                or (baas["src_host"] and baas["src_host"] in cred["hosts"])
                or (baas["root"] and baas["root"] in cred["roots"])
                or (baas["stem"] and baas["stem"] in cred["stems"])
            )
            if not matched:
                continue
            key = ("cred", bh, cred["uid"])
            if key in seen:
                continue
            seen.add(key)

            if cred["role"] in ("service_role", "supabase_admin") or cred["severity"] == "critical":
                sev, score = "critical", 94
            elif cred["classification"] == "public_client_key" or cred["role"] == "anon":
                sev, score = "medium", 58
            else:
                sev, score = "high", 78

            hops = [
                {
                    "role": "baas_endpoint",
                    "asset": bh,
                    "summary": baas["summary"],
                    "artifact_id": baas["uid"],
                    "evidence_sha256": idx.sha_of(baas["art"]),
                },
                {
                    "role": "baas_credential",
                    "asset": cred["asset"],
                    "summary": f"Leaked {cred['sec_type']} credential" + (f" (role={cred['role']})" if cred["role"] else "") + f" for {bh}",
                    "artifact_id": cred["uid"],
                    "evidence_sha256": idx.sha_of(cred["art"]),
                },
            ]
            chains.append(_make_chain(
                "baas_exposure_chain",
                sev,
                score,
                f"BaaS backend {bh} paired with exposed {cred['role'] or cred['sec_type']} credential",
                [a for a in (bh, baas["src_host"], cred["asset"]) if a],
                idx.fids_for(baas["uid"], cred["uid"]),
                hops,
                f"Enforce strict Row Level Security / database rules on {bh} and rotate any privileged service keys.",
                f"baas_lockdown:{bh}",
            ))

        # Match open RTDB / storage bucket
        for st in open_storage:
            matched = (
                (st["host"] and st["host"] == bh)
                or (baas["stem"] and st["stem"] and baas["stem"] == st["stem"])
                or (baas["root"] and st["root"] and baas["root"] == st["root"])
            )
            if not matched:
                continue
            key = ("storage", bh, st["url"])
            if key in seen:
                continue
            seen.add(key)

            sev = "critical" if st["is_rtdb"] else "high"
            score = 90 if st["is_rtdb"] else 78
            hops = [
                {
                    "role": "baas_endpoint",
                    "asset": bh,
                    "summary": baas["summary"],
                    "artifact_id": baas["uid"],
                    "evidence_sha256": idx.sha_of(baas["art"]),
                },
                {
                    "role": "open_baas_storage",
                    "asset": st["url"],
                    "summary": f"Unauthenticated open {st['service'] or 'storage'} access at {st['url']}",
                    "artifact_id": st["uid"],
                    "evidence_sha256": idx.sha_of(st["art"]),
                },
            ]
            chains.append(_make_chain(
                "baas_exposure_chain",
                sev,
                score,
                f"BaaS backend {bh} exposes open database/storage ({st['url']})",
                [a for a in (bh, baas["src_host"], st["url"]) if a],
                idx.fids_for(baas["uid"], st["uid"]),
                hops,
                f"Lock down Firebase/Supabase security rules and disable public read/list access on {st['url']}.",
                f"baas_lockdown:{bh}",
            ))
    return chains


# Public API -------------------------------------------------------------------------------

def _highest_leverage_fix(chains):
    if not chains:
        return None
    groups = {}
    for chain in chains:
        groups.setdefault(chain["fix_key"], []).append(chain)

    best_key = None
    best_rank = None
    for fix_key, group in groups.items():
        severs = len(group)
        max_weight = max(SEVERITY_WEIGHT.get(c["severity"], 0) for c in group)
        total_score = sum(c["blast_radius_score"] for c in group)
        rank = (-severs, -max_weight, -total_score, fix_key)
        if best_rank is None or rank < best_rank:
            best_rank = rank
            best_key = fix_key

    group = groups[best_key]
    max_sev = min((c["severity"] for c in group), key=lambda s: SEVERITY_RANK.get(s, 9))
    assets = sorted({a for c in group for a in c["affected_assets"]})[:MAX_ASSETS_PER_CHAIN]
    return {
        "fix_key": best_key,
        "remediation": group[0]["remediation"],
        "severs_chains": len(group),
        "chain_ids": [c["id"] for c in group],
        "affected_assets": assets,
        "max_severity": max_sev,
    }


def correlate(db):
    """Synthesize deterministic compound exposure chains and blast-radius scores from case state."""
    planner, findings = _unpack(db)
    idx = _Index(planner, findings)

    raw = []
    for synth in (
        _synth_origin_bypass,
        _synth_secret_to_surface,
        _synth_ai_gateway,
        _synth_supply_chain_identity,
        _synth_shared_infra,
        _synth_baas_exposure,
    ):
        raw.extend(synth(idx))

    # Deduplicate by chain id, sort deterministically, and cap
    by_id = {}
    for chain in raw:
        existing = by_id.get(chain["id"])
        if existing is None or chain["blast_radius_score"] > existing["blast_radius_score"]:
            by_id[chain["id"]] = chain

    chains = sorted(
        by_id.values(),
        key=lambda c: (-c["blast_radius_score"], SEVERITY_RANK.get(c["severity"], 9), c["id"]),
    )[:MAX_CHAINS]

    by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    by_type = {}
    all_assets = set()
    for c in chains:
        by_severity[c["severity"]] = by_severity.get(c["severity"], 0) + 1
        by_type[c["type"]] = by_type.get(c["type"], 0) + 1
        all_assets.update(c["affected_assets"])

    return {
        "chains": chains,
        "highest_leverage_fix": _highest_leverage_fix(chains),
        "summary": {
            "total_chains": len(chains),
            "by_severity": by_severity,
            "by_type": {k: by_type[k] for k in sorted(by_type)},
            "affected_asset_count": len(all_assets),
        },
    }


def finding_chain_scores(report):
    """Map each finding_id to its maximum blast_radius_score across all chains in ``report``."""
    scores = {}
    chains = report.get("chains") if isinstance(report, dict) else None
    if not isinstance(chains, list):
        return scores
    for chain in chains:
        if not isinstance(chain, dict):
            continue
        score = chain.get("blast_radius_score")
        if not isinstance(score, int) or isinstance(score, bool):
            continue
        for fid in chain.get("finding_ids") or ():
            if isinstance(fid, str) and fid:
                if score > scores.get(fid, 0):
                    scores[fid] = score
    return scores
