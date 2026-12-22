"""Tools the recon planner may dispatch. Each maps to one fixed GhostRecon CLI invocation.

Deliberately absent (never ported from GHOST's tools.go): nuclei, ffuf, katana, auth replay, and
anything that fuzzes, brute-forces, exploits or validates credentials.
"""

import os
from dataclasses import dataclass

from .collectors import kali_runner

KINDS = ("domain", "ip", "github_org", "repository", "url", "asn")
# Batch tools check every unchecked host in one dispatch; their target is always the root domain.
BATCH = {"dnsx_all": "dnsx", "httpx_all": "httpx", "probe_all": "probe"}


@dataclass(frozen=True)
class SweepTool:
    name: str
    tier: str  # passive: never contacts the target. active: contacts it; requires active mode + scope.
    kinds: tuple
    summary: str
    binary: str = ""  # Kali tool that must be installed; "" for GhostRecon's own collectors.
    needs_env: str = ""

    def command(self, target, root_domain):
        """GhostRecon CLI arguments (after the global options) for this dispatch."""
        name = self.name
        if name == "ct":
            return ["run", "--source", "ct", "--kind", "domain", "--seed", target]
        if name == "archive":
            return ["run", "--source", "archive", "--kind", "domain", "--seed", target]
        if name == "ioc":
            return ["run", "--source", "ioc-enrich", "--kind", "ip", "--seed", target]
        if name in {"tenant", "pdns"}:
            return ["collect", "--tool", name, "--target", target]
        if name == "scan-github":
            return ["scan-github", "--org", target, "--max-repos", "20"]
        if name == "probe":
            return ["probe", "--mode", "active", "--target", target]
        if name == "dnsx":
            # GhostRecon's resolver uses DNS-over-HTTPS, which works where VPNs block outside DNS servers.
            return ["collect", "--tool", "dnsx", "--target", target, "--builtin"]
        if name in BATCH:
            command = [name.replace("_", "-"), "--root", target, "--max-hosts", "100"]
            if name == "dnsx_all":
                command.append("--builtin")  # same VPN-safe resolver as single dnsx
            return command + (["--mode", "active"] if self.tier == "active" else [])
        if name == "trufflehog":
            return ["collect", "--tool", "trufflehog", "--target", root_domain, "--repo", target]
        if name == "verify":
            return ["verify", "--url", target, "--mode", "active"]
        if name in {"exposures", "origin", "cors", "graphql"}:
            return [name, "--target", target, "--mode", "active"]
        if name == "takeover":
            return ["takeover", "--target", target, "--mode", "passive"]
        if name == "dns_records":
            return ["dns-records", "--target", target, "--mode", "passive"]
        if name == "vulns":
            return ["vulns", "--root", target, "--mode", "passive"]
        if name == "netblocks":
            return ["run", "--source", "bgp", "--kind", "asn", "--seed", target]
        if name == "github_pivot":
            return ["github-pivot", "--org", target, *(["--root", root_domain] if root_domain else [])]
        if name == "github_events":
            return ["github-events", "--org", target]
        if name == "github_actions":
            return ["github-actions", "--org", target]
        if name == "urlscan":
            return ["urlscan", "--target", target]
        if name == "huggingface":
            return ["huggingface", "--org", target]
        if name == "github_search":
            return ["github-search", "--domain", target]
        if name == "packages":
            return ["packages", "--root", target]
        if name == "cloud_recon":
            return ["cloud-recon", "--target", target]
        mode = ["--mode", "active"] if self.tier == "active" else []
        return ["collect", *mode, "--tool", name, "--target", target]


TOOLS = {tool.name: tool for tool in (
    SweepTool("ct", "passive", ("domain",), "Certificate-transparency subdomains (crt.sh, Cert Spotter fallback)."),
    SweepTool("archive", "passive", ("domain",), "Hosts and subdomains seen in the Wayback archive index, plus "
              "archived backup, config, log and admin/API paths, which become endpoint_reference leads to verify."),
    SweepTool("tenant", "passive", ("domain",), "Microsoft Entra tenant ID registered for the domain."),
    SweepTool("pdns", "passive", ("domain",), "Historical A/AAAA/CNAME records from AlienVault OTX.",
              needs_env="OTX_API_KEY"),
    SweepTool("ioc", "passive", ("ip",), "InternetDB ports/hostnames and RIPEstat routing for an IP. "
              "Queries indexes only; never contacts the IP."),
    SweepTool("scan-github", "passive", ("github_org",), "Public repositories of a GitHub organization."),
    SweepTool("subfinder", "passive", ("domain",), "Passive subdomain enumeration across many sources.",
              binary="subfinder"),
    SweepTool("amass", "passive", ("domain",), "Passive subdomain, ASN and netblock enumeration.", binary="amass"),
    SweepTool("harvester", "passive", ("domain",), "theHarvester: hostnames and contact counts from search sources.",
              binary="harvester"),
    SweepTool("gau", "passive", ("domain",), "Archived URLs; keeps public documentation and metadata paths.",
              binary="gau"),
    SweepTool("dnstwist", "passive", ("domain",), "Registered lookalike domains of the root brand domain.",
              binary="dnstwist"),
    SweepTool("cloud_enum", "passive", ("domain",), "Cloud storage and web apps named after the organization.",
              binary="cloud_enum"),
    SweepTool("trufflehog", "passive", ("repository",), "Unverified secret patterns in a public Git repository; "
              "matches are masked before storage.", binary="trufflehog"),
    SweepTool("dnsx", "passive", ("domain",), "Resolve a host's A/AAAA/CNAME records through public resolvers. "
              "Turns hostnames into IP addresses that ioc can enrich."),
    SweepTool("httpx", "active", ("domain", "ip"), "HTTPS root fingerprint: status, title, technologies, TLS.",
              binary="httpx"),
    SweepTool("probe", "active", ("domain", "ip"), "GhostRecon HTTPS probe: certificate, root page, robots, "
              "sitemap, security.txt, favicon, same-origin scripts and the source maps they name. API routes in the "
              "code become endpoint_reference leads; debug pages and served source maps become findings."),
    SweepTool("nmap", "active", ("ip",), "TCP connect scan with service detection (nmap -sT -sV, top 1000 ports).",
              binary="nmap"),
    SweepTool("verify", "active", ("url",), "One GET of a URL the evidence published (sitemap, robots, archive): "
              "status, title, content type, security headers, login wall, masked body snippet. Files named like "
              "backups or data exports get a HEAD instead, so they are never downloaded. Never follows redirects."),
    SweepTool("exposures", "active", ("domain", "ip"), "GET a fixed list of well-known config and metadata paths "
              "(/.git/HEAD, /.env, /swagger.json, /actuator/env, /server-status...) with soft-404 filtering. Secret "
              "values are never stored."),
    SweepTool("cors", "active", ("domain", "ip"), "Read-only CORS check: tests untrusted Origin headers on GET / "
              "and flags only credentialed reflection (ACAO reflection with Access-Control-Allow-Credentials: true)."),
    SweepTool("graphql", "active", ("domain", "ip"), "Read-only GraphQL introspection check on /graphql, "
              "/api/graphql, and /v1/graphql (queries __schema only; never invokes mutations)."),
    SweepTool("origin", "active", ("domain",), "For a CDN-fronted host: find candidate origin IPs (case evidence "
              "serving the same certificate or favicon, the domain's SPF sender addresses and mail servers from "
              "dns_records, Censys if configured) and confirm by TLS handshake with the host's SNI. Needs the host's "
              "certificate or favicon from probe first."),
    SweepTool("github_pivot", "passive", ("github_org",), "Inventory an organization's public repositories, then "
              "scan up to 5 with trufflehog if installed."),
    SweepTool("github_events", "passive", ("github_org",), "Scan an organization's recent public GitHub pushes, "
              "force-pushed overwritten commits and newly public repositories for leaked secrets (built-in, no binary needed)."),
    SweepTool("github_actions", "passive", ("github_org",), "Audit public GitHub Actions workflows for CI/CD "
              "supply-chain risks (pull_request_target PwnRequest, public self-hosted runners, script injection, "
              "unpinned actions, OIDC write-all)."),
    SweepTool("urlscan", "passive", ("domain",), "Passive URLScan.io index search: historical subdomains, IPs, "
              "server banners and archived API/config URLs without contacting the target."),
    SweepTool("huggingface", "passive", ("github_org",), "Public models, datasets and Spaces of a HuggingFace "
              "organization/author linked from evidence, checked for leaked .env/key files and tokens."),
    SweepTool("github_search", "passive", ("domain",), "Search public GitHub repositories (and code fragments when "
              "GITHUB_TOKEN is set) mentioning the root domain to find employee and third-party leaks."),
    SweepTool("packages", "passive", ("domain",), "Check custom @scope/pkg npm names from source maps for unclaimed "
              "dependency-confusion risk, inventory public npm packages and scan published .tgz tarballs for secrets."),
    SweepTool("cloud_recon", "passive", ("domain",), "Built-in multi-cloud S3, GCS, Azure Blob, Firebase Realtime DB, "
              "Entra federation and certificate sibling-domain scanner (no external binary required)."),
    SweepTool("takeover", "passive", ("domain",), "Check a host's CNAME chain for a dangling pointer to an "
              "unclaimed third-party service (subdomain takeover). Pure DNS; never contacts the host or service."),
    SweepTool("dns_records", "passive", ("domain",), "The domain's MX, TXT (SPF, service verification tokens), NS "
              "and DMARC records from a public resolver: mail provider, verified SaaS, SPF sender addresses that can "
              "be the real servers behind a CDN, and weak email policy. Pure DNS; never contacts the target."),
    SweepTool("vulns", "passive", ("domain",), "Known-exploited (CISA KEV) and critical CVEs from the NVD for "
              "software versions the case already recorded (server banners, httpx technologies, nmap versions). "
              "Sends only product names and versions; never contacts the target. Target: the root domain. Needs "
              "versions from probe, httpx or nmap first; available again when new versions are recorded."),
    SweepTool("netblocks", "passive", ("asn",), "Announced IP prefixes (netblocks) of an ASN registered to the "
              "target, from RIPEstat. Surfaces owned ranges that may host assets outside a CDN; never scans them."),
    SweepTool("dnsx_all", "passive", ("domain",), "Resolve EVERY unchecked discovered host under the root domain "
              "in one dispatch. Target: the root domain."),
    SweepTool("httpx_all", "active", ("domain",), "HTTPS-fingerprint EVERY unchecked in-scope host in one dispatch "
              "(httpx if installed, otherwise a guarded HEAD /). Target: the root domain."),
    SweepTool("probe_all", "active", ("domain",), "Run the GhostRecon probe on EVERY unchecked in-scope host in one "
              "dispatch. Target: the root domain."),
)}


TOOL_PRESETS = {
    "full_passive": {
        "label": "Full Passive",
        "mode": "passive",
        "tools": [name for name, tool in TOOLS.items() if tool.tier == "passive"],
    },
    "leak_hunt": {
        "label": "Leak Hunt",
        "mode": "passive",
        "tools": ["github_search", "github_pivot", "github_events", "github_actions", "trufflehog", "huggingface",
                  "packages", "cloud_recon", "cloud_enum", "urlscan", "archive"],
    },
    "subdomains_dns": {
        "label": "Subdomains & DNS",
        "mode": "passive",
        "tools": ["ct", "subfinder", "amass", "dnsx", "dnsx_all", "dns_records", "takeover", "dnstwist"],
    },
    "infra_vulns": {
        "label": "Infra & Vulns",
        "mode": "passive",
        "tools": ["ioc", "netblocks", "vulns", "tenant", "archive", "gau", "harvester"],
    },
    "active_surface": {
        "label": "Active Surface",
        "mode": "active",
        "tools": ["ct", "subfinder", "dnsx", "dnsx_all", "httpx", "httpx_all", "probe", "probe_all",
                  "exposures", "cors", "graphql", "verify", "origin", "nmap", "vulns"],
    },
}


def available(mode, selected=None):
    """Return (usable tools, {name: reason unavailable}) for this machine, mode, and optional selection."""
    chosen = None
    if selected:
        chosen = []
        for item in selected:
            name = str(item).strip()
            if not name:
                continue
            if name not in TOOLS:
                raise ValueError(f"Unknown sweep tool: {name}")
            if name not in chosen:
                chosen.append(name)
        chosen = set(chosen)
    usable, missing = {}, {}
    for name, tool in TOOLS.items():
        if chosen is not None and name not in chosen:
            missing[name] = "excluded by operator selection"
        elif tool.tier == "active" and mode != "active":
            missing[name] = "active tools need --mode active"
        elif tool.needs_env and not os.getenv(tool.needs_env):
            missing[name] = f"set {tool.needs_env}"
        elif tool.binary and not kali_runner.locate(tool.binary):
            missing[name] = f"{tool.binary} is not installed"
        else:
            usable[name] = tool
    return usable, missing


def catalog():
    """Describe every sweep tool, its availability on this host, and quick presets."""
    tools = []
    for name, tool in TOOLS.items():
        if tool.needs_env and not os.getenv(tool.needs_env):
            avail, reason = False, f"set {tool.needs_env}"
        elif tool.binary and not kali_runner.locate(tool.binary):
            avail, reason = False, f"{tool.binary} not installed"
        else:
            avail, reason = True, "built-in" if not tool.binary else "installed"
        tools.append({
            "name": name,
            "tier": tool.tier,
            "kinds": list(tool.kinds),
            "summary": tool.summary,
            "builtin": not bool(tool.binary),
            "binary": tool.binary,
            "available": avail,
            "reason": reason,
        })
    return {"tools": tools, "presets": TOOL_PRESETS}
