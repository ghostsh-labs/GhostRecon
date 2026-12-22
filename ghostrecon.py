
"""GhostRecon terminal interface and fixed dashboard bridge."""

import argparse
import http.client
import json
import os
import random
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
import traceback
from pathlib import Path

from harness import (audit, batch, brief, cases, checks, correlate, dns_records, followup, ioc_export, orgs,
                     overlaps, pivots, planner_context, reasoning, run_delta, stix, sweep_engine, takeover, vault,
                     vulns, watch, web_posture)
from harness.collectors import (active_probe, cloud_passive, ct_live, github_actions, github_events, github_leaks,
                                github_remote, github_search, huggingface_passive, infra_history, ioc_enrich,
                                kali_runner, kali_wrappers, package_recon, tenant_passive, urlscan_passive)
from harness.recon import ACTIVE, DNS_TYPES, MAX_BYTES, PASSIVE, Network, clean_facts
from harness.scope import Rule, Scope, cidr, domain, endpoint, ip, seed
from harness.secrets import credential_rows, digest, project_credentials, scrub
from harness.state import STATES, Investigation, lock, save

ROOT = Path(__file__).resolve().parent
KINDS = ("domain", "organization", "asn", "ip", "email", "ioc")
CATEGORIES = ("leaked_credential", "exposed_service", "dangling_dns", "shadow_it", "infrastructure_link",
              "weak_email_posture", "exposed_storage", "vulnerable_software")
FEEDS = ("passive_dns", "breach", "infrastructure", "organization")
PASSIVE_KINDS = {source: info[2] for source, info in PASSIVE.items()} | {"ioc-enrich": {"domain", "ip"}}
PLATFORMS = ("github", "gitlab", "gist", "local", "licensed_feed")
QUESTIONS = {
    "pdns": "What historical DNS records did the passive provider observe?",
    "cert-pivot": "Which hosts does the passive provider associate with this certificate fingerprint?",
    "tenant": "What tenant and DNS posture are evidenced by the passive source?",
    "hash-artifact": "What content pivots can be computed from the supplied local file?",
    "import-stix": "What observable is asserted in the supplied STIX bundle?",
    **{f"import-{name}": f"What does the operator-supplied {name} evidence record?"
       for name in (*kali_wrappers.PASSIVE_TOOLS, *kali_wrappers.ACTIVE_TOOLS)},
    **{f"run-{name}": f"What did {name} report when GhostRecon ran it against the target?"
       for name in (*kali_wrappers.PASSIVE_TOOLS, *kali_wrappers.ACTIVE_TOOLS)},
    "probe": "What does the approved HTTPS host publish at the standard public paths?",
    "github-inventory": "What public repository and gist metadata does GitHub list for this account?",
    "ioc-enrich": "What historical InternetDB observations and routing registrations cover this IOC?",
    "ct": "Which names appear in certificate transparency records?",
    "archive": "Which hosts appear in the archive index?",
    "bgp": "Which prefixes are announced by this ASN?",
    "routing": "Which prefix and ASN cover this IP?",
    "github-org": "Which public repositories and forks appear for this GitHub organization?",
    "dns": "What DNS records are published for this host?",
    "tls": "What certificate and TLS version does this host present?",
    "headers": "What status and server technologies are visible at the HTTPS root?",
    "robots": "Is robots.txt published?",
    "sitemap": "Is sitemap.xml published?",
    "security": "Is security.txt published at the root?",
    "well-known": "Is security.txt published at the well-known location?",
    "secrets": "Does the supplied authorized evidence contain credential material?",
    "passive_dns": "What historical DNS observations does the supplied feed report?",
    "breach": "What exposure indicators does the supplied report record?",
    "infrastructure": "What infrastructure overlaps does the supplied report record?",
    "organization": "What organizational relationships does the supplied report record?",
    "inferred": "What relationship does the analyst propose?",
    **{f"batch-{tool}": f"Which of the case's unchecked hosts did the {tool} batch check, and with what result?"
       for tool in ("dnsx", "httpx", "probe")},
    "verify": "What does the published URL return, and is it behind a login?",
    "exposures": "Which well-known configuration and metadata paths does this host expose?",
    "cors": "Does this host reflect untrusted Origin headers with credentials enabled?",
    "graphql": "Does this host expose public GraphQL schema introspection?",
    "origin": "Is the server behind the CDN reachable directly?",
    "github-pivot": "What does the organization publish on GitHub, and do the repositories contain secrets?",
    "takeover": "Does this host's CNAME point to an unclaimed third-party service (subdomain takeover)?",
    "dns-records": "Which mail servers, SPF senders, DMARC policy and verified services does this domain publish?",
    "vulns": "Which recorded software versions have known-exploited or critical CVEs?",
    "github-events": "What public pushes, force-pushed commits or newly public repositories appeared for this GitHub account?",
    "github-actions": "Do this organization's public GitHub Actions workflows expose CI/CD supply-chain risks?",
    "urlscan": "What historical subdomains, addresses and archived endpoints appear in URLScan.io?",
    "huggingface": "What public models, datasets, Spaces or sensitive files appear on HuggingFace for this author?",
    "github-search": "Which external GitHub repositories or code fragments reference this domain?",
    "packages": "Are custom scoped npm packages from source maps unclaimed, and which public packages belong to this domain?",
    "cloud-recon": "Which public cloud storage buckets, Firebase databases, Entra federation hosts or certificate sibling domains belong to this target?",
}


def register_parser():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--state-dir", type=Path, default=ROOT / "state")
    parser.add_argument("--scope", type=Path)
    parser.add_argument("--cases-dir", type=Path)
    parser.add_argument("--case", dest="case_slug")
    parser.add_argument("--allow-loopback", action="store_true",
                        help="opt-in: permit active recon against loopback targets explicitly listed in scope.json (local demo/lab use only)")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("run", "ingest-secrets", "ingest-intel", "infer"):
        command = commands.add_parser(name, allow_abbrev=False)
        command.add_argument("--kind", required=name != "run", choices=KINDS)
        command.add_argument("--seed", required=name != "run")
        if name == "run":
            command.add_argument("--mode", choices=("passive", "active"), default="passive")
            action = command.add_mutually_exclusive_group()
            action.add_argument("--source", choices=sorted(set(PASSIVE_KINDS) | ACTIVE))
            action.add_argument("--task")
            command.add_argument("--engine", choices=reasoning.ENGINES)
            command.add_argument("--preset", choices=reasoning.PRESETS)
            command.add_argument("--dry-run", action="store_true")
            command.add_argument("--record", choices=DNS_TYPES)
        elif name == "infer":
            command.add_argument("--category", required=True, choices=CATEGORIES)
            command.add_argument("--related", required=True)
        else:
            command.add_argument("--platform", required=True, choices=PLATFORMS)
            command.add_argument("--locator", required=True)
            if name == "ingest-secrets":
                command.add_argument("--format", choices=("text", "gitleaks"), default="text")
                for field in ("file-path", "commit-sha", "author-handle", "commit-date"):
                    command.add_argument("--" + field, default="")
            else:
                command.add_argument("--source", required=True, choices=FEEDS)
    commands.add_parser("status", allow_abbrev=False)
    commands.add_parser("workspace", allow_abbrev=False)
    commands.add_parser("case-index", allow_abbrev=False)
    commands.add_parser("layout", allow_abbrev=False)
    commands.add_parser("overlaps", allow_abbrev=False)
    commands.add_parser("diff", allow_abbrev=False)
    stix_import = commands.add_parser("import-stix", allow_abbrev=False)
    stix_import.add_argument("path", type=Path)
    hasher = commands.add_parser("hash-artifact", allow_abbrev=False)
    files = hasher.add_mutually_exclusive_group(required=True)
    files.add_argument("--favicon", type=Path)
    files.add_argument("--cert", type=Path)
    case = commands.add_parser("case", allow_abbrev=False)
    actions = case.add_subparsers(dest="case_command", required=True)
    create = actions.add_parser("create", allow_abbrev=False)
    create.add_argument("slug")
    create.add_argument("--type", dest="case_type", choices=cases.TYPES, required=True)
    create.add_argument("--title", default="")
    create.add_argument("--description", default="")
    create.add_argument("--tag", action="append", default=[])
    actions.add_parser("list", allow_abbrev=False)
    use = actions.add_parser("use", allow_abbrev=False)
    use.add_argument("slug")
    commands.add_parser("kali-check", allow_abbrev=False, help="check optional tool names on PATH")
    adapter = commands.add_parser("collect", allow_abbrev=False, help="collect or import evidence without a model")
    adapter.add_argument("--tool", choices=(*kali_wrappers.PASSIVE_TOOLS, *kali_wrappers.ACTIVE_TOOLS, "tenant", "pdns", "cert-pivot"),
                         required=True)
    adapter.add_argument("--target", required=True)
    adapter.add_argument("--mode", choices=("passive", "active"), default="passive")
    adapter.add_argument("--stdin", action="store_true", help="import a reviewed tool output stream")
    adapter.add_argument("--builtin", action="store_true",
                         help="use GhostRecon's built-in collector (subfinder, gau, dnsx, httpx) instead of the installed tool")
    adapter.add_argument("--timeout", type=int, help="seconds before the installed tool is stopped")
    adapter.add_argument("--ports", help="nmap port selection, such as 22,80,443 or 1-1024 (default: top 1000)")
    adapter.add_argument("--sources", help="theHarvester source list (default: free sources)")
    adapter.add_argument("--keyword", help="cloud_enum keyword (default: derived from the target)")
    adapter.add_argument("--repo", help="trufflehog local path or https:// Git URL")
    for name, help_text in (("dnsx-all", "resolve every unchecked host in the case inventory"),
                            ("httpx-all", "fingerprint every unchecked in-scope host (active)"),
                            ("probe-all", "probe every unchecked in-scope host (active)")):
        bulk = commands.add_parser(name, allow_abbrev=False, help=help_text)
        bulk.add_argument("--root", help="only hosts under this domain (default: hosts matched by the case scope)")
        bulk.add_argument("--mode", choices=("passive", "active"), default="passive")
        bulk.add_argument("--force", action="store_true", help="re-check hosts this tool already checked")
        bulk.add_argument("--max-hosts", type=int, default=100)
        bulk.add_argument("--builtin", action="store_true", help="use GhostRecon's built-in collector, not the Kali tool")
    check = commands.add_parser("verify", allow_abbrev=False, help="GET one published https URL (active)")
    check.add_argument("--url", required=True)
    check.add_argument("--mode", choices=("passive", "active"), default="passive")
    paths = commands.add_parser("exposures", allow_abbrev=False, help="check fixed config/metadata paths (active)")
    paths.add_argument("--target", required=True)
    paths.add_argument("--mode", choices=("passive", "active"), default="passive")
    cors_cmd = commands.add_parser("cors", allow_abbrev=False,
                                   help="read-only CORS check for credentialed untrusted-Origin reflection (active)")
    cors_cmd.add_argument("--target", required=True)
    cors_cmd.add_argument("--mode", choices=("passive", "active"), default="passive")
    gql_cmd = commands.add_parser("graphql", allow_abbrev=False,
                                  help="read-only GraphQL schema introspection check on standard paths (active)")
    gql_cmd.add_argument("--target", required=True)
    gql_cmd.add_argument("--mode", choices=("passive", "active"), default="passive")
    fr_cmd = commands.add_parser("finding-report", allow_abbrev=False,
                                 help="render a standalone proof-first Markdown report for one finding")
    fr_cmd.add_argument("finding")
    ex_cmd = commands.add_parser("exchanges", allow_abbrev=False,
                                 help="list recent masked HTTP receipts recorded for this case")
    ex_cmd.add_argument("--limit", type=int, default=100)
    origin = commands.add_parser("origin", allow_abbrev=False,
                                 help="find a CDN-fronted host's origin; active mode confirms candidates by TLS")
    origin.add_argument("--target", required=True)
    origin.add_argument("--mode", choices=("passive", "active"), default="passive")
    takeover_cmd = commands.add_parser("takeover", allow_abbrev=False,
                                       help="check a host's CNAME for a dangling third-party service (takeover)")
    takeover_cmd.add_argument("--target", required=True)
    takeover_cmd.add_argument("--mode", choices=("passive", "active"), default="passive")
    records_cmd = commands.add_parser("dns-records", allow_abbrev=False,
                                      help="read a domain's MX, SPF, DMARC, NS and verification records (passive DNS)")
    records_cmd.add_argument("--target", required=True)
    records_cmd.add_argument("--mode", choices=("passive", "active"), default="passive")
    vulns_cmd = commands.add_parser("vulns", allow_abbrev=False,
                                    help="look up known CVEs (NVD, CISA KEV) for software versions already recorded")
    vulns_cmd.add_argument("--root", required=True, help="the case's root domain")
    vulns_cmd.add_argument("--mode", choices=("passive", "active"), default="passive")
    org = commands.add_parser("github-pivot", allow_abbrev=False,
                              help="inventory an organization's public repositories, then scan them with trufflehog")
    org.add_argument("--org", required=True)
    org.add_argument("--root", help="domain to attribute repository findings to (default: first scope domain)")
    org.add_argument("--max-repos", type=int, default=5)
    events_cmd = commands.add_parser(
        "github-events", allow_abbrev=False,
        help="scan recent public GitHub pushes, force-pushed commits and newly public repos for leaked secrets")
    events_account = events_cmd.add_mutually_exclusive_group(required=True)
    events_account.add_argument("--org")
    events_account.add_argument("--user")
    events_cmd.add_argument("--max-commits", type=int, default=8)
    gh_actions_cmd = commands.add_parser(
        "github-actions", allow_abbrev=False,
        help="audit public GitHub Actions workflows for CI/CD supply-chain risks (passive)")
    gh_actions_cmd.add_argument("--org", required=True, help="GitHub organization or user handle")
    gh_actions_cmd.add_argument("--max-repos", type=int, default=8)
    urlscan_cmd = commands.add_parser(
        "urlscan", allow_abbrev=False,
        help="search URLScan.io passively for subdomains, IPs, server banners and archived endpoints")
    urlscan_cmd.add_argument("--target", required=True, help="root domain to search in URLScan.io")
    urlscan_cmd.add_argument("--limit", type=int, default=100)
    hf_cmd = commands.add_parser(
        "huggingface", allow_abbrev=False,
        help="inventory public HuggingFace models, datasets and Spaces for leaked files and credentials")
    hf_cmd.add_argument("--org", required=True, help="HuggingFace organization or author handle")
    hf_cmd.add_argument("--limit", type=int, default=20)
    gh_search_cmd = commands.add_parser(
        "github-search", allow_abbrev=False,
        help="search public GitHub repositories and code fragments mentioning a root domain")
    gh_search_cmd.add_argument("--domain", required=True, help="root domain to search across GitHub")
    gh_search_cmd.add_argument("--limit", type=int, default=15)
    pkg_cmd = commands.add_parser(
        "packages", allow_abbrev=False,
        help="check source-map @scope/pkg npm and PyPI dependencies for unclaimed takeover risk and scan public archives")
    pkg_cmd.add_argument("--root", required=True, help="root domain of the investigation")
    pkg_cmd.add_argument("--org", help="optional package namespace or organization handle")
    pkg_cmd.add_argument("--pypi-packages", default="",
                         help="optional comma-separated Python package names to check on PyPI")
    cloud_cmd = commands.add_parser(
        "cloud-recon", allow_abbrev=False,
        help="built-in passive S3, GCS, Azure Blob, Firebase RTDB, Entra federation and sibling-domain scanner")
    cloud_cmd.add_argument("--target", required=True, help="root domain of the investigation")
    cloud_cmd.add_argument("--keyword", help="optional brand stem override")
    watch_cmd = commands.add_parser(
        "watch", allow_abbrev=False,
        help="continuous CT issuance, CertStream and GitHub event watcher with automated delta recon")
    watch_cmd.add_argument("--domain", dest="domains", action="append", default=[],
                           help="root domain to watch for newly issued certificates (repeatable)")
    watch_cmd.add_argument("--org", dest="orgs", action="append", default=[],
                           help="GitHub organization to watch for pushes, force-pushes and newly public repos (repeatable)")
    watch_cmd.add_argument("--brand", dest="brands", action="append", default=[],
                           help="brand keyword to flag lookalike certificates in --ct-stdin streams (repeatable)")
    watch_cmd.add_argument("--reprobe", dest="reprobe_hosts", action="append", default=[],
                           help="in-scope active host to re-probe for changed JS bundle hashes (repeatable)")
    watch_cmd.add_argument("--mode", choices=("passive", "active"), default="passive")
    watch_cmd.add_argument("--auto-sweep", action="store_true",
                           help="automatically run dnsx/takeover (and probe/exposures in active mode) on new subdomains")
    watch_cmd.add_argument("--ct-stdin", action="store_true",
                           help="filter CertStream-compatible JSONL lines from stdin on cycle 1")
    watch_cmd.add_argument("--interval", type=int, default=60, help="seconds between watch cycles")
    watch_cmd.add_argument("--max-cycles", type=int, default=1, help="cycles to run (0 for continuous until --stop)")
    watch_cmd.add_argument("--webhook-url", default="", help="optional https:// Slack/Discord/SIEM webhook for new alerts")
    watch_cmd.add_argument("--stop", action="store_true", help="ask a running watch daemon in this case to stop")
    watch_cmd.add_argument("--quiet", action="store_true", help="suppress live cycle summaries on stderr")
    auto = commands.add_parser("auto", allow_abbrev=False, help="run an autonomous recon sweep (planner -> workers)")
    auto.add_argument("--seed", help="root asset to map (a domain by default; optional with --resume)")
    auto.add_argument("--kind", choices=("domain", "ip", "github_org"), default="domain")
    auto.add_argument("--goal", default="", help="optional objective for the planner")
    auto.add_argument("--mode", choices=("passive", "active"), default=None,
                      help="active also lets the planner run httpx/dnsx/nmap/probe on in-scope targets")
    auto.add_argument("--max-rounds", type=int, default=None)
    auto.add_argument("--max-tool-calls", "--max-requests", dest="max_tool_calls", type=int, default=None)
    auto.add_argument("--engine", choices=reasoning.ENGINES, default=None)
    auto.add_argument("--model", default="", help="optional model override for the selected engine")
    auto.add_argument("--tools", default="", help="comma-separated subset of sweep tools to enable")
    auto.add_argument("--no-analyze", action="store_true", help="skip the analyst pass over new evidence")
    auto.add_argument("--resume", action="store_true",
                      help="resume from the latest (or --run-id) sweep run and checkpoint")
    auto.add_argument("--run-id", type=int, default=None, help="parent sweep run ID to resume from (with --resume)")
    auto.add_argument("--stop", action="store_true", help="ask the running sweep in this case to stop")
    auto.add_argument("--quiet", action="store_true", help="do not print live progress to stderr")
    commands.add_parser("correlate", allow_abbrev=False,
                        help="synthesize deterministic multi-hop exposure chains and blast-radius scores")
    audit_cmd = commands.add_parser("audit", allow_abbrev=False,
                                    help="compute deterministic coverage audit (or --llm defensive audit)")
    audit_cmd.add_argument("--llm", action="store_true", help="include LLM-assisted defensive audit over masked state")
    audit_cmd.add_argument("--engine", choices=reasoning.ENGINES, default=reasoning.default_engine())
    audit_cmd.add_argument("--model", default="", help="optional model override for --llm")
    audit_cmd.add_argument("--root", default="", help="optional root domain override")
    ask_parser = commands.add_parser("ask", allow_abbrev=False, help="ask about recorded sweep reasoning (read-only)")
    ask_parser.add_argument("--question", required=True)
    ask_parser.add_argument("--invocation", type=int, help="limit the context to one transcript")
    ask_parser.add_argument("--engine", choices=reasoning.ENGINES, default=reasoning.default_engine())
    ask_parser.add_argument("--model", default="", help="optional model override")
    review_parser = commands.add_parser(
        "review", allow_abbrev=False,
        help="send exposures the analyst confirmed to the skeptical reviewer (unreviewed ones only)")
    review_parser.add_argument("--engine", choices=reasoning.ENGINES, default=reasoning.default_engine())
    commands.add_parser("capabilities", allow_abbrev=False,
                        help="report installed CLI/API engines, tool availability, presets, and masked settings")
    commands.add_parser("configure", allow_abbrev=False,
                        help="update local GhostRecon engine/API settings from JSON on stdin")
    test_eng = commands.add_parser("test-engine", allow_abbrev=False,
                                   help="send a tiny readiness ping to verify a CLI or API engine")
    test_eng.add_argument("--engine", choices=reasoning.ENGINES, default=reasoning.default_engine())
    test_eng.add_argument("--model", default="", help="optional model override")
    scope_parser = commands.add_parser("scope", allow_abbrev=False, help="show or edit the active collection scope")
    scope_actions = scope_parser.add_subparsers(dest="scope_command", required=True)
    for name in ("show", "add", "remove"):
        action = scope_actions.add_parser(name, allow_abbrev=False)
        if name != "show":
            action.add_argument("rules", nargs="+", metavar="RULE", help="domain, *.domain, IP address or CIDR")
            action.add_argument("--exclude", action="store_true", help="edit the exclusion list instead of the allow list")
        action.add_argument("--case", dest="case_slug", default=argparse.SUPPRESS)
    commands.add_parser("report", allow_abbrev=False)
    export = commands.add_parser("export-iocs", allow_abbrev=False)
    export.add_argument("--format", choices=("json", "csv", "stix"), default="json")
    probe = commands.add_parser("probe", allow_abbrev=False)
    probe.add_argument("--target", "--host", required=True)
    probe.add_argument("--mode", choices=("passive", "active"), default="passive")
    github = commands.add_parser("scan-github", allow_abbrev=False, help="inventory public account metadata")
    account = github.add_mutually_exclusive_group(required=True)
    account.add_argument("--org")
    account.add_argument("--user")
    github.add_argument("--include-forks", action="store_true")
    github.add_argument("--max-repos", type=int, default=20)
    scan = commands.add_parser("scan-repo", allow_abbrev=False)
    scan.add_argument("--target", required=True)
    scan.add_argument("--checkout")
    commands.add_parser("plan", allow_abbrev=False)
    finding = commands.add_parser("finding", allow_abbrev=False)
    finding.add_argument("artifact")
    finding.add_argument("category", choices=CATEGORIES)
    triage = commands.add_parser("triage", allow_abbrev=False)
    triage.add_argument("finding")
    triage.add_argument("status", choices=STATES)
    triage.add_argument("--escalate", action="store_true")
    reveal = commands.add_parser("reveal", allow_abbrev=False,
                                 help="print one retained credential value from the local case vault")
    reveal.add_argument("--hash", required=True, dest="value_hash", help="the finding's secret_value_hash")
    for command in ("collect", "scan-repo", "scan-github", "probe", "run", "report", "export-iocs",
                    "ingest-secrets", "ingest-intel", "infer", "status", "workspace", "layout", "overlaps",
                    "finding", "triage", "plan", "hash-artifact", "import-stix", "diff", "auto", "ask", "review",
                    "dnsx-all", "httpx-all", "probe-all", "verify", "exposures", "cors", "graphql", "origin",
                    "github-pivot", "takeover", "dns-records", "vulns", "reveal", "finding-report", "exchanges",
                    "correlate", "audit", "github-events", "github-actions", "watch",
                    "urlscan", "huggingface", "github-search", "packages", "cloud-recon"):
        commands.choices[command].add_argument("--case", dest="case_slug", default=argparse.SUPPRESS)
    return parser


def read_stdin():
    raw = sys.stdin.buffer.read(MAX_BYTES + 1)
    if not raw or len(raw) > MAX_BYTES:
        raise ValueError("Expected up to 1 MiB of evidence on stdin")
    return raw


RATE_LOCK = threading.Lock()
RATE_BUCKETS = {}  # (directory_str, host_bucket) -> next allowed monotonic timestamp
FAST_PROVIDERS = {
    "dns.google": 0.08,
    "api.github.com": 0.25,
    "api.certspotter.com": 0.25,
    "urlscan.io": 0.25,
    "huggingface.co": 0.25,
    "registry.npmjs.org": 0.20,
    "pypi.org": 0.20,
    "files.pythonhosted.org": 0.20,
    "internetdb.shodan.io": 0.25,
    "stat.ripe.net": 0.25,
    "login.microsoftonline.com": 0.25,
}


def rate_limit(directory, *, jitter=False):
    """Per-destination-host rate limiter.

    Target servers keep a strict >=1.0s spacing (plus optional jitter) per host for stealth, while
    unrelated hosts and fast passive resolvers/providers run concurrently in independent buckets
    without sleeping inside the global lock.
    """
    scope_key = str(Path(directory).resolve())

    def before_request(host=None):
        bucket = (host or "__default__").lower()
        if os.getenv("GHOSTRECON_ALLOW_LOOPBACK") == "1" and bucket in {"127.0.0.1", "localhost", "::1"}:
            interval, extra = 0.025, 0.0
        else:
            interval = FAST_PROVIDERS.get(bucket, 1.0)
            extra = random.uniform(0.05, 0.25) if jitter and bucket not in FAST_PROVIDERS else 0.0
        with RATE_LOCK:
            now = time.monotonic()
            ready_at = max(now, RATE_BUCKETS.get((scope_key, bucket), 0.0))
            RATE_BUCKETS[(scope_key, bucket)] = ready_at + interval + extra
            wait = ready_at - now
        if wait > 0:
            time.sleep(wait)

    return before_request


def user_seed(kind, value):
    try:
        return seed(kind, value)
    except ValueError as error:
        raise ValueError(f"Enter a valid seed for type {kind}: {value[:80]!r} was rejected ({error})") from None


def pivot(db, kind, value, source, mode):
    key = db.record("seeds", {"kind": kind, "value": value})
    return db.record("pivots", {"seed": key, "source": source, "mode": mode, "intent": QUESTIONS[source]})


def tracked_secrets(db):
    """(secret_type, secret_value_hash) -> credential artifact id, for secrets already in this case."""
    return {(row.get("secret_type"), row["secret_value_hash"]): uid
            for uid, row in db.planner["artifacts"].items()
            if row.get("secret_value_hash") and row.get("confidence") == "confirmed"}


def observe(db, edge, platform, facts, sha256, rows=()):
    artifact = db.record("artifacts", {"pivot": edge, "source_platform": platform, "confidence": "confirmed",
                                       "sha256_of_evidence": sha256, "facts": facts})
    findings = []
    known = tracked_secrets(db) if rows else {}
    for row in rows:
        key = (row.get("secret_type"), row.get("secret_value_hash"))
        if key[1] and key in known:
            reveal = row.pop("_reveal", None) if isinstance(row, dict) else None
            if reveal:
                db.remember_secret(key[1], reveal)
            # The same secret seen again (another page, path or run): count it, don't open a duplicate finding.
            existing = db.planner["artifacts"][known[key]]
            existing["occurrences"] = existing.get("occurrences", 1) + 1
            refs = existing.setdefault("seen_in_evidence", [])
            if sha256 not in refs and len(refs) < 50:
                refs.append(sha256)
            db.changed = True
            continue
        credential = db.record("artifacts", {"pivot": edge, "confidence": "confirmed",
                                              "sha256_of_evidence": sha256, **row})
        if key[1]:
            known[key] = credential
        if row.get("secret_type") == "session_cookie":
            continue  # issued to every visitor: kept on the evidence, never a finding to triage
        findings.append(db.finding(credential, "leaked_credential"))
    return {"artifact": artifact, "findings": list(dict.fromkeys(findings))}


def validate_collection(scope, mode, source, kind, value):
    if seed(kind, value) != value or scrub(value) != value:
        raise ValueError("Collection requires a normalized, non-credential seed")
    if kind in {"domain", "ip"} and scope.excluded(value):
        raise ValueError("Seed is excluded by investigation scope")
    if mode == "active" and source in ACTIVE and kind in {"domain", "ip"}:
        scope.require(value)
    elif mode != "passive" or kind not in PASSIVE_KINDS.get(source, ()):
        raise ValueError("Source, seed and investigation mode do not match")


def collect(args, db, directory, scope, value):
    validate_collection(scope, args.mode, args.source, args.kind, value)
    if args.record and args.source != "dns":
        raise ValueError("Record type applies only to DNS")
    network = Network(scope, args.mode, rate_limit(directory))
    if args.source == "ioc-enrich":
        address = ioc_enrich.observed_ip(db.planner, value) if args.kind == "domain" else value
        records = ioc_enrich.collect(network, value, address)
        edge = pivot(db, args.kind, value, args.source, args.mode)
        cdn_ips = sweep_engine.cdn_addresses(db)
        results = []
        for facts, sha256, rows, platform in records:
            flagged_ports = (isinstance(facts, dict) and not followup.in_cdn(address, cdn_ips)
                             and web_posture.flag_risky_ports(facts))
            row = observe(db, edge, platform, facts, sha256, rows)
            if flagged_ports:
                row["findings"] = list(dict.fromkeys([*row["findings"], db.finding(row["artifact"], "exposed_service")]))
            results.append(row)
        return {"artifacts": [row["artifact"] for row in results],
                "findings": [finding for row in results for finding in row["findings"]]}
    action = network.active if args.mode == "active" else network.passive
    options = (args.record or "A",) if args.mode == "active" or args.source == "dns" else ()
    facts, sha256, rows, platform = action(args.source, args.kind, value, *options)
    edge = pivot(db, args.kind, scrub(value), args.source, args.mode)
    facts = clean_facts(facts)
    result = observe(db, edge, scrub(platform), facts, sha256, rows)
    if args.source == "archive" and isinstance(facts, dict):
        # Archived backup, config and admin paths become leads the sweep can check with one verify each.
        urls = [url for url in facts.get("url_references", []) if "[redacted]" not in url]
        result["findings"] = list(dict.fromkeys(result["findings"] + record_references(db, edge, urls,
                                                                                         result["artifact"])))
    return result


def ingest(args, db, value):
    raw = read_stdin()
    text = raw.decode("utf-8")
    if args.command == "ingest-secrets":
        leaks = credential_rows(text, json.loads(text) if args.format == "gitleaks" else None)
        known = [secret for _, secret, _ in leaks]
        metadata = {"File": args.file_path, "Commit": args.commit_sha,
                    "Author": args.author_handle, "Date": args.commit_date}
        rows = project_credentials(leaks, args.platform, args.locator, metadata, context=text)
        edge = pivot(db, args.kind, scrub(value, known), "secrets", "passive")
        return observe(db, edge, args.platform, {"source_record_count": len(leaks)}, digest(raw), rows)

    # Feed exports have a closed schema. Arbitrary text, leaked passwords and sessions never persist.
    data = json.loads(text)
    if not isinstance(data, dict) or set(data) - {"record_count", "latest_date", "indicators"}:
        raise ValueError("Invalid intelligence export schema")
    count, latest, indicators = data.get("record_count", 0), data.get("latest_date", ""), data.get("indicators", [])
    if type(count) is not int or count < 0 or not isinstance(latest, str) or (
            latest and not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", latest)):
        raise ValueError("Invalid intelligence export metadata")
    if not isinstance(indicators, list) or len(indicators) > 500:
        raise ValueError("Invalid indicator list")
    facts = []
    for item in indicators:
        if not isinstance(item, dict) or set(item) != {"kind", "value"} or (
                item["kind"] not in {"domain", "ip", "asn", "ioc"} or not isinstance(item["value"], str)):
            raise ValueError("Invalid intelligence indicator")
        facts.append({"kind": item["kind"], "value": scrub(seed(item["kind"], item["value"]))})
    edge = pivot(db, args.kind, scrub(value), args.source, "passive")
    return observe(db, edge, args.platform,
                   {"record_count": count, "latest_date": latest, "indicators": facts,
                    "repo_or_url": scrub(args.locator)[:400]}, digest(raw))


def run(args, db, directory):
    scope = Scope(args.scope or directory / "scope.json")
    planning = args.dry_run or args.preset or args.engine or not (args.source or args.task)
    if args.task:
        if planning or args.kind or args.seed:
            raise ValueError("Task execution takes only its ID and collection options")
        task = db.planner["tasks"].get(args.task)
        if not task or task["status"] != "queued" or task["mode"] != args.mode:
            raise ValueError("Unknown task, completed task or mode mismatch")
        candidate = db.planner["seeds"][task["seed"]]
        args.kind, args.seed, args.source = candidate["kind"], candidate["value"], task["source"]
    if bool(args.kind) != bool(args.seed) or (args.source and not args.seed):
        raise ValueError("Supply a seed and its type together")
    if args.record and args.source != "dns":
        raise ValueError("Record type applies only to DNS")
    value = user_seed(args.kind, args.seed) if args.seed else None

    def validate(mode, source, kind, value):
        if mode == "active" and args.mode != "active":
            raise ValueError("An active proposal requires an active planning invocation")
        validate_collection(scope, mode, source, kind, value)

    if args.source:
        validate(args.mode, args.source, args.kind, value)
    focus = None
    if planning and value:
        if args.kind in {"domain", "ip"} and scope.excluded(value):
            raise ValueError("Seed is excluded by investigation scope")
        if args.mode == "active":
            scope.require(value)
        focus = db.record("seeds", {"kind": args.kind, "value": scrub(value)})

    result = {}
    if args.source and not args.dry_run:
        result = collect(args, db, directory, scope, value)
        if planning:
            db.save()
    if args.task:
        task["status"] = "completed"
    if planning:
        snapshot = reasoning.context(db, ROOT, args.mode, PASSIVE_KINDS, ACTIVE, args.preset, focus)
        if args.dry_run:
            return {"dry_run": True, "collection_source": args.source, "context": snapshot}
        result.update(reasoning.apply(db, reasoning.invoke(args.engine or reasoning.default_engine(), snapshot), validate))
        db.planner["reasoning_checkpoint"] = planner_context.counts(db)
    db.save()
    return result


BATCH_COMMANDS = {"dnsx-all": "dnsx", "httpx-all": "httpx", "probe-all": "probe"}
FOLLOWUP_COMMANDS = {"verify", "exposures", "cors", "graphql", "origin", "github-pivot", "takeover", "dns-records", "vulns",
                     "github-events", "github-actions", "urlscan", "huggingface", "github-search", "packages", "cloud-recon"}
VENDOR_ORGS = orgs.VENDOR_ORGS


def sub_dispatch(args, slug, named, *arguments):
    """Run another GhostRecon command for the same case and state, with all of its own checks."""
    base = ["--state-dir", str(args.state_dir), "--case", slug if named else "legacy"]
    if args.cases_dir:
        base += ["--cases-dir", str(args.cases_dir)]
    if args.scope and not named:
        base += ["--scope", str(args.scope)]
    return dispatch(register_parser().parse_args([*base, *arguments]))


def record_case(catalog, slug, named, directory, writer):
    """Record collected results under the case lock, with run-delta bookkeeping and overlap refresh."""
    with lock(directory):
        db = Investigation(directory, named=named)
        collection = run_delta.Collection(db, cases.stamp())
        db.run_id = collection.id
        result = writer(db)
        checks.settle(db)  # a response this command recorded may already answer an open lead
        collection.finish(db, cases.stamp(), overlaps.for_case(catalog, slug) if named else [])
        db.save()
        if named:
            catalog.touch(slug)
    if named:
        with lock(catalog.state):
            overlaps.refresh(catalog)
    return result


def run_followup(args, catalog, slug, named, directory, scope_path):
    scope = Scope(scope_path)
    if args.command == "verify":
        return run_verify(args, catalog, slug, named, directory, scope)
    if args.command == "exposures":
        return run_exposures(args, catalog, slug, named, directory, scope)
    if args.command == "cors":
        return run_cors(args, catalog, slug, named, directory, scope)
    if args.command == "graphql":
        return run_graphql(args, catalog, slug, named, directory, scope)
    if args.command == "origin":
        return run_origin(args, catalog, slug, named, directory, scope)
    if args.command == "takeover":
        return run_takeover(args, catalog, slug, named, directory, scope)
    if args.command == "dns-records":
        return run_dns_records(args, catalog, slug, named, directory, scope)
    if args.command == "vulns":
        return run_vulns(args, catalog, slug, named, directory, scope)
    if args.command == "github-events":
        return run_github_events(args, catalog, slug, named, directory, scope)
    if args.command == "github-actions":
        return run_github_actions(args, catalog, slug, named, directory, scope)
    if args.command == "urlscan":
        return run_urlscan(args, catalog, slug, named, directory, scope)
    if args.command == "huggingface":
        return run_huggingface(args, catalog, slug, named, directory, scope)
    if args.command == "github-search":
        return run_github_search(args, catalog, slug, named, directory, scope)
    if args.command == "packages":
        return run_packages(args, catalog, slug, named, directory, scope)
    if args.command == "cloud-recon":
        return run_cloud_recon(args, catalog, slug, named, directory, scope)
    return run_github_pivot(args, catalog, slug, named, directory, scope)


def run_urlscan(args, catalog, slug, named, directory, scope):
    target = user_seed("domain", args.target)
    if scrub(target) != target or scope.excluded(target):
        raise ValueError("Invalid or excluded collection target")
    network = Network(scope, "passive", rate_limit(directory))
    facts, sha256, rows, platform = urlscan_passive.collect(network, target, limit=args.limit)

    def write(db):
        edge = pivot(db, "domain", target, "urlscan", "passive")
        recorded = observe(db, edge, platform, facts, sha256, rows)
        urls = [url for url in facts.get("url_references", []) if "[redacted]" not in url]
        findings = list(dict.fromkeys(
            [*recorded["findings"], *record_references(db, edge, urls, recorded["artifact"])]
        ))
        return {**recorded, "findings": findings, "hostnames": facts.get("hostnames", []),
                "url_references": urls, "result_count": facts.get("result_count", 0)}

    return record_case(catalog, slug, named, directory, write)


def run_huggingface(args, catalog, slug, named, directory, scope):
    author = args.org.strip()
    if scrub(author) != author:
        raise ValueError("Expected a non-credential HuggingFace handle")
    network = Network(scope, "passive", rate_limit(directory))
    facts, sha256, rows, platform = huggingface_passive.collect(network, author, limit=args.limit)

    def write(db):
        edge = pivot(db, "organization", author, "huggingface", "passive")
        recorded = observe(db, edge, platform, facts, sha256, rows)
        findings = list(recorded["findings"])
        for exposed in facts.get("exposed_files", [])[:20]:
            lead = db.record("artifacts", {
                "pivot": edge, "confidence": "inferred", "related": recorded["artifact"],
                "relationship": "exposed_hub_file",
                "facts": {**exposed, "note": f"Public HuggingFace {exposed['kind']} {exposed['repo']} publishes {exposed['file']}."},
            })
            findings.append(db.finding(lead, "exposed_storage"))
        return {**recorded, "findings": list(dict.fromkeys(findings)), "facts": facts}

    return record_case(catalog, slug, named, directory, write)


def run_github_search(args, catalog, slug, named, directory, scope):
    target = user_seed("domain", args.domain)
    if scrub(target) != target or scope.excluded(target):
        raise ValueError("Invalid or excluded collection target")
    network = Network(scope, "passive", rate_limit(directory))
    facts, sha256, rows, platform = github_search.collect(network, target, limit=args.limit)

    def write(db):
        edge = pivot(db, "domain", target, "github-search", "passive")
        recorded = observe(db, edge, platform, facts, sha256, rows)
        findings = list(recorded["findings"])
        for hit in facts.get("code_matches", [])[:20]:
            lead = db.record("artifacts", {
                "pivot": edge, "confidence": "inferred", "related": recorded["artifact"],
                "relationship": "public_code_reference",
                "facts": {**hit, "note": f"Public repository {hit['repo']} references {target} in {hit['path']}."},
            })
            findings.append(db.finding(lead, "shadow_it"))
        return {**recorded, "findings": list(dict.fromkeys(findings)), "facts": facts}

    return record_case(catalog, slug, named, directory, write)


def run_packages(args, catalog, slug, named, directory, scope):
    target = user_seed("domain", args.root)
    if scrub(target) != target or scope.excluded(target):
        raise ValueError("Invalid or excluded collection target")
    pypi_pkgs = [item.strip() for item in (getattr(args, "pypi_packages", "") or "").split(",") if item.strip()]
    network = Network(scope, "passive", rate_limit(directory))
    facts, sha256, rows, platform = package_recon.collect(
        network, Investigation(directory, named=named), target, org=args.org, pypi_packages=pypi_pkgs
    )

    def write(db):
        edge = pivot(db, "domain", target, "packages", "passive")
        recorded = observe(db, edge, platform, facts, sha256, rows)
        findings = list(recorded["findings"])
        for pkg in facts.get("unclaimed_packages", []):
            lead = db.record("artifacts", {
                "pivot": edge, "confidence": "inferred", "related": recorded["artifact"],
                "relationship": "unclaimed_scoped_package",
                "facts": {
                    "package": pkg,
                    "severity": "high",
                    "note": f"Source maps reference {pkg}, which returns 404 on the public npm registry "
                            "(potential dependency confusion / namespace takeover risk).",
                },
            })
            findings.append(db.finding(lead, "exposed_service"))
        for pkg in facts.get("unclaimed_pypi_packages", []):
            lead = db.record("artifacts", {
                "pivot": edge, "confidence": "inferred", "related": recorded["artifact"],
                "relationship": "unclaimed_pypi_package",
                "facts": {
                    "package": pkg,
                    "ecosystem": "pypi",
                    "severity": "high",
                    "note": f"Python package {pkg} returns 404 on the public PyPI registry "
                            "(potential dependency confusion / namespace takeover risk).",
                },
            })
            findings.append(db.finding(lead, "exposed_service"))
        for leaked_file in facts.get("packaged_sensitive_files", [])[:20]:
            ecosystem = "PyPI package" if leaked_file.get("ecosystem") == "pypi" else "npm tarball"
            lead = db.record("artifacts", {
                "pivot": edge, "confidence": "inferred", "related": recorded["artifact"],
                "relationship": "packaged_sensitive_file",
                "facts": {
                    **leaked_file,
                    "note": f"Published {ecosystem} {leaked_file['package']} bundles {leaked_file['file']}.",
                },
            })
            findings.append(db.finding(lead, "exposed_storage"))
        return {**recorded, "findings": list(dict.fromkeys(findings)), "facts": facts}

    return record_case(catalog, slug, named, directory, write)


def run_cloud_recon(args, catalog, slug, named, directory, scope):
    target = user_seed("domain", args.target)
    if scrub(target) != target or scope.excluded(target):
        raise ValueError("Invalid or excluded collection target")
    network = Network(scope, "passive", rate_limit(directory))
    facts, sha256, platform = cloud_passive.collect(
        network, Investigation(directory, named=named), target, keyword=args.keyword
    )

    def write(db):
        edge = pivot(db, "domain", target, "cloud-recon", "passive")
        recorded = observe(db, edge, platform, facts, sha256)
        findings = list(recorded["findings"])
        for asset in facts.get("cloud_assets", []):
            if asset.get("access") == "open":
                lead = db.record("artifacts", {
                    "pivot": edge, "confidence": "inferred", "related": recorded["artifact"],
                    "relationship": "reported_open_storage",
                    "facts": {
                        **asset,
                        "severity": "high",
                        "note": f"Open {asset['service']} storage or Realtime DB discovered at {asset['url']}.",
                    },
                })
                findings.append(db.finding(lead, "exposed_storage"))
        return {**recorded, "findings": list(dict.fromkeys(findings)), "facts": facts}

    return record_case(catalog, slug, named, directory, write)


def run_github_events(args, catalog, slug, named, directory, scope):
    account = (args.org or args.user or "").strip()
    is_org = bool(args.org)
    if not sweep_engine.GITHUB_ORG.fullmatch(account) or scrub(account) != account:
        raise ValueError("Expected a valid GitHub handle")
    if is_org and account.lower() in VENDOR_ORGS:
        raise ValueError(f"{account} is a common third-party vendor, not the target's organization")
    network = Network(scope, "passive", rate_limit(directory))
    observations, etag, event_id, inspected, summary, _ = github_events.collect(
        network, account, organization=is_org, max_commits=args.max_commits
    )

    def write(db):
        edge = pivot(db, "organization" if is_org else "github_user", account, "github-events", "passive")
        artifacts, findings = [], []
        for facts, sha256, rows, platform in observations:
            recorded = observe(db, edge, platform, facts, sha256, rows)
            artifacts.append(recorded["artifact"])
            findings.extend(recorded["findings"])
        for repo in summary.get("newly_public_repos", []):
            lead = db.record("artifacts", {
                "pivot": edge, "confidence": "inferred", "related": artifacts[0],
                "relationship": "newly_public_repository",
                "facts": {"repo": repo, "note": f"Repository {repo} was recently switched from private to public."},
            })
            artifacts.append(lead)
            findings.append(db.finding(lead, "shadow_it"))
        return {
            "artifacts": artifacts,
            "findings": list(dict.fromkeys(findings)),
            "etag": etag,
            "latest_event_id": event_id,
            "inspected_commits": inspected,
            "summary": summary,
        }

    return record_case(catalog, slug, named, directory, write)


def run_github_actions(args, catalog, slug, named, directory, scope):
    account = (args.org or "").strip()
    if not sweep_engine.GITHUB_ORG.fullmatch(account) or scrub(account) != account:
        raise ValueError("Expected a valid GitHub handle")
    if account.lower() in VENDOR_ORGS:
        raise ValueError(f"{account} is a common third-party vendor, not the target's organization")
    network = Network(scope, "passive", rate_limit(directory))
    facts, sha256, rows, platform = github_actions.collect(
        network, account, max_repos=args.max_repos
    )

    def write(db):
        edge = pivot(db, "organization", account, "github-actions", "passive")
        recorded = observe(db, edge, platform, facts, sha256, rows)
        findings = list(recorded["findings"])
        for risk in facts.get("risks", []):
            if risk.get("severity") not in {"critical", "high"}:
                continue
            lead = db.record("artifacts", {
                "pivot": edge, "confidence": "inferred", "related": recorded["artifact"],
                "relationship": "ci_cd_risk",
                "facts": {
                    **risk,
                    "severity": risk["severity"],
                    "note": f"GitHub Actions workflow {risk['repo']}:{risk['workflow']} flagged for "
                            f"{risk['kind']}: {risk['detail']}",
                },
            })
            findings.append(db.finding(lead, "exposed_service"))
        return {**recorded, "findings": list(dict.fromkeys(findings)), "facts": facts}

    return record_case(catalog, slug, named, directory, write)


def run_watch_command(args, catalog, slug, named, directory, scope_path):
    scope = Scope(scope_path)
    domains = [user_seed("domain", item) for item in args.domains]
    for item in domains:
        if scope.excluded(item):
            raise ValueError(f"Seed {item} is excluded by investigation scope")
    orgs_list = [item.strip() for item in args.orgs if item.strip()]
    for org in orgs_list:
        if not sweep_engine.GITHUB_ORG.fullmatch(org) or org.lower() in VENDOR_ORGS:
            raise ValueError(f"Invalid or third-party vendor GitHub organization: {org[:60]!r}")
    reprobe = [endpoint(item) for item in args.reprobe_hosts]
    ct_lines = read_stdin().decode("utf-8", errors="replace").splitlines() if args.ct_stdin else None
    if not (domains or orgs_list or reprobe or ct_lines is not None):
        raise ValueError("watch needs at least one --domain, --org, --reprobe host, or --ct-stdin stream")

    def record_obs(seed_kind, seed_val, source, mode, platform, facts, sha256, rows):
        def write(db):
            edge = pivot(db, seed_kind, scrub(seed_val), source, mode)
            return observe(db, edge, scrub(platform), clean_facts(facts), sha256, rows)

        return record_case(catalog, slug, named, directory, write)

    def execute_cmd(arguments):
        return sub_dispatch(args, slug, named, *arguments)

    webhook = (args.webhook_url or os.getenv("GHOSTRECON_WEBHOOK_URL") or "").strip()
    if webhook:
        watch.validate_webhook_url(webhook)
    echo = None if args.quiet else (lambda line: print(line, file=sys.stderr, flush=True))
    return watch.run_watch(
        directory,
        named=named,
        scope=scope,
        domains=domains,
        orgs=orgs_list,
        brands=args.brands,
        mode=args.mode,
        auto_sweep=args.auto_sweep,
        reprobe_hosts=reprobe,
        ct_stream_lines=ct_lines,
        webhook_url=webhook or None,
        interval=args.interval,
        max_cycles=args.max_cycles,
        rate_limiter=rate_limit(directory),
        record_observation=record_obs,
        execute_command=execute_cmd,
        echo=echo,
    )


def run_vulns(args, catalog, slug, named, directory, scope):
    root = user_seed("domain", args.root)
    if scrub(root) != root or scope.excluded(root):
        raise ValueError("Invalid or excluded collection target")
    # Only product names and versions go to the NVD; the target is never contacted, so this runs passively.
    network = Network(scope, "passive", rate_limit(directory))
    observations, candidates, summary = vulns.collect(network, Investigation(directory, named=named), root)
    if not summary["looked_up"]:
        raise ValueError("No software versions in the case evidence yet: run probe, httpx or nmap first")
    if not observations:
        raise ValueError(f"NVD lookups failed: {summary['failed'][0]['reason']}")

    def write(db):
        edge = pivot(db, "domain", root, "vulns", "passive")
        artifacts, findings, by_product = [], [], {}
        for facts, sha256 in observations:
            recorded = observe(db, edge, vulns.HOST, facts, sha256)
            artifacts.append(recorded["artifact"])
            by_product[facts["product"], facts["version"]] = recorded["artifact"]
        for lead in candidates:
            # A banner can be backported, so a match is a lead to check, never confirmed evidence of a flaw.
            artifact = db.record("artifacts", {"pivot": edge, "confidence": "inferred",
                                              "related": by_product[lead["product"], lead["version"]],
                                              "relationship": "known_vulnerable_version", "facts": lead})
            artifacts.append(artifact)
            findings.append(db.finding(artifact, "vulnerable_software"))
        evidence = sorted(sha256 for _, sha256 in observations)
        recorded = observe(db, edge, "ghostrecon-vulns", summary, followup.json_digest([summary, evidence]))
        return {"artifacts": [recorded["artifact"], *artifacts], "findings": list(dict.fromkeys(findings)),
                **{key: summary[key] for key in ("looked_up", "flagged", "skipped", "failed")}}

    return record_case(catalog, slug, named, directory, write)


def run_dns_records(args, catalog, slug, named, directory, scope):
    target = user_seed("domain", args.target)
    if scrub(target) != target or scope.excluded(target):
        raise ValueError("Invalid or excluded collection target")
    # Public-resolver lookups only; the domain's own servers are never contacted, so this runs passively.
    network = Network(scope, "passive", rate_limit(directory))
    facts, sha256, candidates = dns_records.collect(network, target, scope)

    def write(db):
        edge = pivot(db, "domain", target, "dns-records", "passive")
        recorded = observe(db, edge, "dns.google", facts, sha256)
        findings = list(recorded["findings"])
        for candidate in candidates:
            artifact = db.record("artifacts", {"pivot": edge, "confidence": "inferred",
                                              "related": recorded["artifact"], "relationship": "dns_posture_candidate",
                                              "facts": candidate["facts"]})
            findings.append(db.finding(artifact, candidate["category"]))
        return {"artifacts": [recorded["artifact"]], "findings": list(dict.fromkeys(findings)),
                **{key: facts.get(key) for key in ("mx", "spf_addresses", "spf_policy", "dmarc_policy",
                                                   "verification_providers")}}

    return record_case(catalog, slug, named, directory, write)


def run_takeover(args, catalog, slug, named, directory, scope):
    host = endpoint(args.target)
    if scrub(host) != host:
        raise ValueError("Expected a non-credential host")
    if scope.excluded(host):
        raise ValueError("Seed is excluded by investigation scope")
    # Takeover detection is pure DNS-over-HTTPS; it never contacts the host, so it runs passively.
    network = Network(scope, "passive", rate_limit(directory))
    facts, sha256, rows, platform = takeover.assess(network, host)

    def write(db):
        edge = pivot(db, "domain", host, "takeover", "passive")
        recorded = observe(db, edge, platform, facts, sha256, rows)
        findings = list(recorded["findings"])
        if takeover.reportable(facts):
            findings.append(db.finding(recorded["artifact"], "dangling_dns"))
        return {"artifacts": [recorded["artifact"]], "findings": list(dict.fromkeys(findings)),
                "host": host, "classification": facts.get("classification"),
                "service": facts.get("service"), "cname_target": facts.get("cname_target")}

    return record_case(catalog, slug, named, directory, write)


def _exchange_recorder(directory):
    from harness.sweep_store import SweepStore

    def record(**fields):
        store = SweepStore(directory)
        try:
            store.record_exchange(**fields)
        finally:
            store.close()

    return record


def run_verify(args, catalog, slug, named, directory, scope):
    if args.mode != "active":
        raise ValueError("verify contacts the target: pass --mode active")
    host, _, url = followup.parse_url(args.url)
    if scrub(url) != url:
        raise ValueError("Expected a URL without credentials")
    network = Network(scope, "active", rate_limit(directory, jitter=True), on_exchange=_exchange_recorder(directory))
    facts, sha256, rows, platform = followup.verify(network, url)

    def write(db):
        edge = pivot(db, "url", url, "verify", "active")
        recorded = observe(db, edge, platform, facts, sha256, rows)
        findings = [*recorded["findings"], *disclosure_findings(db, facts, recorded["artifact"])]
        return {**recorded, "findings": list(dict.fromkeys(findings)), "facts": facts}

    return record_case(catalog, slug, named, directory, write)


def run_cors(args, catalog, slug, named, directory, scope):
    if args.mode != "active":
        raise ValueError("cors contacts the target: pass --mode active")
    host = endpoint(args.target)
    network = Network(scope, "active", rate_limit(directory, jitter=True), on_exchange=_exchange_recorder(directory))
    facts, sha256, rows, platform = followup.cors_check(network, host)

    def write(db):
        edge = pivot(db, "ip" if batch.is_ip(host) else "domain", host, "cors", "active")
        recorded = observe(db, edge, platform, facts, sha256, rows)
        findings = list(recorded["findings"])
        if facts.get("disclosure"):
            findings.append(db.finding(recorded["artifact"], "exposed_service"))
        return {**recorded, "findings": list(dict.fromkeys(findings)), "facts": facts}

    return record_case(catalog, slug, named, directory, write)


def run_graphql(args, catalog, slug, named, directory, scope):
    if args.mode != "active":
        raise ValueError("graphql contacts the target: pass --mode active")
    host = endpoint(args.target)
    network = Network(scope, "active", rate_limit(directory, jitter=True), on_exchange=_exchange_recorder(directory))
    facts, sha256, rows, platform = followup.graphql_check(network, host)

    def write(db):
        edge = pivot(db, "ip" if batch.is_ip(host) else "domain", host, "graphql", "active")
        recorded = observe(db, edge, platform, facts, sha256, rows)
        findings = list(recorded["findings"])
        if facts.get("disclosure"):
            findings.append(db.finding(recorded["artifact"], "exposed_service"))
        return {**recorded, "findings": list(dict.fromkeys(findings)), "facts": facts}

    return record_case(catalog, slug, named, directory, write)


def run_exposures(args, catalog, slug, named, directory, scope):
    if args.mode != "active":
        raise ValueError("exposures contacts the target: pass --mode active")
    host = endpoint(args.target)
    network = Network(scope, "active", rate_limit(directory, jitter=True), on_exchange=_exchange_recorder(directory))
    found, summary = followup.exposures(network, host)

    def write(db):
        edge = pivot(db, "ip" if batch.is_ip(host) else "domain", host, "exposures", "active")
        artifacts, findings = [], []
        for facts, sha256, rows, platform in found:
            recorded = observe(db, edge, platform, facts, sha256, rows)
            artifacts.append(recorded["artifact"])
            findings.extend(recorded["findings"])
            if followup.reportable(facts) or facts.get("disclosure"):
                findings.append(db.finding(recorded["artifact"], "exposed_service"))
            if facts.get("url_references"):
                urls = [url for url in facts["url_references"] if "[redacted]" not in url]
                findings.extend(record_references(db, edge, urls, recorded["artifact"]))
        evidence = sorted(sha256 for _, sha256, _, _ in found)
        summary_id = observe(db, edge, "ghostrecon-exposures", summary, followup.json_digest([summary, evidence]))
        return {"artifacts": [summary_id["artifact"], *artifacts], "findings": list(dict.fromkeys(findings)),
                "checked": len(summary["checked"]), "exposed": summary["exposed"],
                "debug_pages": summary["debug_pages"],
                "responses": [{key: facts[key] for key in ("path", "http_status", "severity", "signature_matched")}
                              for facts, _, _, _ in found]}

    return record_case(catalog, slug, named, directory, write)


def run_origin(args, catalog, slug, named, directory, scope):
    host = endpoint(args.target)
    if scope.excluded(host):
        raise ValueError("Seed is excluded by investigation scope")
    if args.mode == "active":
        scope.require(host)
    db = Investigation(directory, named=named)
    fingerprints = followup.host_fingerprints(db, host)
    cdn_ips = sweep_engine.cdn_addresses(db)
    passive = Network(scope, "passive", rate_limit(directory))
    notes, addresses = [], []
    if not batch.is_ip(host):
        try:
            _, answers = passive.dns(host, "A")
            addresses = [str(ip(value)) for value in answers]
        except Exception as error:
            notes.append("DNS lookup failed: " + describe_error(error))
    else:
        addresses = [host]
    cdn_fronted = any(followup.in_cdn(value, cdn_ips) for value in addresses)
    inputs = followup.origin_inputs(db, host)
    candidates = followup.local_candidates(db, fingerprints, cdn_ips)
    dns_addresses, mail_hosts = followup.dns_candidates(db, host)
    for value, sources in dns_addresses.items():
        candidates.setdefault(value, set()).update(sources)
    for name in mail_hosts[:3]:
        try:
            _, answers = passive.dns(name, "A")
        except Exception as error:
            notes.append(f"DNS lookup for mail host {name} failed: " + describe_error(error))
            continue
        for value in answers:
            try:
                candidates.setdefault(str(ip(value)), set()).add("dns:mx")
            except ValueError:
                continue
    censys = []
    credentials = infra_history.censys_credentials()
    if credentials:
        for value in sorted(fingerprints["certificate_sha256"] | fingerprints["tls_spki_sha256"])[:2]:
            try:
                facts, sha256, platform = infra_history.cert_pivot(passive, value, credentials)
            except Exception as error:
                notes.append("Censys lookup failed: " + describe_error(error))
                continue
            censys.append((value, facts, sha256, platform))
            for match in facts.get("matches", []):
                candidates.setdefault(match["ip"], set()).add("censys")
    else:
        notes.append("Set CENSYS_API_ID and CENSYS_API_SECRET to search Censys for hosts serving this certificate.")
    if not (fingerprints["certificate_sha256"] or fingerprints["tls_spki_sha256"] or fingerprints["favicon_mmh3"]):
        notes.append(f"No certificate or favicon fingerprint is recorded for {host}; probe it first.")
    usable = {}
    for candidate, sources in candidates.items():
        try:
            address = ip(candidate)
        except ValueError:
            continue
        if (address.is_global and not scope.excluded(str(address)) and not followup.in_cdn(address, cdn_ips)
                and str(address) not in addresses):
            usable[str(address)] = sorted(sources)
    chosen = sorted(usable)[:followup.MAX_CANDIDATES]
    handshakes = []
    if args.mode == "active" and (fingerprints["certificate_sha256"] or fingerprints["tls_spki_sha256"]):
        active = Network(scope, "active", rate_limit(directory, jitter=True), on_exchange=_exchange_recorder(directory))
        for candidate in chosen:
            try:
                facts, sha256 = followup.confirm_origin(active, host, candidate, fingerprints)
                handshakes.append((candidate, facts, sha256, ""))
            except Exception as error:
                handshakes.append((candidate, None, None, describe_error(error)))

    def write(db):
        edge = pivot(db, "ip" if batch.is_ip(host) else "domain", host, "origin", args.mode)
        artifacts, findings, outcome = [], [], {}
        for value, facts, sha256, platform in censys:
            recorded = observe(db, pivot(db, "ioc", value, "cert-pivot", "passive"), platform, facts, sha256)
            artifacts.append(recorded["artifact"])
        for candidate, facts, sha256, error in handshakes:
            if error:
                outcome[candidate] = error[:200]
                continue
            recorded = observe(db, edge, host, facts, sha256)
            artifacts.append(recorded["artifact"])
            match = facts["matches_certificate"] or facts["matches_spki"]
            outcome[candidate] = "serves the target's certificate" if match else "different certificate"
            if match:
                findings.append(db.finding(recorded["artifact"], "exposed_service"))
        summary = {"host": host, "resolved": addresses, "cdn_fronted": cdn_fronted,
                   "fingerprints": {key: len(values) for key, values in fingerprints.items()},
                   "candidates": [{"ip": candidate, "sources": usable[candidate],
                                   "result": outcome.get(candidate, "not contacted (passive mode)"
                                                         if args.mode != "active" else "not contacted")}
                                  for candidate in chosen],
                   "notes": notes, "inputs": inputs}
        summary_id = observe(db, edge, "ghostrecon-origin", summary,
                             followup.json_digest([summary, sorted(sha for _, _, sha, _ in handshakes if sha)]))
        return {"artifacts": [summary_id["artifact"], *artifacts], "findings": list(dict.fromkeys(findings)),
                "summary": summary}

    return record_case(catalog, slug, named, directory, write)


def run_github_pivot(args, catalog, slug, named, directory, scope):
    org = args.org.strip()
    if not sweep_engine.GITHUB_ORG.fullmatch(org) or scrub(org) != org:
        raise ValueError("Expected a GitHub organization handle")
    if org.lower() in VENDOR_ORGS:
        raise ValueError(f"{org} is a common third-party vendor, not the target's organization")
    if not 1 <= args.max_repos <= 20:
        raise ValueError("--max-repos must be between 1 and 20")
    db = Investigation(directory, named=named)
    known = {value.lower() for value in sweep_engine.collect_assets(db, None)["github_org"]}
    labels = {rule.value.removeprefix("*.").split(".")[0].lower() for rule in scope.allow
              if not batch.is_ip(rule.value.split("/")[0])}
    if org.lower() not in known and org.lower() not in labels:
        raise ValueError(f"{org} was not found in this case's confirmed evidence or scope; scan-github it directly "
                         "if it belongs to the target")
    inventory = sub_dispatch(args, slug, named, "scan-github", "--org", org, "--max-repos", str(args.max_repos))
    db = Investigation(directory, named=named)
    repositories = []
    for uid in inventory.get("artifacts", []):
        facts = db.planner["artifacts"].get(uid, {}).get("facts", {})
        if isinstance(facts, dict) and facts.get("inventory") == "repositories":
            repositories += [entry["name"] for entry in facts.get("entries", []) if entry.get("name")]
    root = user_seed("domain", args.root) if args.root else next(
        (rule.value.removeprefix("*.") for rule in scope.allow if not batch.is_ip(rule.value.split("/")[0])), None)
    scans, findings = [], []
    if not kali_runner.locate("trufflehog"):
        scans.append({"skipped": "trufflehog is not installed (sudo apt install trufflehog)"})
    elif not root:
        scans.append({"skipped": "pass --root DOMAIN to attribute repository findings"})
    else:
        for name in repositories[:args.max_repos]:
            url = f"https://github.com/{org}/{name}"
            try:
                result = sub_dispatch(args, slug, named, "collect", "--tool", "trufflehog", "--target", root,
                                      "--repo", url)
                findings += result.get("findings", [])
                scans.append({"repository": name, "findings": len(result.get("findings", []))})
            except Exception as error:
                scans.append({"repository": name, "error": describe_error(error)[:200]})

    def write(db):
        summary = {"org": org, "repositories": repositories[:100], "trufflehog": scans}
        edge = pivot(db, "organization", org, "github-pivot", "passive")
        return {**observe(db, edge, "ghostrecon-github-pivot", summary, followup.json_digest(summary)),
                "repositories": repositories, "trufflehog": scans, "secret_findings": findings}

    return record_case(catalog, slug, named, directory, write)


def record_probe_references(db, edge, facts, observed_id):
    return [*record_references(db, edge, active_probe.exposure_references(facts), observed_id),
            *disclosure_findings(db, facts, observed_id)]


def disclosure_findings(db, facts, observed_id):
    """A disclosure verified in code (debug page, directory listing, served source map) opens a finding on the
    evidence itself, at the severity the collector recorded."""
    return [db.finding(observed_id, "exposed_service")] if facts.get("disclosure") is True else []


def record_references(db, edge, urls, observed_id):
    """One unverified lead per published or archived URL; the sweep checks each with a single verify."""
    findings = []
    for url in urls:
        candidate = db.record("artifacts", {"pivot": edge, "confidence": "inferred",
                                            "related": observed_id, "relationship": "published_endpoint_reference",
                                            "facts": {"url_reference": url}})
        findings.append(db.finding(candidate, "exposed_service"))
    return findings


def run_batch(args, catalog, slug, named, directory, scope_path):
    """Check every unchecked host in one dispatch. Network work happens before the case lock is taken;
    each host's evidence is then recorded as its own artifact, plus one batch summary."""
    tool = BATCH_COMMANDS[args.command]
    expected = "passive" if tool == "dnsx" else "active"
    if args.mode != expected:
        raise ValueError(f"{args.command} requires --mode {expected}")
    if not 1 <= args.max_hosts <= batch.MAX_HOSTS:
        raise ValueError(f"--max-hosts must be between 1 and {batch.MAX_HOSTS}")
    if args.builtin and tool == "probe":
        raise ValueError("probe-all always uses GhostRecon's built-in probe")
    scope = Scope(scope_path)
    root = user_seed("domain", args.root) if args.root else None
    if root and scope.excluded(root):
        raise ValueError("Seed is excluded by investigation scope")
    if root is None and not scope.allow:
        raise ValueError(f"{args.command} needs --root DOMAIN, or authorized scope rules, to know which hosts "
                         "belong to this case")
    hosts, skipped = batch.pending_hosts(Investigation(directory, named=named), scope, tool, root=root,
                                         force=args.force)
    hosts = hosts[:args.max_hosts]
    if not hosts:
        return {"tool": args.command, "checked": 0, "skipped_already_checked": skipped, "artifacts": [],
                "findings": [], "message": f"No unchecked hosts for {tool}; pass --force to re-check."}
    network = Network(scope, expected, rate_limit(directory, jitter=tool != "dnsx"),
                      on_exchange=_exchange_recorder(directory) if expected == "active" else None)
    executable = None if args.builtin or tool == "probe" else kali_runner.locate(tool)
    if tool == "dnsx":
        outcomes, runner = batch.run_dnsx(hosts, scope, network, describe_error, executable)
    elif tool == "httpx":
        outcomes, runner = batch.run_httpx(hosts, scope, network, describe_error, executable)
    else:
        outcomes, runner = batch.run_probe(hosts, scope, network, describe_error)

    with lock(directory):
        db = Investigation(directory, named=named)
        collection = run_delta.Collection(db, cases.stamp())
        db.run_id = collection.id
        artifacts, findings, succeeded, failed, evidence = [], [], [], [], []
        for item in outcomes:
            if item["error"] or not item["observations"]:
                failed.append({"host": item["host"], "reason": (item["error"] or "no evidence")[:200]})
                continue
            edge = pivot(db, "ip" if batch.is_ip(item["host"]) else "domain", item["host"], item["source"],
                         item["mode"])
            for facts, sha256, rows, platform in item["observations"]:
                recorded = observe(db, edge, platform, facts, sha256, rows)
                artifacts.append(recorded["artifact"])
                findings.extend(recorded["findings"])
                evidence.append(sha256)
                if item["source"] == "probe":
                    findings.extend(record_probe_references(db, edge, facts, recorded["artifact"]))
            succeeded.append(item["host"])
        checked = [item["host"] for item in outcomes]
        summary_facts = {"tool": tool, "runner": runner, "checked": checked, "succeeded": succeeded,
                         "failed": failed, "skipped_already_checked": skipped}
        summary_sha = digest(json.dumps([summary_facts, sorted(evidence)], sort_keys=True).encode("utf-8"))
        edge = pivot(db, "domain" if root else "case", root or (slug if named else "legacy"), f"batch-{tool}",
                     expected)
        summary = observe(db, edge, "ghostrecon-batch", summary_facts, summary_sha)["artifact"]
        collection.finish(db, cases.stamp(), overlaps.for_case(catalog, slug) if named else [])
        db.save()
        if named:
            catalog.touch(slug)
    if named:
        with lock(catalog.state):
            overlaps.refresh(catalog)
    return {"tool": args.command, "runner": runner, "summary": summary, "artifacts": [summary, *artifacts],
            "findings": list(dict.fromkeys(findings)), "checked": len(checked), "succeeded": len(succeeded),
            "failed": failed, "skipped_already_checked": skipped}


def probe_host(args, db, directory):
    if args.mode != "active":
        raise ValueError("Probe requires explicit active mode")
    host = endpoint(args.target)
    if scrub(host) != host:
        raise ValueError("Expected a non-credential host")
    scope = Scope(args.scope or directory / "scope.json")
    scope.require(host)
    try:
        ip(host)
    except ValueError:
        kind = "domain"
    else:
        kind = "ip"
    edge = pivot(db, kind, host, "probe", "active")
    network = Network(scope, args.mode, rate_limit(directory, jitter=True),
                      on_exchange=_exchange_recorder(directory) if args.mode == "active" else None)
    result = {"artifacts": [], "findings": []}
    for facts, sha256, rows, platform in active_probe.collect(network, host):
        recorded = observe(db, edge, platform, facts, sha256, rows)
        observed_id = recorded["artifact"]
        result["artifacts"].append(observed_id)
        result["findings"].extend(recorded["findings"])
        result["findings"].extend(record_probe_references(db, edge, facts, observed_id))
    db.save()
    return result


def github_inventory(args, db, directory):
    account = args.org or args.user
    if scrub(account) != account:
        raise ValueError("Expected a non-credential account handle")
    scope = Scope(args.scope or directory / "scope.json")
    network = Network(scope, "passive", rate_limit(directory))
    edge = pivot(db, "organization" if args.org else "github_user", account, "github-inventory", "passive")
    records = [observe(db, edge, platform, facts, sha256)["artifact"]
               for facts, sha256, _, platform in github_remote.collect(
                   network, account, bool(args.org), args.include_forks, args.max_repos)]
    db.save()
    return {"artifacts": records}


# Tools with a GhostRecon-native equivalent, used when the binary is missing or --builtin is passed.
BUILTIN = {"subfinder": "crt.sh certificate transparency", "gau": "Wayback archive index",
           "dnsx": "DNS-over-HTTPS resolver", "httpx": "HTTPS probe"}
TOOL_OPTIONS = {"ports": "nmap", "sources": "harvester", "keyword": "cloud_enum", "repo": "trufflehog"}
PROVIDER_TOOLS = {"tenant", "pdns", "cert-pivot"}


def check_tool_options(args):
    for option, tool in TOOL_OPTIONS.items():
        if getattr(args, option) is not None and args.tool != tool:
            raise ValueError(f"--{option} applies only to {tool}")
    if args.stdin and (args.builtin or args.timeout is not None):
        raise ValueError("--builtin and --timeout apply to tool runs, not --stdin imports")
    if args.builtin and args.tool not in BUILTIN:
        raise ValueError(f"{args.tool} has no built-in collector; it runs the installed tool or imports --stdin")


def adapter_target(args, scope):
    """Validate mode, target and scope before any network, file or subprocess I/O."""
    expected = "active" if args.tool in kali_wrappers.ACTIVE_TOOLS else "passive"
    if args.mode != expected:
        raise ValueError(f"{args.tool} requires --mode {expected}")
    kind = "ip" if args.tool == "nmap" else "domain"
    try:
        value = endpoint(args.target) if args.tool == "httpx" else seed(kind, args.target)
    except ValueError:
        need = "an IP address (resolve hostnames with dnsx first)" if kind == "ip" else "a domain name"
        raise ValueError(f"{args.tool} needs {need}; {args.target[:80]!r} was rejected") from None
    if args.tool == "httpx":
        try:
            ip(value)
        except ValueError:
            pass
        else:
            kind = "ip"
    if scrub(value) != value or scope.excluded(value):
        raise ValueError("Invalid or excluded collection target")
    if expected == "active":
        from harness.recon import require_vpn_connected

        require_vpn_connected()
        scope.require(value)
        if args.tool == "nmap":
            kali_wrappers.public_address(scope, value, ip(value))
    return expected, kind, value


def prepare_tool_run(args, scope_path, directory):
    """Run the installed tool before the case lock is taken, so a long scan never blocks the case."""
    check_tool_options(args)
    if args.tool in PROVIDER_TOOLS or args.stdin or args.builtin:
        return None
    scope = Scope(scope_path)
    expected, _, value = adapter_target(args, scope)
    executable = kali_runner.locate(args.tool)
    if not executable:
        if args.tool in BUILTIN:
            return {"fallback": f"{args.tool} is not installed, so GhostRecon used its built-in {BUILTIN[args.tool]} "
                                f"collector. {kali_runner.install_hint(args.tool)}, or pass --builtin to skip this check."}
        raise ValueError(kali_runner.missing(args.tool))
    if args.tool == "httpx":
        # Anti-SSRF before httpx connects: every CNAME hop must be in scope and the address must be public.
        address = Network(scope, expected, rate_limit(directory)).address(value)
        if not address.is_global:
            raise ValueError("httpx requires a public destination IP")
    raw, meta = kali_runner.run(args.tool, value, executable=executable, timeout=args.timeout, ports=args.ports,
                                sources=args.sources, keyword=args.keyword, repo=args.repo)
    return {"raw": raw, "meta": meta}


def record_tool_evidence(db, tool, edge, facts, sha256, rows, platform):
    flagged_ports = False
    if tool == "nmap" and isinstance(facts, dict):
        cdn_ips = sweep_engine.cdn_addresses(db)
        target_ip = facts.get("address") or facts.get("ip") or ""
        if not (target_ip and followup.in_cdn(target_ip, cdn_ips)):
            flagged_ports = web_posture.flag_risky_ports(facts)
    result = observe(db, edge, platform, facts, sha256, rows)
    if flagged_ports:
        result["findings"] = list(dict.fromkeys([*result["findings"], db.finding(result["artifact"], "exposed_service")]))
    if tool == "cloud_enum":
        for asset in facts["cloud_assets"]:
            if asset["access"] == "open" and asset["service"] != "azure_webapp":
                candidate = db.record("artifacts", {"pivot": edge, "confidence": "inferred",
                                                    "related": result["artifact"],
                                                    "relationship": "reported_open_storage",
                                                    "facts": asset})
                result["findings"].append(db.finding(candidate, "exposed_storage"))
    return result


def collect_adapter(args, db, directory):
    check_tool_options(args)
    if args.tool in {"pdns", "cert-pivot"}:
        if args.mode != "passive":
            raise ValueError(f"{args.tool} requires --mode passive")
        return collect_infra_history(args, db, directory)
    scope = Scope(args.scope or directory / "scope.json")
    expected, kind, value = adapter_target(args, scope)
    if args.tool == "tenant":
        return collect_tenant(args, db, directory, scope, value)

    run = getattr(args, "tool_run", None) or {}
    network = Network(scope, expected, rate_limit(directory, jitter=True)) if args.tool == "httpx" else None
    if "raw" in run:
        facts, sha256, rows, platform = kali_wrappers.import_evidence(
            args.tool, scope, value, run["raw"], network=network)
        edge = pivot(db, kind, value, "run-" + args.tool, expected)
        result = record_tool_evidence(db, args.tool, edge, facts, sha256, rows, platform)
        result.update(tool=run["meta"], facts=facts)
    elif args.stdin:
        facts, sha256, rows, platform = kali_wrappers.import_evidence(
            args.tool, scope, value, read_stdin(), network=network)
        edge = pivot(db, kind, value, "import-" + args.tool, expected)
        result = record_tool_evidence(db, args.tool, edge, facts, sha256, rows, platform)
    elif args.tool in {"subfinder", "gau"}:
        source = {"subfinder": "ct", "gau": "archive"}[args.tool]
        settings = argparse.Namespace(mode=expected, source=source, kind=kind, record=None)
        result = collect(settings, db, directory, scope, value)
    elif args.tool == "dnsx":
        network = Network(scope, expected, rate_limit(directory, jitter=True))
        facts, sha256, rows, platform = kali_wrappers.dns_observation(network, value)
        edge = pivot(db, kind, value, "dns", expected)
        result = observe(db, edge, platform, facts, sha256, rows)
    elif args.tool == "httpx":
        result = probe_host(args, db, directory)
    else:
        raise ValueError(kali_runner.missing(args.tool))
    db.save()
    if "fallback" in run:
        result["note"] = run["fallback"]
    return result


def scope_rule(value):
    value = value.strip()
    try:
        if "/" in value:
            rule = cidr(value)
        elif value.startswith("*."):
            rule = "*." + domain(value[2:])
        else:
            rule = endpoint(value)
        Rule(rule)
    except ValueError as error:
        raise ValueError(f"Invalid scope rule {value[:80]!r}: use a domain, *.domain, IP address or CIDR "
                         f"({error})") from None
    return rule


def edit_scope(args, path):
    if args.scope_command == "show":
        if not path.is_file():
            raise ValueError(f"No scope file at {path}")
        Scope(path)
        return {"scope_file": str(path), **cases.read(path)}
    if path.is_file():
        Scope(path)
    data = cases.read(path, {"investigation": "local investigation", "allow": [], "exclude": []})
    key = "exclude" if args.exclude else "allow"
    rules = list(dict.fromkeys(scope_rule(rule) for rule in args.rules))
    if args.scope_command == "add":
        changed = [rule for rule in rules if rule not in data[key]]
        data[key] = data[key] + changed
    else:
        changed = [rule for rule in rules if rule in data[key]]
        if not changed:
            raise ValueError(f"None of those rules are in the {key} list: {', '.join(data[key]) or 'empty'}")
        data[key] = [rule for rule in data[key] if rule not in rules]
    save(path, data)
    Scope(path)
    return {"scope_file": str(path), **data, ("added" if args.scope_command == "add" else "removed"): changed}


def collect_infra_history(args, db, directory):
    if args.stdin:
        raise ValueError("This collector uses a fixed provider endpoint")
    if args.tool == "cert-pivot":
        credentials = infra_history.censys_credentials()
        if not credentials:
            return {"status": "skipped", "message": "Set CENSYS_API_ID and CENSYS_API_SECRET to enable Censys Search."}
        kind, value = "ioc", infra_history.fingerprint(args.target)
    else:
        kind, value = "domain", seed("domain", args.target)
    scope = Scope(args.scope or directory / "scope.json")
    if scrub(value) != value or scope.excluded(value):
        raise ValueError("Invalid or excluded collection target")
    network = Network(scope, "passive", rate_limit(directory))
    if args.tool == "pdns":
        facts, sha256, platform = infra_history.pdns(network, value)
    else:
        facts, sha256, platform = infra_history.cert_pivot(network, value, credentials)
    edge = pivot(db, kind, value, args.tool, "passive")
    result = observe(db, edge, platform, facts, sha256)
    db.save()
    return result


def collect_tenant(args, db, directory, scope, value):
    edge = pivot(db, "domain", value, "tenant", "passive")
    if not args.stdin:
        network = Network(scope, "passive", rate_limit(directory))
        facts, sha256, rows, platform = tenant_passive.provider(network, value)
        result = observe(db, edge, platform, facts, sha256, rows)
    else:
        facts, sha256, candidates = tenant_passive.posture(read_stdin(), value, scope)
        result = observe(db, edge, "passive-dns-import", facts, sha256)
        for candidate in candidates:
            artifact = db.record("artifacts", {"pivot": edge, "confidence": "inferred",
                                              "related": result["artifact"], "relationship": "dns_posture_candidate",
                                              "facts": candidate["facts"]})
            result["findings"].append(db.finding(artifact, candidate["category"]))
        result["findings"] = list(dict.fromkeys(result["findings"]))
    db.save()
    return result


def read_local(path, limit=MAX_BYTES):
    if not path.is_file():
        raise ValueError("Expected a regular local evidence file")
    with path.open("rb") as handle:
        raw = handle.read(limit + 1)
    if not raw or len(raw) > limit:
        raise ValueError("Local evidence file is empty or exceeds the size limit")
    return raw


def hash_artifact(args, db):
    raw = read_local(args.favicon or args.cert)
    sha256 = digest(raw)
    facts = ({"favicon_mmh3": pivots.mmh3_favicon_hash(raw)}
             if args.favicon else pivots.certificate_pivots(raw))
    edge = pivot(db, "artifact_file", sha256, "hash-artifact", "passive")
    result = observe(db, edge, "local-file", facts, sha256)
    db.save()
    return {**result, **facts, "sha256_of_evidence": sha256}


def import_stix(args, db):
    raw = read_local(args.path, 4 * MAX_BYTES)
    sha256 = digest(raw)
    observables, links = stix.parse(raw)
    ids = {}
    for kind, value in observables:
        edge = pivot(db, kind, value, "import-stix", "passive")
        ids[kind, value] = observe(db, edge, "stix-2.1", {"indicators": [{"kind": kind, "value": value}]},
                                   sha256)["artifact"]
    inferred = []
    for (kind, value), target in links:
        edge = pivot(db, kind, value, "inferred", "passive")
        inferred.append(db.record("artifacts", {"pivot": edge, "confidence": "inferred",
                                               "relationship": "stix_related_to", "related": ids[target]}))
    db.save()
    return {"artifacts": list(ids.values()), "inferred": inferred, "sha256_of_evidence": sha256}


def execute(args, db, directory):
    if args.command == "status":
        return db.snapshot()
    if args.command == "run":
        return run(args, db, directory)
    if args.command == "collect":
        return collect_adapter(args, db, directory)
    if args.command == "probe":
        return probe_host(args, db, directory)
    if args.command == "scan-github":
        return github_inventory(args, db, directory)
    if args.command == "hash-artifact":
        return hash_artifact(args, db)
    if args.command == "import-stix":
        return import_stix(args, db)
    if args.command == "export-iocs":
        if args.format == "stix":
            return stix.bundle(db)
        rows = ioc_export.build(db)
        return ioc_export.encode_csv(rows) if args.format == "csv" else rows
    if args.command == "report":
        return brief.render(db.snapshot(), Scope(args.scope or directory / "scope.json"))
    if args.command == "scan-repo":
        label, platform, sha256, rows = github_leaks.scan(args.target, args.checkout)
        edge = pivot(db, "repository", label, "secrets", "passive")
        result = observe(db, edge, platform, {"source_record_count": len(rows)}, sha256, rows)
        db.save()
        return result
    if args.command == "plan":
        return {
            "instructions": (ROOT / "prompts" / "planner_system.md").read_text(encoding="utf-8"),
            "collectors": {"passive": sorted(PASSIVE_KINDS), "active": sorted(ACTIVE), "offline": sorted(FEEDS)},
            "state": db.snapshot(),
        }
    if args.command == "triage":
        db.triage(args.finding, args.status, args.escalate)
        return db.findings["findings"][args.finding]

    if args.command == "finding":
        if args.artifact not in db.planner["artifacts"]:
            raise ValueError("Unknown artifact")
        finding = db.finding(args.artifact, args.category)
        db.save()
        return {"finding": finding}

    value = user_seed(args.kind, args.seed)
    if args.command == "infer":
        if args.related not in db.planner["artifacts"]:
            raise ValueError("Unknown related artifact")
        edge = pivot(db, args.kind, scrub(value), "inferred", "passive")
        artifact = db.record("artifacts", {"pivot": edge, "confidence": "inferred", "related": args.related})
        result = {"artifact": artifact, "findings": [db.finding(artifact, args.category)]}
    else:
        result = ingest(args, db, value)
    db.save()
    return result


def is_collection(args):
    if args.command == "run":
        return not args.dry_run and bool(args.source or args.task)
    return args.command in {"collect", "probe", "scan-repo", "scan-github", "ingest-secrets",
                            "ingest-intel", "hash-artifact", "import-stix"}


def run_probe_unlocked(args, catalog, slug, named, directory, scope_path):
    """Run active probe network I/O outside the case lock, persisting observations under record_case()."""
    if args.mode != "active":
        raise ValueError("Probe requires explicit active mode")
    host = endpoint(args.target)
    if scrub(host) != host:
        raise ValueError("Expected a non-credential host")
    scope = Scope(scope_path)
    scope.require(host)
    try:
        ip(host)
    except ValueError:
        kind = "domain"
    else:
        kind = "ip"
    network = Network(scope, args.mode, rate_limit(directory, jitter=True),
                      on_exchange=_exchange_recorder(directory))
    observations = list(active_probe.collect(network, host))

    def write(db):
        edge = pivot(db, kind, host, "probe", "active")
        result = {"artifacts": [], "findings": []}
        for facts, sha256, rows, platform in observations:
            recorded = observe(db, edge, platform, facts, sha256, rows)
            observed_id = recorded["artifact"]
            result["artifacts"].append(observed_id)
            result["findings"].extend(recorded["findings"])
            result["findings"].extend(record_probe_references(db, edge, facts, observed_id))
        return result

    return record_case(catalog, slug, named, directory, write)


def run_scan_github_unlocked(args, catalog, slug, named, directory, scope_path):
    """Run GitHub inventory network I/O outside the case lock, persisting under record_case()."""
    account = args.org or args.user
    if scrub(account) != account:
        raise ValueError("Expected a non-credential account handle")
    scope = Scope(scope_path)
    network = Network(scope, "passive", rate_limit(directory))
    observations = list(github_remote.collect(
        network, account, bool(args.org), args.include_forks, args.max_repos))

    def write(db):
        edge = pivot(db, "organization" if args.org else "github_user", account, "github-inventory", "passive")
        records = [observe(db, edge, platform, facts, sha256)["artifact"]
                   for facts, sha256, _, platform in observations]
        return {"artifacts": records}

    return record_case(catalog, slug, named, directory, write)


def run_collection_unlocked(args, catalog, slug, named, directory, scope_path):
    """Run collection-only `run --source ...` network I/O outside the case lock."""
    if bool(args.kind) != bool(args.seed) or (args.source and not args.seed):
        raise ValueError("Supply a seed and its type together")
    if args.record and args.source != "dns":
        raise ValueError("Record type applies only to DNS")
    value = user_seed(args.kind, args.seed)
    scope = Scope(scope_path)
    validate_collection(scope, args.mode, args.source, args.kind, value)
    network = Network(scope, args.mode, rate_limit(directory))
    if args.source == "ioc-enrich":
        snapshot = Investigation(directory, named=named)
        address = ioc_enrich.observed_ip(snapshot.planner, value) if args.kind == "domain" else value
        records = list(ioc_enrich.collect(network, value, address))

        def write(db):
            edge = pivot(db, args.kind, value, args.source, args.mode)
            cdn_ips = sweep_engine.cdn_addresses(db)
            results = []
            for facts, sha256, rows, platform in records:
                flagged_ports = (isinstance(facts, dict) and not followup.in_cdn(address, cdn_ips)
                                 and web_posture.flag_risky_ports(facts))
                row = observe(db, edge, platform, facts, sha256, rows)
                if flagged_ports:
                    row["findings"] = list(dict.fromkeys([*row["findings"], db.finding(row["artifact"], "exposed_service")]))
                results.append(row)
            return {"artifacts": [row["artifact"] for row in results],
                    "findings": [finding for row in results for finding in row["findings"]]}

        return record_case(catalog, slug, named, directory, write)

    action = network.active if args.mode == "active" else network.passive
    options = (args.record or "A",) if args.mode == "active" or args.source == "dns" else ()
    facts, sha256, rows, platform = action(args.source, args.kind, value, *options)
    facts = clean_facts(facts)

    def write(db):
        edge = pivot(db, args.kind, scrub(value), args.source, args.mode)
        result = observe(db, edge, scrub(platform), facts, sha256, rows)
        if args.source == "archive" and isinstance(facts, dict):
            urls = [url for url in facts.get("url_references", []) if "[redacted]" not in url]
            result["findings"] = list(dict.fromkeys(
                result["findings"] + record_references(db, edge, urls, result["artifact"])))
        return result

    return record_case(catalog, slug, named, directory, write)


def run_builtin_collect_unlocked(args, catalog, slug, named, directory, scope_path):
    """Run built-in `collect` (subfinder/gau/dnsx/httpx) network I/O outside the case lock."""
    check_tool_options(args)
    scope = Scope(scope_path)
    expected, kind, value = adapter_target(args, scope)
    run_meta = getattr(args, "tool_run", None) or {}
    if args.tool in {"subfinder", "gau"}:
        source = {"subfinder": "ct", "gau": "archive"}[args.tool]
        settings = argparse.Namespace(mode=expected, source=source, kind=kind, seed=value, record=None)
        result = run_collection_unlocked(settings, catalog, slug, named, directory, scope_path)
    elif args.tool == "dnsx":
        network = Network(scope, expected, rate_limit(directory, jitter=True))
        facts, sha256, rows, platform = kali_wrappers.dns_observation(network, value)

        def write(db):
            edge = pivot(db, kind, value, "dns", expected)
            return observe(db, edge, platform, facts, sha256, rows)

        result = record_case(catalog, slug, named, directory, write)
    else:  # httpx builtin delegates to probe
        result = run_probe_unlocked(args, catalog, slug, named, directory, scope_path)
    if "fallback" in run_meta:
        result["note"] = run_meta["fallback"]
    return result


def run_audit_command(args, directory, named, scope_path):
    from harness.sweep_store import SweepStore

    scope = Scope(scope_path)
    db = Investigation(directory, named=named)
    root_domain = user_seed("domain", args.root) if args.root else None
    store = SweepStore(directory)
    try:
        if args.llm:
            return audit.llm_audit(
                db, scope, store,
                engine=args.engine, describe=describe_error,
                root_domain=root_domain, model=(args.model or "").strip() or None,
            )
        report = audit.coverage_audit(db, scope, store, root_domain=root_domain)
        store.save_audit(None, report["completeness_pct"], report)
        return report
    finally:
        store.close()


def dispatch(args):
    base = args.state_dir.resolve()
    default_cases = ROOT / "cases" if base == ROOT / "state" else base / "cases"
    catalog = cases.Catalog(base, (args.cases_dir or default_cases).resolve())
    if args.command == "case":
        with lock(base):
            if args.case_command == "create":
                return catalog.create(args.slug, args.case_type, args.title, args.description, args.tag)
            if args.case_command == "use":
                return catalog.use(args.slug)
            return catalog.list()
    if args.command in {"case-index", "overlaps"}:
        with lock(base):
            if args.command == "case-index":
                return overlaps.build_index(catalog)
            slug = args.case_slug or catalog.active()
            if slug and slug != "legacy":
                catalog.directory(slug)
            return [row for row in overlaps.refresh(catalog) if not slug or slug in {row["left_case"], row["right_case"]}]

    slug = args.case_slug or catalog.active()
    named = bool(slug and slug != "legacy")
    if named and args.scope:
        raise ValueError("Named cases use their own scope file")
    directory = catalog.directory(slug) if named else base
    scope_path = directory / "scope.json" if named else args.scope or directory / "scope.json"
    if not named and not args.scope and not scope_path.exists():
        # The scope names real targets, so it is never shipped with the code: start with one that allows nothing.
        with lock(directory):
            if not scope_path.exists():
                save(scope_path, {"investigation": "local investigation", "allow": [], "exclude": []})
    if args.command == "scope":
        with lock(directory):
            return edit_scope(args, scope_path)
    if args.command == "auto":
        return start_sweep(args, catalog, slug, named, directory, scope_path)
    if args.command == "audit":
        return run_audit_command(args, directory, named, scope_path)
    if args.command == "watch":
        if args.stop:
            return watch.request_stop(directory)
        with sweep_engine.exclusive(directory / "watch.lock", "watcher"):
            return run_watch_command(args, catalog, slug, named, directory, scope_path)
    if args.command in BATCH_COMMANDS:
        return run_batch(args, catalog, slug, named, directory, scope_path)
    if args.command in FOLLOWUP_COMMANDS:
        return run_followup(args, catalog, slug, named, directory, scope_path)
    if args.command == "probe":
        return run_probe_unlocked(args, catalog, slug, named, directory, scope_path)
    if args.command == "scan-github":
        return run_scan_github_unlocked(args, catalog, slug, named, directory, scope_path)
    if args.command == "run":
        planning = args.dry_run or args.preset or args.engine or not (args.source or args.task)
        if args.source and not planning and not args.task:
            return run_collection_unlocked(args, catalog, slug, named, directory, scope_path)
    if args.command == "ask":
        return sweep_engine.ask(directory, args.question, engine=args.engine, describe=describe_error,
                                invocation_id=args.invocation, model=(args.model or "").strip() or None)
    if args.command == "review":
        return sweep_engine.review_confirmed(directory, named=named, engine=args.engine, describe=describe_error)
    if args.command == "collect":
        args.tool_run = prepare_tool_run(args, scope_path, directory)
        run_meta = args.tool_run or {}
        if not args.stdin and "raw" not in run_meta and args.tool in BUILTIN:
            return run_builtin_collect_unlocked(args, catalog, slug, named, directory, scope_path)
    if args.command in READ_ONLY:
        # State files are replaced atomically, so reads never wait behind a running collector.
        return execute_read(args, Investigation(directory, named=named), catalog, slug, named, directory)
    with lock(directory):
        db = Investigation(directory, named=named)
        if args.command == "layout":
            layout = catalog.layout(directory, json.loads(read_stdin()))
            if named:
                catalog.touch(slug)
            return layout
        collection = run_delta.Collection(db, cases.stamp()) if is_collection(args) else None
        if collection:
            db.run_id = collection.id
        result = execute(args, db, directory)
        if collection and db.changed:
            collection.finish(db, cases.stamp(), overlaps.for_case(catalog, slug) if named else [])
            db.save()
        if named and db.changed:
            catalog.touch(slug)
    if named and db.changed:
        with lock(base):
            overlaps.refresh(catalog)
    return result


READ_ONLY = {"status", "workspace", "diff", "export-iocs", "report", "plan", "reveal", "finding-report", "exchanges",
             "correlate"}


def execute_read(args, db, catalog, slug, named, directory):
    if args.command == "correlate":
        return correlate.correlate(db)
    if args.command == "diff":
        return run_delta.describe(db, overlaps.for_case(catalog, slug) if named else [])
    if args.command == "finding-report":
        if not re.fullmatch(r"[a-f0-9]{64}", args.finding or ""):
            raise ValueError("Expected a 64-character finding ID")
        from harness.sweep_store import SweepStore

        store = SweepStore(directory)
        try:
            ex = store.exchanges(limit=200)
        finally:
            store.close()
        return {"finding": args.finding, "markdown": brief.finding_report(
            db, args.finding, case_name=slug if named else "legacy", exchanges=ex)}
    if args.command == "exchanges":
        from harness.sweep_store import SweepStore

        store = SweepStore(directory)
        try:
            return {"exchanges": store.exchanges(limit=args.limit)}
        finally:
            store.close()
    if args.command == "reveal":
        if not re.fullmatch(r"[a-f0-9]{64}", args.value_hash or ""):
            raise ValueError("Expected a 64-character secret_value_hash")
        record = vault.get(directory, args.value_hash)
        if not record:
            raise ValueError("No retained value for that credential (it predates retention, or was never stored)")
        return {"value": record.get("value", ""), "context": record.get("context", ""),
                "secret_type": record.get("secret_type", ""), "source_platform": record.get("source_platform", "")}
    if args.command == "workspace":
        return {**db.snapshot(), "case_slug": slug if named else "legacy",
                "layout": cases.read(directory / "layout.json", {})}
    return execute(args, db, directory)


def start_sweep(args, catalog, slug, named, directory, scope_path):
    if args.stop:
        return sweep_engine.request_stop(directory)
    if args.run_id is not None and not args.resume:
        raise ValueError("--run-id requires --resume")
    resume_run_id = None
    parent_cfg = {}
    parent = None
    if args.resume:
        from harness.sweep_store import SweepStore

        store = SweepStore(directory)
        try:
            store.reconcile_interrupted(current_pid=os.getpid())
            parent = store.run(args.run_id) if args.run_id is not None else store.latest_run()
        finally:
            store.close()
        if not parent:
            raise ValueError(f"No previous sweep run found to resume"
                             + (f" (run_id={args.run_id})" if args.run_id is not None else ""))
        resume_run_id = parent["id"]
        try:
            parsed_cfg = json.loads(parent.get("config_json") or "{}")
            if isinstance(parsed_cfg, dict):
                parent_cfg = parsed_cfg
        except (TypeError, ValueError, json.JSONDecodeError):
            parent_cfg = {}

    seed_kind = args.kind if args.seed else (parent["seed_kind"] if parent else args.kind)
    raw_seed = args.seed or (parent["seed_value"] if parent else "")
    if not raw_seed:
        raise ValueError("auto needs --seed with the root asset to map, for example --seed example.org")
    if seed_kind == "github_org":
        if not sweep_engine.GITHUB_ORG.fullmatch(raw_seed):
            raise ValueError(f"Enter a valid seed for type github_org: {raw_seed[:80]!r} was rejected")
        value = raw_seed
    else:
        value = user_seed(seed_kind, raw_seed)
    scope = Scope(scope_path)
    if seed_kind in {"domain", "ip"} and scope.excluded(value):
        raise ValueError("Seed is excluded by investigation scope")

    def execute_tool(arguments):
        return sub_dispatch(args, slug, named, *arguments)

    echo = None if args.quiet else (lambda line: print(line, file=sys.stderr, flush=True))
    cli_tools = tuple(item.strip() for item in (args.tools or "").split(",") if item.strip())
    selected_tools = cli_tools or (tuple(parent_cfg.get("tools") or ()) if args.resume else ())
    mode = args.mode or (parent_cfg.get("mode") or parent.get("mode") if parent else None) or "passive"
    max_rounds = (args.max_rounds if args.max_rounds is not None
                  else int(parent_cfg.get("max_rounds") or (parent.get("max_rounds") if parent else 0)
                           or sweep_engine.DEFAULT_ROUNDS))
    max_tool_calls = (args.max_tool_calls if args.max_tool_calls is not None
                      else int(parent_cfg.get("max_tool_calls") or (parent.get("max_tool_calls") if parent else 0)
                               or sweep_engine.DEFAULT_TOOL_CALLS))
    engine = args.engine or (parent.get("engine") if parent else None) or reasoning.default_engine()
    model = (args.model or "").strip() or (str(parent_cfg.get("model") or "") if args.resume else "")
    goal = args.goal or (str(parent.get("goal") or "") if parent else "")
    analyze = False if args.no_analyze else (bool(parent_cfg.get("analyze", True)) if args.resume else True)
    config = sweep_engine.SweepConfig(
        directory=directory, named=named, scope=scope, seed_kind=seed_kind, seed_value=value, mode=mode,
        goal=goal, engine=engine, model=model, tools=selected_tools,
        max_rounds=max_rounds, max_tool_calls=max_tool_calls,
        analyze=analyze, echo=echo, resume_run_id=resume_run_id)
    return sweep_engine.run_sweep(config, execute=execute_tool, describe=describe_error)


SCOPE_HINT = (". Authorize the target with: ghostrecon.py scope add HOST_OR_CIDR "
              "(add --case SLUG for a named case; *.example.org covers subdomains).")
ALIAS_HINT = (". Requests would reach that service's servers, not the target's. Add the alias target with "
              "ghostrecon.py scope add only if your authorization covers that service.")


def describe_error(error):
    """One actionable line per failure. Credentials are scrubbed and evidence bodies never appear."""
    if isinstance(error, ssl.SSLCertVerificationError):
        reason = f"TLS certificate verification failed: {error.verify_message}"
    elif isinstance(error, (TimeoutError, socket.timeout)):
        reason = "Network timeout: the provider or target did not answer in time. Retry later."
    elif isinstance(error, socket.gaierror):
        reason = "DNS lookup for the provider failed. Check the VM's network connection and resolver."
    elif isinstance(error, ConnectionError):
        reason = f"Connection failed ({type(error).__name__}). Check network access and retry."
    elif isinstance(error, ssl.SSLError):
        reason = f"TLS error: {error.reason or error}"
    elif isinstance(error, json.JSONDecodeError):
        # The message names the position only; the decoded document stays out of the output.
        reason = f"Invalid JSON input or provider response ({error.msg}, line {error.lineno} column {error.colno})"
    elif isinstance(error, KeyError):
        reason = f"Unexpected data format: missing field {str(error.args[0])[:60]!r}"
    elif isinstance(error, FileNotFoundError):
        reason = f"File not found: {error.filename}"
    elif isinstance(error, subprocess.TimeoutExpired):
        reason = f"External command timed out after {error.timeout:g}s"
    elif isinstance(error, http.client.HTTPException):
        reason = f"Malformed HTTP response ({type(error).__name__}). Retry later."
    else:
        reason = str(error) or type(error).__name__
        if "is an alias for" in reason:
            reason = reason.rstrip(".") + ALIAS_HINT
        elif "outside investigation scope" in reason:
            reason = reason.rstrip(".") + SCOPE_HINT
    return " ".join(scrub(reason).split())[:400]


def main(argv=None):
    args = register_parser().parse_args(argv)
    if getattr(args, "allow_loopback", False):
        os.environ["GHOSTRECON_ALLOW_LOOPBACK"] = "1"
    if args.command == "kali-check":
        print(json.dumps(kali_wrappers.availability()))
        return 0
    if args.command == "capabilities":
        from harness import sweep_tools

        print(json.dumps({**reasoning.engine_capabilities(), **sweep_tools.catalog()}, ensure_ascii=True))
        return 0
    try:
        if args.command == "configure":
            from harness import sweep_tools

            patch = json.loads(sys.stdin.read(64 * 1024) or "{}")
            reasoning.save_settings(patch)
            print(json.dumps({**reasoning.engine_capabilities(), **sweep_tools.catalog()}, ensure_ascii=True))
            return 0
        if args.command == "test-engine":
            print(json.dumps(reasoning.test_engine(args.engine, model=(args.model or "").strip() or None),
                             ensure_ascii=True))
            return 0
        result = dispatch(args)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError,
            RecursionError, http.client.HTTPException, subprocess.SubprocessError) as error:
        if os.environ.get("GHOSTRECON_DEBUG") == "1":
            traceback.print_exc()
        # The dashboard bridge relays the line that starts with this prefix.
        print("GhostRecon: " + describe_error(error), file=sys.stderr)
        return 1
    if isinstance(result, str):
        sys.stdout.buffer.write((result + "\n").encode("utf-8"))
    else:
        print(json.dumps(result, ensure_ascii=True))
    if args.command == "auto" and isinstance(result, dict) and result.get("state") == "failed":
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
