
"""GhostRecon terminal interface and fixed dashboard bridge."""

import argparse
import http.client
import json
import re
import sys
import time
from pathlib import Path

from harness.recon import ACTIVE, DNS_TYPES, MAX_BYTES, PASSIVE, Network, clean_facts
from harness.scope import Scope, seed
from harness.secrets import credential_rows, digest, project_credentials, scrub
from harness.state import STATES, Investigation, lock

ROOT = Path(__file__).resolve().parent
KINDS = ("domain", "organization", "asn", "ip", "email", "ioc")
CATEGORIES = ("leaked_credential", "exposed_service", "dangling_dns", "shadow_it", "infrastructure_link")
FEEDS = ("passive_dns", "breach", "infrastructure", "organization")
PLATFORMS = ("github", "gitlab", "gist", "local", "licensed_feed")
QUESTIONS = {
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
}


def register_parser():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--state-dir", type=Path, default=ROOT / "state")
    parser.add_argument("--scope", type=Path)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("run", "ingest-secrets", "ingest-intel", "infer"):
        command = commands.add_parser(name, allow_abbrev=False)
        command.add_argument("--kind", required=True, choices=KINDS)
        command.add_argument("--seed", required=True)
        if name == "run":
            command.add_argument("--mode", choices=("passive", "active"), default="passive")
            command.add_argument("--source", required=True, choices=sorted(set(PASSIVE) | ACTIVE))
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
    commands.add_parser("plan", allow_abbrev=False)
    finding = commands.add_parser("finding", allow_abbrev=False)
    finding.add_argument("artifact")
    finding.add_argument("category", choices=CATEGORIES)
    triage = commands.add_parser("triage", allow_abbrev=False)
    triage.add_argument("finding")
    triage.add_argument("status", choices=STATES)
    triage.add_argument("--escalate", action="store_true")
    return parser


def read_stdin():
    raw = sys.stdin.buffer.read(MAX_BYTES + 1)
    if not raw or len(raw) > MAX_BYTES:
        raise ValueError("Expected up to 1 MiB of evidence on stdin")
    return raw


def rate_limit(directory):
    path = directory / ".last-request"

    def before_request():
        now = time.time()
        if path.exists():
            wait = float(path.read_text(encoding="ascii")) + 1 - now
            if wait > 2:
                raise ValueError("Host clock moved backwards during rate limiting")
            time.sleep(max(0, wait))
        path.write_text(str(time.time()), encoding="ascii")

    return before_request


def pivot(db, kind, value, source, mode):
    key = db.record("seeds", {"kind": kind, "value": value})
    return db.record("pivots", {"seed": key, "source": source, "mode": mode, "intent": QUESTIONS[source]})


def observe(db, edge, platform, facts, sha256, rows=()):
    artifact = db.record("artifacts", {"pivot": edge, "source_platform": platform, "confidence": "confirmed",
                                       "sha256_of_evidence": sha256, "facts": facts})
    findings = []
    for row in rows:
        credential = db.record("artifacts", {"pivot": edge, "confidence": "confirmed",
                                              "sha256_of_evidence": sha256, **row})
        findings.append(db.finding(credential, "leaked_credential"))
    return {"artifact": artifact, "findings": list(dict.fromkeys(findings))}


def collect(args, db, directory, value):
    if (args.mode == "active") != (args.source in ACTIVE):
        raise ValueError("Source and investigation mode do not match")
    if args.record and args.source != "dns":
        raise ValueError("Record type applies only to DNS")
    scope = Scope(args.scope or directory / "scope.json")
    if args.kind in {"domain", "ip"} and scope.excluded(value):
        raise ValueError("Seed is excluded by investigation scope")
    network = Network(scope, args.mode, rate_limit(directory))
    action = network.active if args.mode == "active" else network.passive
    options = (args.record or "A",) if args.mode == "active" else ()
    facts, sha256, rows, platform = action(args.source, args.kind, value, *options)
    edge = pivot(db, args.kind, scrub(value), args.source, args.mode)
    return observe(db, edge, scrub(platform), clean_facts(facts), sha256, rows)


def ingest(args, db, value):
    raw = read_stdin()
    text = raw.decode("utf-8")
    if args.command == "ingest-secrets":
        leaks = credential_rows(text, json.loads(text) if args.format == "gitleaks" else None)
        known = [secret for _, secret, _ in leaks]
        metadata = {"File": args.file_path, "Commit": args.commit_sha,
                    "Author": args.author_handle, "Date": args.commit_date}
        rows = project_credentials(leaks, args.platform, args.locator, metadata)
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


def execute(args, db, directory):
    if args.command == "status":
        return db.snapshot()
    if args.command == "plan":
        return {
            "instructions": (ROOT / "prompts" / "planner_system.md").read_text(encoding="utf-8"),
            "collectors": {"passive": sorted(PASSIVE), "active": sorted(ACTIVE), "offline": sorted(FEEDS)},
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

    value = seed(args.kind, args.seed)
    if args.command == "run":
        result = collect(args, db, directory, value)
    elif args.command == "infer":
        if args.related not in db.planner["artifacts"]:
            raise ValueError("Unknown related artifact")
        edge = pivot(db, args.kind, scrub(value), "inferred", "passive")
        artifact = db.record("artifacts", {"pivot": edge, "confidence": "inferred", "related": args.related})
        result = {"artifact": artifact, "findings": [db.finding(artifact, args.category)]}
    else:
        result = ingest(args, db, value)
    db.save()
    return result


def main(argv=None):
    args = register_parser().parse_args(argv)
    directory = args.state_dir.resolve()
    try:
        with lock(directory):
            result = execute(args, Investigation(directory), directory)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError,
            RecursionError, http.client.HTTPException):
        # Provider errors, decoder fragments and local paths may contain sensitive evidence.
        print("GhostRecon rejected the operation or could not complete collection.", file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
