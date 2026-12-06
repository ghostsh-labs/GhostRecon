
"""Project compatible case evidence into flat SIEM watchlist records."""

import csv
import io
import re
from urllib.parse import urlsplit

from .pivots import pivot_value
from .scope import cidr, domain, ip, seed
from .secrets import scrub

FIELDS = ("indicator_type", "indicator_value", "confidence_state", "source_collector",
          "evidence_sha256", "first_seen", "notes")
HASH = re.compile(r"[0-9a-f]{64}")


def normalize(kind, value):
    if kind in {"favicon_mmh3", "tls_spki_sha256", "tenant_id", "tls_certificate_sha256"}:
        normalized = pivot_value(kind, value)
        return (kind, normalized) if normalized is not None else None
    if not isinstance(value, str) or scrub(value) != value or "[redacted]" in value:
        return None
    try:
        if kind == "cidr":
            return kind, cidr(value)
        if kind == "host":
            try:
                return "ip", str(ip(value))
            except ValueError:
                return "domain", domain(value)
        if kind in {"url", "url_reference"}:
            url = urlsplit(value)
            if (url.scheme in ({"http", "https"} if kind == "url_reference" else {"https"})
                    and url.hostname and url.username is None and url.password is None
                    and not url.query and not url.fragment and url.port in (None, 443)
                    and re.fullmatch(r"/[A-Za-z0-9_./-]{0,240}", url.path)):
                normalize_host = normalize("host", url.hostname)
                return (kind, value) if normalize_host else None
            return None
        return kind, seed(kind, value)
    except ValueError:
        return None


def indicators(source, facts):
    if isinstance(facts, list):
        if source == "ct":
            yield from (("domain", name, "") for name in facts)
        if source == "archive":
            yield from (("domain", name, "Archive-index observation") for _, name in facts)
        return
    if not isinstance(facts, dict):
        return
    for key, kind in (("host", "host"), ("address", "ip"), ("ip", "ip"), ("asn", "asn"),
                      ("certificate_sha256", "tls_certificate_sha256"), ("tls_spki_sha256", "tls_spki_sha256"),
                      ("favicon_mmh3", "favicon_mmh3"), ("tenant_id", "tenant_id")):
        if key in facts:
            yield kind, facts[key], ""
    for key, kind, notes in (("hostnames", "host", ""), ("asns", "asn", ""),
                              ("url_references", "url_reference", "Published reference with unverified reachability"),
                              ("spf_addresses", "ip", "SPF-authorized sender address")):
        for value in facts.get(key, []):
            yield kind, value, notes
    if source in {"import-httpx", "run-httpx"}:
        for value in facts.get("observations", []):
            yield "ip", value["address"], "Imported HTTPS observation"
            if value.get("certificate_sha256"):
                yield "tls_certificate_sha256", value["certificate_sha256"], "Imported certificate fingerprint"
            if value.get("tls_spki_sha256"):
                yield "tls_spki_sha256", value["tls_spki_sha256"], "Imported certificate key fingerprint"
    if source == "tls":
        yield from (("host", value, "Certificate SAN") for value in facts.get("sans", []))
    for item in facts.get("indicators", []):
        if item["kind"] in {"domain", "ip", "asn", "ioc", "url", "url_reference", "tls_certificate_sha256", "cidr"}:
            yield item["kind"], item["value"], "Imported feed"
    record = facts.get("record_type")
    answers = facts.get("answers")
    if record in {"A", "AAAA", "NS", "CNAME", "MX"} and isinstance(answers, list):
        kind = "ip" if record in {"A", "AAAA"} else "domain"
        for value in answers:
            yield kind, value["host"] if record == "MX" else value, f"DNS {record}"
    if source == "probe" and 200 <= facts.get("http_status", 0) < 300:
        # A probe observation is either a metadata fetch (metadata_path) or a JS bundle (script_path).
        path = facts.get("metadata_path") or facts.get("script_path")
        if path and "host" in facts:
            origin = f"https://[{facts['host']}]" if ":" in facts["host"] else f"https://{facts['host']}"
            yield "url", origin + path, "Observed HTTPS success"


def build(db):
    seen = set()
    exported = []
    planner = db.planner
    findings = {}
    for item in db.findings["findings"].values():
        findings.setdefault(item["artifact"], []).append(item)

    def add(kind, value, confidence, source, evidence, first_seen, notes):
        row = (kind, value, confidence, source, evidence, first_seen, scrub(notes))
        if row not in seen:
            seen.add(row)
            exported.append(dict(zip(FIELDS, row)))

    for uid, item in planner["artifacts"].items():
        if item.get("confidence") != "confirmed":
            continue
        evidence = item.get("sha256_of_evidence", "")
        if not HASH.fullmatch(evidence):
            continue
        source = planner["pivots"][item["pivot"]]["source"]
        first_seen = item.get("first_seen", "")
        for kind, value, notes in indicators(source, item.get("facts")):
            normalized = normalize(kind, value)
            if normalized:
                add(*normalized, "confirmed", source, evidence, first_seen, notes)
        for finding in findings.get(uid, []):
            status = finding["status"]
            preview = scrub(item.get("masked_preview", "")) or finding["category"]
            detail = " ".join(filter(None, (finding["category"], item.get("secret_type"), item.get("repo_or_url"),
                                           item.get("file_path"))))
            add("exposure", preview, "confirmed" if status == "confirmed_exposure" else status,
                source, evidence, first_seen, detail)
    for uid, items in findings.items():
        candidate = planner["artifacts"].get(uid, {})
        if candidate.get("relationship") != "published_endpoint_reference":
            continue
        observed = planner["artifacts"].get(candidate.get("related"), {})
        evidence = observed.get("sha256_of_evidence", "")
        reference = normalize("url_reference", candidate.get("facts", {}).get("url_reference"))
        if reference and observed.get("confidence") == "confirmed" and HASH.fullmatch(evidence):
            source = planner["pivots"].get(candidate.get("pivot"), {}).get("source", "probe")
            for finding in items:
                add("exposure", reference[1], finding["status"], source, evidence,
                    observed.get("first_seen", ""), "Published endpoint reference with unverified reachability")

    return sorted(exported, key=lambda row: tuple(row[field] for field in FIELDS))


def encode_csv(rows):
    output = io.StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=FIELDS, lineterminator="\n")
    writer.writeheader()
    for row in rows:
        writer.writerow({key: "'" + value if value.startswith(("=", "+", "-", "@", "\t", "\r", "\n"))
                         else value for key, value in row.items()})
    return output.getvalue().removesuffix("\n")
