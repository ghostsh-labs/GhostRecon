
"""Index schema-validated, non-secret indicators from confirmed case evidence."""

from collections import defaultdict
import ipaddress
import re
from urllib.parse import urlsplit

from .ioc_export import HASH, indicators, normalize
from .secrets import digest, scrub
from .state import PLANNER, load, save

OWNER = r"[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?"
REPO = r"[a-z0-9_.-]{1,100}"


def canonical(kind, value):
    if kind in {"favicon_mmh3", "tls_spki_sha256", "tenant_id", "tls_certificate_sha256"}:
        return normalize(kind, value)
    if not isinstance(value, str) or scrub(value) != value or "[redacted]" in value:
        return None
    if kind == "cidr":
        try:
            value = ipaddress.ip_network(value, strict=False)
        except ValueError:
            return None
        if value.version == 6 and value.prefixlen >= 96 and value.network_address.ipv4_mapped:
            value = ipaddress.ip_network(f"{value.network_address.ipv4_mapped}/{value.prefixlen - 96}")
        return kind, str(value)
    if kind in {"repository", "organization"}:
        value = value.lower()
        pattern = f"github:{OWNER}/{REPO}" if kind == "repository" else f"github:{OWNER}"
        return (kind, value) if re.fullmatch(pattern, value) else None
    if kind in {"host", "ip", "domain", "asn", "tls_certificate_sha256"}:
        return normalize(kind, value)
    return None


def repositories(source, facts, seed):
    owner = seed["value"].lower()
    if not re.fullmatch(OWNER, owner):
        return
    if source == "github-org":
        yield "organization", f"github:{owner}"
        for item in facts:
            yield "repository", f"github:{owner}/{item['repository']}"
    elif source == "github-inventory" and facts.get("inventory") == "repositories":
        if seed["kind"] == "organization":
            yield "organization", f"github:{owner}"
        for item in facts.get("entries", []):
            yield "repository", f"github:{owner}/{item['name']}"


def case_rows(slug, planner):
    for artifact_id, artifact in planner["artifacts"].items():
        evidence = artifact.get("sha256_of_evidence", "")
        if (artifact.get("confidence") != "confirmed" or not HASH.fullmatch(evidence)
                or "masked_preview" in artifact or "secret_type" in artifact):
            continue
        pivot = planner["pivots"][artifact["pivot"]]
        seed = planner["seeds"][pivot["seed"]]
        source, facts = pivot["source"], artifact.get("facts", {})
        values = [(kind, value) for kind, value, _ in indicators(source, facts)]
        if isinstance(facts, dict) and "prefix" in facts:
            values.append(("cidr", facts["prefix"]))
        if source == "bgp" and isinstance(facts, list):
            values.extend(("cidr", value) for value in facts)
            if facts:
                values.append(("asn", seed["value"]))
        if source in {"github-org", "github-inventory"}:
            values.extend(repositories(source, facts, seed))
        if source == "secrets" and seed["kind"] == "repository":
            url = urlsplit(seed["value"])
            if url.scheme == "https" and url.netloc == "github.com" and not (url.query or url.fragment):
                values.append(("repository", "github:" + url.path.lstrip("/").removesuffix(".git")))
        for kind, value in sorted({item for k, v in values if (item := canonical(k, v)) is not None}):
            yield {"case_slug": slug, "indicator_type": kind, "indicator_value": value,
                   "evidence_sha256": evidence, "artifact_id": artifact_id}


def correlate(rows):
    groups = defaultdict(dict)
    for row in rows:
        key = row["indicator_type"], row["indicator_value"]
        observation = row["case_slug"], row["evidence_sha256"]
        existing = groups[key].get(observation)
        if existing is None or row["artifact_id"] < existing:
            groups[key][observation] = row["artifact_id"]
    alerts = []
    for (kind, value), members in sorted(groups.items()):
        entries = sorted(members.items())
        for index, ((left, left_sha), left_artifact) in enumerate(entries):
            for (right, right_sha), right_artifact in entries[index + 1:]:
                if left == right:
                    continue
                id_ = digest("\0".join((kind, value, left, right, left_sha, right_sha)).encode("ascii"))
                alerts.append({"id": id_, "indicator_type": kind, "indicator_value": value, "left_case": left,
                               "right_case": right, "left_evidence_sha256": left_sha, "right_evidence_sha256": right_sha,
                               "left_artifact": left_artifact, "right_artifact": right_artifact})
    return alerts


def build_index(catalog):
    cases = catalog.list()
    rows = []
    for case in cases:
        slug = case["slug"]
        planner = load(catalog.directory(slug) / "planner.json", PLANNER)
        rows.extend(case_rows(slug, planner))
    return {"cases": cases, "indicators": rows}


def for_case(catalog, slug):
    return [row for row in correlate(build_index(catalog)["indicators"])
            if slug in {row["left_case"], row["right_case"]}]


def refresh(catalog):
    index = build_index(catalog)
    alerts = correlate(index["indicators"])
    path = catalog.state / "overlaps.json"
    if alerts or path.exists():
        save(path, alerts)
    return alerts
