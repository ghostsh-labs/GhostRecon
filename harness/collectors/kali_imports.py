
"""Bounded projections for reviewed Kali evidence streams."""

import json
import re
from urllib.parse import urlsplit

from ..ioc_export import normalize
from ..scope import domain, ip
from ..secrets import detect, project_credentials

MAX_RECORDS = 500
AMASS_NODE = re.compile(r"([^\s,]+)\s+\((FQDN|ASN|Netblock|IPAddress)\)", re.IGNORECASE)
AMASS_FIELD = re.compile(r"^\s*(ASN|Netblock|FQDN|IPAddress)(?:\s*[:=]\s*|\s+)([^\s,]+)", re.IGNORECASE)
ENTITY_TYPES = {"fqdn": "domain", "name": "domain", "asn": "asn", "netblock": "cidr",
                "cidr": "cidr", "ipaddress": "ip", "ip": "ip"}
COLOR = re.compile(r"\x1b\[[0-9;]*m")
CLOUD_LINE = re.compile(r"^\s*(?P<label>[\w -]+):\s+(?P<url>https?://\S+)\s*$", re.IGNORECASE)
AWS_BUCKET = re.compile(r"(?:(.+)\.)?s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com")
CLOUD_NAME = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,221}[a-z0-9])?")


def record_stream(text):
    if text.lstrip().startswith("["):
        return json.loads(text)
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def indicators(pairs):
    return [{"kind": kind, "value": value} for kind, value in sorted(set(pairs))[:MAX_RECORDS]]


def safe_name(value, scope):
    try:
        name = domain(value)
        if not scope.excluded(name):
            return name
    except ValueError:
        pass
    return None


def safe_ip(value, scope):
    if not isinstance(value, str):
        return None
    try:
        address = str(ip(value))
        if not scope.excluded(address):
            return address
    except (ValueError, TypeError):
        pass
    return None


def source_metadata(row):
    metadata = row.get("SourceMetadata")
    data = metadata.get("Data") if isinstance(metadata, dict) else None
    if isinstance(data, dict):
        for key in ("Git", "Github", "GitHub", "Gitlab", "GitLab", "Filesystem"):
            fields = data.get(key)
            if isinstance(fields, dict):
                return fields
    return {}


def credential_values(value):
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(item, str) and re.fullmatch(
                r"(?i)rawv2?|password|secret|secret[_-]?key|api[_-]?key|token|access[_-]?token", key
            ):
                if item:
                    yield item
            elif isinstance(item, (dict, list)):
                yield from credential_values(item)
    elif isinstance(value, list):
        for item in value:
            yield from credential_values(item)


def trufflehog(text):
    matches, known = [], set()
    for row in record_stream(text):
        if not isinstance(row, dict) or row.get("Verified", False) is not False:
            raise ValueError("Expected unverified TruffleHog records")
        raw, composite = row.get("Raw"), row.get("RawV2")
        value = raw or composite
        if not isinstance(value, str) or not value:
            raise ValueError("Expected raw TruffleHog evidence")
        known.update(credential_values(row))
        if isinstance(raw, str) and raw and isinstance(composite, str) and raw in composite:
            known.update(part.strip(" :;,|\t") for part in composite.split(raw) if part.strip(" :;,|\t"))
        known.update(secret for _, secret in detect(json.dumps(row, ensure_ascii=False)))
        fields = source_metadata(row)
        locator = fields.get("repository") or fields.get("repo") or "local evidence"
        item = {"File": fields.get("file"), "Commit": fields.get("commit"),
                "Author": fields.get("author") or fields.get("email"), "Date": fields.get("timestamp")}
        kind = row.get("DetectorName") or row.get("DetectorType") or "credential"
        matches.append((str(kind), value, item, str(locator)))
    rows = []
    for kind, value, item, locator in matches[:MAX_RECORDS]:
        platform = "trufflehog"
        rows.extend(project_credentials([(kind, value, item)], platform, locator, known=known))
    return {"source_record_count": len(matches)}, rows


def amass_fields(row):
    kind = str(row.get("type", "")).lower()
    if kind in ENTITY_TYPES:
        value = row.get("value", row.get("name", row.get("id")))
        if value is not None:
            yield kind, value
    for key in ("name", "fqdn", "asn", "cidr", "netblock", "ip"):
        if key in row:
            yield key, row[key]
    for field in ("addresses", "nodes"):
        for item in row.get(field, []) or []:
            if isinstance(item, dict):
                yield from amass_fields(item)


def amass_records(text):
    if text.lstrip().startswith("["):
        for row in record_stream(text):
            yield from amass_fields(row)
        return
    for line in text.splitlines():
        line = COLOR.sub("", line).strip()
        if line.startswith("{"):
            yield from amass_fields(json.loads(line))
            continue
        matches = AMASS_NODE.findall(line)
        if matches:
            yield from ((kind.lower(), value) for value, kind in matches)
        elif match := AMASS_FIELD.match(line):
            yield match[1].lower(), match[2]
        elif re.fullmatch(r"[A-Za-z0-9.-]+", line):
            yield "fqdn", line


def amass(scope, target, text):
    pairs = set()
    for label, value in amass_records(text):
        kind = ENTITY_TYPES[label]
        if kind == "domain":
            name = safe_name(value, scope)
            if name and (name == target or name.endswith("." + target)):
                pairs.add(("domain", name))
        elif kind == "ip":
            if address := safe_ip(value, scope):
                pairs.add(("ip", address))
        elif item := normalize(kind, str(value)):
            if kind != "cidr" or not scope.excluded(item[1].split("/", 1)[0]):
                pairs.add(item)
    return {"indicators": indicators(pairs)}


def cloud_asset(label, value, scope, access=None):
    try:
        url = urlsplit(value)
        host = safe_name(url.hostname, scope)
        if (not host or url.scheme not in {"http", "https"} or url.username is not None
                or url.password is not None or url.port not in (None, 80, 443)):
            return None
    except ValueError:
        return None
    status = {"public": "open", "protected": "protected", "disabled": "disabled"}.get(access) if isinstance(access, str) else None
    if status is None:
        status = "protected" if label.startswith("protected ") else "open" if label.startswith("open ") else "observed"
    segment = url.path.split("/")[1] if url.path.startswith("/") else ""
    if "s3" in label and (match := AWS_BUCKET.fullmatch(host)):
        bucket = match[1] or segment
        service = "aws_s3"
    elif "google" in label and (host == "storage.googleapis.com" or host.endswith(".storage.googleapis.com")):
        bucket = segment if host == "storage.googleapis.com" else host.removesuffix(".storage.googleapis.com")
        service = "gcp_bucket"
    elif "azure" in label and host.endswith(".blob.core.windows.net"):
        bucket = segment
        service = "azure_blob"
    elif "azure" in label and host.endswith(".azurewebsites.net"):
        bucket = ""
        service = "azure_webapp"
    else:
        return None
    if (bucket and not CLOUD_NAME.fullmatch(bucket)) or (service in {"aws_s3", "gcp_bucket"} and not bucket):
        return None
    if service == "aws_s3":
        host = safe_name(bucket + ".s3.amazonaws.com", scope)
        bucket = ""
    elif service == "gcp_bucket":
        host = "storage.googleapis.com"
        if not safe_name(bucket + ".storage.googleapis.com", scope):
            return None
    if not host:
        return None
    return {"service": service, "access": status, "resource": f"https://{host}/" + bucket}


def cloud_enum(scope, text):
    assets = {}
    for line in text.splitlines():
        line = COLOR.sub("", line).strip()
        access = None
        if line.startswith("{"):
            entry = json.loads(line)
            label, value = entry.get("msg", ""), entry.get("target", "")
            access = entry.get("access")
        elif match := CLOUD_LINE.fullmatch(line):
            label, value = match["label"], match["url"]
        else:
            continue
        if asset := cloud_asset(label.lower(), value, scope, access):
            key = asset["service"], asset["resource"], asset["access"]
            assets[key] = asset
    return {"cloud_assets": [assets[key] for key in sorted(assets)[:MAX_RECORDS]]}


def dnstwist(scope, target, text):
    found, pairs = [], set()
    for record in record_stream(text):
        name = safe_name(record.get("domain"), scope)
        if not name or name == target or record.get("fuzzer") == "*original" or record.get("registered") is False:
            continue
        addresses = {address for key in ("dns_a", "dns_aaaa") for value in (record.get(key) or [])
                     if (address := safe_ip(value, scope))}
        mail = {mx for value in (record.get("dns_mx") or []) if isinstance(value, str) and value.split()
                and (mx := safe_name(value.split()[-1], scope))}
        nameservers = {name for value in (record.get("dns_ns") or []) if (name := safe_name(value, scope))}
        if not addresses and not mail and not nameservers and record.get("registered") is not True:
            continue
        found.append({"domain": name, "addresses": sorted(addresses)[:20], "mx": sorted(mail)[:20]})
        pairs.add(("domain", name))
        pairs.update(("ip", address) for address in addresses)
        pairs.update(("domain", mx) for mx in mail)
        if len(found) >= MAX_RECORDS:
            break
    return {"lookalikes": found, "indicators": indicators(pairs)}
