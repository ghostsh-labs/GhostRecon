"""Project historical DNS and certificate observations from fixed OSINT providers."""

import base64
import os
import re
from datetime import datetime
from urllib.parse import urlencode

from ..pivots import pivot_value
from ..recon import clean_facts, json_response, observation
from ..scope import domain, ip

OTX = "otx.alienvault.com"
CENSYS = "search.censys.io"
LEAF = "services.tls.certificates.leaf_data"
PDNS_LIMIT = 100
HOST_LIMIT = 20
SERVICE_LIMIT = 20


def fingerprint(value):
    result = pivot_value("tls_certificate_sha256", value)
    if result is None:
        raise ValueError("Expected a 64-digit SHA-256 fingerprint")
    return result


def censys_credentials():
    api_id, secret = os.getenv("CENSYS_API_ID"), os.getenv("CENSYS_API_SECRET")
    return (api_id, secret) if api_id and secret else None


def get(network, host, subject, path, credential=None):
    if network.mode != "passive":
        raise ValueError("Infrastructure history requires passive mode")
    address = network.provider_address(host, subject)
    if credential is None:
        # Anonymous quota errors do not clear on a short retry; report them immediately.
        return network.request(host, address, "GET", path)
    return network.fetch(host, address, "GET", path, provider_credential=credential)


def project(host, exchange, facts, credentials=()):
    cleaned, sha256, _, platform = observation(host, exchange, clean_facts(facts, credentials))
    return cleaned, sha256, platform


def name(value):
    try:
        return domain(value)
    except ValueError:
        return None


def address(value, version=None):
    if not isinstance(value, str):
        return None
    try:
        result = ip(value)
    except ValueError:
        return None
    return str(result) if version is None or result.version == version else None


def timestamp(value):
    if isinstance(value, str) and len(value) <= 40:
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00")).isoformat()
        except ValueError:
            pass
    return None


def pdns(network, target):
    target = domain(target)
    token = os.getenv("OTX_API_KEY") or None
    exchange = get(network, OTX, target, f"/api/v1/indicators/domain/{target}/passive_dns", token)
    if not token and exchange[0] in (401, 403, 429):
        raise ValueError("AlienVault OTX blocks anonymous passive DNS lookups. Create a free OTX account "
                         "and export OTX_API_KEY before running pdns.")
    records = json_response(exchange, OTX)["passive_dns"]
    if not isinstance(records, list):
        raise ValueError("Expected passive DNS records")
    rows = set()
    for record in records:
        if not isinstance(record, dict):
            continue
        owner = name(record.get("hostname"))
        if (not owner or not (owner == target or owner.endswith("." + target))
                or network.scope.excluded(owner)):
            continue
        kind = record.get("record_type")
        if kind == "CNAME":
            destination = name(record.get("address"))
        elif kind in ("A", "AAAA"):
            destination = address(record.get("address"), 4 if kind == "A" else 6)
        else:
            continue
        if destination and not network.scope.excluded(destination):
            rows.add((owner, kind, destination, timestamp(record.get("first")) or "",
                      timestamp(record.get("last")) or ""))
    observations = [
        {"name": owner, "type": kind, "value": destination, "first_seen": first or None,
         "last_seen": last or None}
        for owner, kind, destination, first, last in sorted(rows)[:PDNS_LIMIT]
    ]
    indicators = {("domain", row["name"]) for row in observations}
    indicators.update(("domain" if row["type"] == "CNAME" else "ip", row["value"]) for row in observations)
    facts = {"host": target, "records": observations,
             "indicators": [{"kind": kind, "value": value} for kind, value in sorted(indicators)]}
    return project(OTX, exchange, facts, (token,) if token else ())


def services(rows):
    found = set()
    if not isinstance(rows, list):
        return []
    for row in rows:
        if not isinstance(row, dict) or type(row.get("port")) is not int or not 1 <= row["port"] <= 65535:
            continue
        protocol, label = row.get("transport_protocol"), row.get("service_name")
        protocol = protocol if protocol in ("TCP", "UDP", "QUIC") else ""
        label = label if isinstance(label, str) and re.fullmatch(r"[A-Z0-9_-]{1,32}", label) else ""
        found.add((row["port"], protocol, label))
    return [{"port": port, "transport_protocol": protocol, "service_name": label}
            for port, protocol, label in sorted(found)[:SERVICE_LIMIT]]


def cert_pivot(network, target, credentials):
    target = fingerprint(target)
    api_id, secret = credentials
    basic = base64.b64encode(f"{api_id}:{secret}".encode()).decode("ascii")
    query = {
        "q": f'{LEAF}.fingerprint = "{target}" or {LEAF}.public_key.fingerprint = "{target}"',
        "per_page": HOST_LIMIT,
    }
    exchange = get(network, CENSYS, target, "/api/v2/hosts/search?" + urlencode(query), "Basic " + basic)
    hits = json_response(exchange, CENSYS)["result"]["hits"]
    if not isinstance(hits, list):
        raise ValueError("Expected Censys host observations")
    matches = {}
    for hit in hits[:HOST_LIMIT]:
        if not isinstance(hit, dict):
            continue
        asset = address(hit.get("ip"))
        if asset and not network.scope.excluded(asset):
            matches[asset] = services(hit.get("services"))
    facts = {"matched_fingerprint": target,
             "matches": [{"ip": asset, "host_services": matches[asset]} for asset in sorted(matches)],
             "indicators": [{"kind": "ip", "value": asset} for asset in sorted(matches)]}
    return project(CENSYS, exchange, facts, (api_id, secret, basic))
