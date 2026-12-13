"""Passive URLScan.io search collector: historical subdomains, IPs, server banners and archived API/config URLs."""

import os
import re
from urllib.parse import urlencode

from ..recon import archived_reference, clean_domain, clean_facts, json_response, observation
from ..scope import domain, ip

HOST = "urlscan.io"


def urlscan_credential():
    key = os.getenv("URLSCAN_API_KEY", "").strip()
    if key and re.fullmatch(r"[A-Za-z0-9_-]{16,120}", key):
        return key
    return None


def collect(network, root_domain, *, limit=100):
    """Search URLScan.io's public index for ``root_domain`` without contacting the target."""
    if network.mode != "passive":
        raise ValueError("urlscan runs in passive mode only")
    target = domain(root_domain)
    size = max(1, min(int(limit), 100))
    path = "/api/v1/search/?" + urlencode({"q": f"domain:{target}", "size": size})
    address = network.provider_address(HOST, target)
    exchange = network.fetch(HOST, address, "GET", path, provider_credential=urlscan_credential())
    payload = json_response(exchange, HOST)
    results = payload.get("results") if isinstance(payload, dict) else None
    if not isinstance(results, list):
        raise ValueError("Invalid URLScan search response")

    hosts, addresses, references, servers, asns = set(), set(), set(), set(), set()
    for row in results[:size]:
        if not isinstance(row, dict):
            continue
        page = row.get("page") if isinstance(row.get("page"), dict) else {}
        task = row.get("task") if isinstance(row.get("task"), dict) else {}
        for candidate in (page.get("domain"), task.get("domain")):
            name = clean_domain(str(candidate or ""))
            if name and (name == target or name.endswith("." + target)) and not network.scope.excluded(name):
                hosts.add(name)
        raw_ip = page.get("ip")
        if isinstance(raw_ip, str):
            try:
                addr = ip(raw_ip)
                if addr.is_global and not network.scope.excluded(str(addr)):
                    addresses.add(str(addr))
            except ValueError:
                pass
        raw_asn = page.get("asn")
        if isinstance(raw_asn, str) and re.fullmatch(r"AS[0-9]{1,10}", raw_asn.upper()):
            asns.add(raw_asn.upper())
        server = page.get("server")
        if isinstance(server, str) and server.strip():
            servers.add(server.strip()[:120])
        for candidate_url in (page.get("url"), task.get("url")):
            if isinstance(candidate_url, str):
                ref = archived_reference(candidate_url, target)
                if ref:
                    references.add(ref)

    facts = clean_facts({
        "domain": target,
        "result_count": len(results),
        "hostnames": sorted(hosts)[:500],
        "indicators": [{"kind": "ip", "value": addr} for addr in sorted(addresses)[:100]],
        "asns": sorted(asns)[:50],
        "url_references": sorted(references)[:25],
        "servers": sorted(servers)[:30],
    })
    return observation(HOST, exchange, facts)
