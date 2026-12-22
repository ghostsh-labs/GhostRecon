
"""Query public observation indexes for an IP, without contacting the IOC."""

import ipaddress
import re
from urllib.parse import urlencode

from ..scope import ip, seed

SHODAN = "internetdb.shodan.io"
RIPE = "stat.ripe.net"
CPE_PATTERN = re.compile(r"^cpe:[A-Za-z0-9._:/~*+%\\-]{3,160}$")
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,7}$")


def observed_ip(planner, name):
    seed_ids = {key for key, row in planner["seeds"].items()
                if row["kind"] == "domain" and row["value"] == name}
    pivots = {key for key, row in planner["pivots"].items()
              if row["seed"] in seed_ids and row["source"] == "passive_dns"}
    addresses = {str(ip(item["value"])) for artifact in planner["artifacts"].values()
                 if artifact["pivot"] in pivots and artifact["confidence"] == "confirmed"
                 for item in artifact.get("facts", {}).get("indicators", [])
                 if item.get("kind") == "ip"}
    if len(addresses) != 1:
        raise ValueError("Domain enrichment requires one recorded passive DNS IP; otherwise select an IP seed")
    return addresses.pop()


def collect(network, subject, value):
    from ..recon import clean_domain, json_response, observation

    address = ip(value)
    if not address.is_global or address.is_multicast or address.is_reserved or network.scope.excluded(str(address)):
        raise ValueError("IOC enrichment requires a public, non-excluded IP address")
    value = str(address)
    observations = []

    def lookup(host, path):
        provider = network.provider_address(host, subject)
        if str(provider) == value:
            raise ValueError("Provider address overlaps the IOC")
        return network.fetch(host, provider, "GET", path)

    exchange = lookup(SHODAN, "/" + value)
    if exchange[0] == 404:
        facts = {"ip": value, "indexed": False}
    else:
        data = json_response(exchange, SHODAN)
        if ip(data["ip"]) != address:
            raise ValueError("InternetDB response refers to a different IP")
        raw_cpes = data.get("cpes") if isinstance(data.get("cpes"), list) else []
        raw_vulns = data.get("vulns") if isinstance(data.get("vulns"), list) else []
        facts = {
            "ip": value, "indexed": True,
            "ports": sorted({port for port in data["ports"] if type(port) is int and 0 < port < 65536})[:100],
            "hostnames": sorted({name for item in data["hostnames"] if (name := clean_domain(item))})[:100],
            "tags": sorted({tag for tag in data["tags"] if isinstance(tag, str) and len(tag) <= 80})[:40],
            "cpes": sorted({item.strip() for item in raw_cpes
                            if isinstance(item, str) and CPE_PATTERN.fullmatch(item.strip())})[:30],
            "vulns": sorted({item.strip().upper() for item in raw_vulns
                             if isinstance(item, str) and CVE_PATTERN.fullmatch(item.strip().upper())})[:50],
        }
    observations.append(observation(SHODAN, exchange, facts))

    exchange = lookup(RIPE, "/data/network-info/data.json?" + urlencode({"resource": value}))
    routing = json_response(exchange, RIPE)["data"]
    if not routing.get("prefix"):
        # Unannounced address space: keep the InternetDB observation instead of failing the run.
        return observations
    prefix = ipaddress.ip_network(routing["prefix"])
    if address not in prefix:
        raise ValueError("RIPEstat returned a prefix outside the IOC")
    asns = sorted({seed("asn", str(item)) for item in routing["asns"]})[:20]
    observations.append(observation(RIPE, exchange, {"ip": value, "prefix": str(prefix), "asns": asns}))
    if asns:
        # One registration lookup keeps the operation bounded for multi-origin prefixes.
        exchange = lookup(RIPE, "/data/as-overview/data.json?" + urlencode({"resource": asns[0]}))
        registration = json_response(exchange, RIPE)["data"]
        if seed("asn", str(registration["resource"])) != asns[0]:
            raise ValueError("RIPEstat returned an unexpected ASN")
        holder = registration.get("holder")
        facts = {"asn": asns[0], "holder": holder if isinstance(holder, str) and len(holder) <= 160 else ""}
        observations.append(observation(RIPE, exchange, facts))
    return observations
