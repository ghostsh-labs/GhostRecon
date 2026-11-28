
"""Inspect Kali tool availability and import bounded, typed evidence streams."""

import json
import re
import shutil
from urllib.parse import urlsplit
from xml.etree import ElementTree

from ..recon import clean_domain, clean_facts, dns_facts, json_response, observation
from ..scope import domain, endpoint, ip
from ..secrets import detect, digest, scrub

BINARIES = ("subfinder", "amass", "theHarvester", "gau", "dnsx", "httpx", "nmap", "trufflehog")
PASSIVE_TOOLS = ("subfinder", "gau", "harvester")
ACTIVE_TOOLS = ("dnsx", "httpx", "nmap")
PUBLIC_PATHS = {"/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/docs",
                "/api-docs", "/openapi.json", "/swagger.json"}
MAX_NAMES = 500


def availability():
    return {name: {"installed": shutil.which(name) is not None} for name in BINARIES}


def record_stream(text):
    if text.lstrip().startswith("["):
        return json.loads(text)
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def family(name, target):
    return name == target or name.endswith("." + target)


def approved_names(scope, target, values):
    names = {name for value in values if isinstance(value, str) and (name := clean_domain(value))
             and family(name, target) and not scope.excluded(name)}
    return sorted(names)[:MAX_NAMES]


def public_archive(scope, target, text):
    urls = set()
    for line in text.splitlines():
        try:
            url = urlsplit(line.strip())
            name = domain(url.hostname or "")
            if (url.scheme in {"http", "https"} and url.port is None and url.username is None
                    and url.password is None and not url.query and not url.fragment and family(name, target)
                    and not scope.excluded(name) and url.path in PUBLIC_PATHS):
                urls.add(f"{url.scheme}://{name}{url.path}")
        except ValueError:
            continue
    return {"url_references": sorted(urls)[:100]}


def harvester(scope, target, text):
    if text.lstrip().startswith("{"):
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            data = None
        if isinstance(data, dict) and "type" not in data:
            return {"hostnames": approved_names(scope, target, (name.split(":", 1)[0]
                                                               for name in data.get("hosts", [])
                                                               if isinstance(name, str))),
                    "contact_count": len({email for email in data.get("emails", []) if isinstance(email, str)})}
    rows = record_stream(text)
    names = [row["value"] for row in rows if row.get("type") == "hostname"]
    contacts = {row["value"] for row in rows if row.get("type") == "email" and isinstance(row.get("value"), str)}
    return {"hostnames": approved_names(scope, target, names), "contact_count": len(contacts)}


def public_address(scope, target, address):
    scope.require_address(target, address)
    if not address.is_global:
        raise ValueError("Expected a public observed IP")


def reviewed_ports(target, text):
    # Nmap emits this plain declaration. Reject custom DTDs and entity declarations.
    xml = text.replace("<!DOCTYPE nmaprun>", "", 1)
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)", xml):
        raise ValueError("Custom XML doctype or entity is unsupported")
    try:
        root = ElementTree.fromstring(xml)
    except ElementTree.ParseError:
        raise ValueError("Invalid Nmap XML") from None
    hosts = root.findall("host")
    if root.tag != "nmaprun" or len(hosts) != 1:
        raise ValueError("Nmap import requires one host")
    addresses = {ip(item.attrib["addr"]) for item in hosts[0].findall("address")
                 if item.get("addrtype") in {"ipv4", "ipv6"}}
    if addresses != {ip(target)}:
        raise ValueError("Nmap evidence IP does not match the target")
    ports = {}
    for node in hosts[0].findall("./ports/port"):
        state = node.find("state")
        if state is None or state.get("state") != "open" or node.get("protocol") not in {"tcp", "udp"}:
            continue
        number = int(node.attrib["portid"])
        service = node.find("service")
        name = service.get("name", "") if service is not None else ""
        if 1 <= number <= 65535:
            ports[(node.attrib["protocol"], number)] = name if re.fullmatch(r"[a-z][a-z0-9-]{0,31}", name) else ""
    return {"ip": target, "services": [{"protocol": proto, "port": port, "service": ports[proto, port]}
                                       for proto, port in sorted(ports)[:100]]}


def httpx_metadata(scope, target, text):
    observations = []
    for record in record_stream(text):
        url = urlsplit(record["url"])
        if (url.scheme != "https" or endpoint(url.hostname or "") != target or url.path not in ("", "/")
                or url.username is not None or url.password is not None or url.port not in (None, 443)
                or url.query or url.fragment):
            raise ValueError("HTTP evidence must refer to the target HTTPS root")
        if record.get("method", "GET") not in {"GET", "HEAD"}:
            raise ValueError("HTTP evidence must use GET or HEAD")
        address = ip(record.get("host_ip") or record["host"])
        public_address(scope, target, address)
        try:
            literal = ip(target)
        except ValueError:
            pass
        else:
            if address != literal:
                raise ValueError("Observed address differs from the target IP")
        status = record["status_code"]
        if type(status) is not int or not 100 <= status <= 599:
            raise ValueError("Invalid HTTP status")
        observations.append({"address": str(address), "http_status": status})
    return {"host": target, "observations": observations[:20]}


def import_evidence(tool, scope, target, raw):
    """Project selected fields only. The evidence digest covers the original stream."""
    text = raw.decode("utf-8-sig")
    if tool == "subfinder":
        facts = {"hostnames": approved_names(scope, target, (row.get("host") for row in record_stream(text)))}
    elif tool == "gau":
        facts = public_archive(scope, target, text)
    elif tool == "harvester":
        facts = harvester(scope, target, text)
    elif tool == "httpx":
        facts = httpx_metadata(scope, target, text)
    elif tool == "nmap":
        facts = reviewed_ports(target, text)
    else:
        raise ValueError("Unsupported import format")
    known = [value for _, value in detect(text)]
    return clean_facts(facts, known), digest(raw), [], tool


def dns_observation(network, target):
    exchange, answers = network.dns(target, "A", for_connection=True)
    for address in answers:
        public_address(network.scope, target, ip(address))
    chain = network.scoped_cname_chain(target, json_response(exchange).get("Answer", []))
    facts = {"record_type": "A", "answers": dns_facts("A", answers), "hostnames": chain[1:]}
    return observation("dns.google", exchange, facts)
