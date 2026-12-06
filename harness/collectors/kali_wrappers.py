
"""Inspect Kali tool availability and import bounded, typed evidence streams."""

import json
import re
import shutil
from urllib.parse import urlsplit
from xml.etree import ElementTree

from . import kali_imports
from .kali_imports import record_stream
from .. import vulns
from ..pivots import pivot_value
from ..recon import clean_domain, clean_facts, dns_facts, json_response, observation
from ..scope import domain, endpoint, ip
from ..secrets import detect, digest, scrub

BINARIES = ("subfinder", "amass", "theHarvester", "gau", "getallurls", "dnsx", "httpx", "httpx-toolkit", "nmap",
            "trufflehog", "cloud_enum", "dnstwist")
PASSIVE_TOOLS = ("subfinder", "gau", "harvester", "trufflehog", "amass", "cloud_enum", "dnstwist", "dnsx")
ACTIVE_TOOLS = ("httpx", "nmap")
PUBLIC_PATHS = {"/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/docs",
                "/api-docs", "/openapi.json", "/swagger.json"}
MAX_NAMES = 500


def availability():
    return {name: {"installed": shutil.which(name) is not None} for name in BINARIES}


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
        attributes = service.attrib if service is not None else {}
        name = attributes.get("name", "")
        if 1 <= number <= 65535:
            row = {"service": name if re.fullmatch(r"[a-z][a-z0-9-]{0,31}", name) else ""}
            # -sV product and version ("OpenSSH" "8.2p1 Ubuntu 4ubuntu0.5") feed the known-vulnerability lookup.
            # Banner text is the target's own words, so only a known product name and a parsed version are kept.
            product, version = attributes.get("product", ""), attributes.get("version", "")
            if product.lower() in vulns.PRODUCTS and vulns.version_of(product.lower(), version):
                row.update(product=product.lower(), version=vulns.version_of(product.lower(), version),
                           distribution_package=bool(vulns.DISTRIBUTION.search(version)))
            ports[(node.attrib["protocol"], number)] = row
    return {"ip": target, "services": [{"protocol": proto, "port": port, **ports[proto, port]}
                                       for proto, port in sorted(ports)[:100]]}


def certificate_metadata(tls, scope):
    if not isinstance(tls, dict):
        return {}
    names = set()
    for name in tls.get("subject_an") or ():
        if not isinstance(name, str):
            continue
        if normalized := kali_imports.safe_name(name.removeprefix("*."), scope):
            names.add(("*." if name.startswith("*.") else "") + normalized)
        elif address := kali_imports.safe_ip(name, scope):
            names.add(address)
    result = {"sans": sorted(names)[:100]} if names else {}
    hashes = tls.get("fingerprint_hash", {})
    if isinstance(hashes, dict):
        for key, length in (("sha256", 64), ("sha1", 40), ("md5", 32)):
            raw = hashes.get(key)
            if isinstance(raw, str):
                normalized = raw.replace(":", "").lower()
                if len(normalized) == length and re.fullmatch(r"[a-f0-9]+", normalized):
                    result["certificate_" + key] = normalized
    if sha256 := pivot_value("tls_spki_sha256", tls.get("spki_sha256")):
        result["tls_spki_sha256"] = sha256
    return result


def verify_httpx_addresses(network, target, observed):
    if not observed:
        return
    try:
        ip(target)
    except ValueError:
        if network is None:
            raise ValueError("Hostname imports require the guarded resolver")
        resolved = set()
        for version in sorted({address.version for address in observed}):
            _, answers = network.dns(target, "A" if version == 4 else "AAAA", for_connection=True)
            for value in answers:
                address = ip(value)
                public_address(network.scope, target, address)
                resolved.add(address)
        if not observed <= resolved:
            raise ValueError("HTTP evidence address does not match scoped DNS")


def httpx_metadata(scope, target, text, network, known):
    observations, observed = [], set()
    for record in record_stream(text):
        for reference in (record["url"], record.get("final_url") or record["url"]):
            url = urlsplit(reference)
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
        observed.add(address)
        row = {"address": str(address), "http_status": status}
        title = record.get("title")
        if isinstance(title, str) and title:
            row["title"] = " ".join(scrub(title, known).split())[:200]
        tags = record.get("tech", [])
        if isinstance(tags, list):
            names = sorted({tag for tag in tags if isinstance(tag, str)
                            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._:+/-]{0,63}", tag)})
            if names:
                row["technologies"] = names[:40]
        row.update(certificate_metadata(record.get("tls"), scope))
        observations.append(row)
    verify_httpx_addresses(network, target, observed)
    return {"host": target, "observations": observations[:20]}


def dnsx_records(scope, target, text):
    """Project dnsx JSONL for one host. Answers are observations; nothing here opens a connection."""
    addresses = {4: set(), 6: set()}
    aliases = set()
    seen = False
    for record in record_stream(text):
        if not isinstance(record, dict):
            continue
        if clean_domain(str(record.get("host", ""))) != target:
            raise ValueError("dnsx evidence refers to a different host than the target")
        seen = True
        for key in ("a", "aaaa"):
            for value in record.get(key) or []:
                if address := kali_imports.safe_ip(value, scope):
                    addresses[ip(address).version].add(address)
        for value in record.get("cname") or []:
            if isinstance(value, str) and (name := kali_imports.safe_name(value, scope)):
                aliases.add(name)
    if not seen:
        raise ValueError(f"dnsx returned no DNS records for {target}")
    observed = sorted(addresses[4]) + sorted(addresses[6])
    return {"host": target, "a": sorted(addresses[4])[:30], "aaaa": sorted(addresses[6])[:30],
            "hostnames": sorted(aliases)[:30],
            "indicators": [{"kind": "ip", "value": value} for value in observed[:60]]}


def import_evidence(tool, scope, target, raw, *, network=None):
    """Project selected fields only. The evidence digest covers the original stream."""
    text = raw.decode("utf-8-sig")
    rows = []
    known = [value for _, value in detect(text)]
    if tool == "subfinder":
        facts = {"hostnames": approved_names(scope, target, (row.get("host") for row in record_stream(text)))}
    elif tool == "gau":
        facts = public_archive(scope, target, text)
    elif tool == "harvester":
        facts = harvester(scope, target, text)
    elif tool == "httpx":
        facts = httpx_metadata(scope, target, text, network, known)
    elif tool == "nmap":
        facts = reviewed_ports(target, text)
    elif tool == "trufflehog":
        facts, rows = kali_imports.trufflehog(text)
    elif tool == "amass":
        facts = kali_imports.amass(scope, target, text)
    elif tool == "cloud_enum":
        facts = kali_imports.cloud_enum(scope, text)
    elif tool == "dnstwist":
        facts = kali_imports.dnstwist(scope, target, text)
    elif tool == "dnsx":
        facts = dnsx_records(scope, target, text)
    else:
        raise ValueError("Unsupported import format")
    return clean_facts(facts, known), digest(raw), rows, tool


def dns_observation(network, target):
    """A record lookup through the public resolver. Passive: aliases and addresses are observations,
    with excluded names and addresses dropped. Active mode keeps the stricter scoped-chain check."""
    if network.mode == "active":
        exchange, answers = network.dns(target, "A", for_connection=True)
        for address in answers:
            public_address(network.scope, target, ip(address))
        chain = network.scoped_cname_chain(target, json_response(exchange).get("Answer", []))
        facts = {"record_type": "A", "answers": dns_facts("A", answers), "hostnames": chain[1:]}
        return observation("dns.google", exchange, facts)
    exchange, answers = network.dns(target, "A")
    rows = json_response(exchange).get("Answer", [])
    aliases = sorted({name for row in rows if row.get("type") == 5
                      and (name := kali_imports.safe_name(str(row.get("data", "")), network.scope))})
    addresses = [address for value in answers if (address := kali_imports.safe_ip(value, network.scope))]
    facts = {"record_type": "A", "answers": addresses, "hostnames": aliases[:30]}
    return observation("dns.google", exchange, facts)
