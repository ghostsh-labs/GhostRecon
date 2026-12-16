
"""Validate locally declared investigation boundaries before network access."""

import ipaddress
import json
import os
import re
from dataclasses import dataclass


def allow_loopback():
    """Opt-in flag for testing active recon against a local Docker demo lab on 127.0.0.1/::1.
    Always OFF by default so production SSRF/loopback protection is never weakened."""
    return os.getenv("GHOSTRECON_ALLOW_LOOPBACK") == "1"


def ip(value):
    address = ipaddress.ip_address(value)
    if isinstance(address, ipaddress.IPv6Address):
        if address.scope_id or address.sixtofour or address.teredo:
            raise ValueError("Unsupported IP address")
        return address.ipv4_mapped or address
    return address


def cidr(value):
    network = ipaddress.ip_network(value, strict=False)
    if network.version == 6 and network.prefixlen >= 96 and network.network_address.ipv4_mapped:
        return str(ipaddress.ip_network(f"{network.network_address.ipv4_mapped}/{network.prefixlen - 96}"))
    return str(network)


def domain(value):
    if not isinstance(value, str):
        raise ValueError("Expected a domain name")
    name = value.lower().removesuffix(".")
    labels = name.split(".")
    if len(name) > 253 or len(labels) < 2 or not re.fullmatch(r"[a-z][a-z0-9-]*", labels[-1]):
        raise ValueError("Expected an ASCII fully qualified domain name")
    if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels):
        raise ValueError("Invalid domain name")
    return name


def endpoint(value):
    try:
        return str(ip(value))
    except ValueError:
        return domain(value)


def seed(kind, value):
    if kind == "domain":
        return domain(value)
    if kind == "ip":
        return str(ip(value))
    if kind == "asn":
        match = re.fullmatch(r"(?i)(?:AS)?([0-9]{1,10})", value)
        if match and 0 < int(match[1]) <= 4294967295:
            return f"AS{int(match[1])}"
    if kind == "email" and re.fullmatch(r"[A-Za-z0-9._+%-]{1,64}@[^@]+", value):
        user, host = value.split("@")
        return f"{user}@{domain(host)}"
    if kind == "ioc" and re.fullmatch(r"[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}", value):
        return value.lower()
    if kind == "organization" and re.fullmatch(r"[A-Za-z0-9 .,&'()-]{1,120}", value):
        return value.strip()
    raise ValueError("Invalid investigation seed")


@dataclass(frozen=True)
class Rule:
    value: str

    def __post_init__(self):
        if "/" in self.value:
            network = ipaddress.ip_network(self.value, strict=True)
            if network.version == 6 and network.overlaps(ipaddress.ip_network("::ffff:0:0/96")):
                raise ValueError("Use IPv4 scope entries for mapped IPv4")
        elif self.value.startswith("*."):
            domain(self.value[2:])
        else:
            endpoint(self.value)

    def matches(self, host):
        if "/" in self.value:
            try:
                return ip(host) in ipaddress.ip_network(self.value, strict=True)
            except ValueError:
                return False
        if self.value.startswith("*."):
            return host.endswith("." + domain(self.value[2:]))
        return host == endpoint(self.value)


class Scope:
    def __init__(self, path):
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or set(data) != {"investigation", "allow", "exclude"}:
            raise ValueError("Invalid investigation scope schema")
        if not isinstance(data["investigation"], str) or not data["investigation"].strip():
            raise ValueError("An investigation name is required")
        for key in ("allow", "exclude"):
            if not isinstance(data[key], list) or not all(isinstance(item, str) for item in data[key]):
                raise ValueError("Scope rules must be arrays of strings")
        self.investigation = data["investigation"]
        self.allow = tuple(Rule(item) for item in data["allow"])
        self.exclude = tuple(Rule(item) for item in data["exclude"])

    def excluded(self, host):
        return any(rule.matches(host) for rule in self.exclude)

    def includes(self, host):
        return any(rule.matches(host) for rule in self.allow)

    def require(self, host):
        if self.excluded(host) or not self.includes(host):
            raise ValueError("Active destination is outside investigation scope")

    def require_address(self, host, address):
        self.require(host)
        loopback_ok = allow_loopback() and address.is_loopback and self.includes(str(address))
        if (self.excluded(str(address)) or (address.is_loopback and not loopback_ok) or address.is_link_local
                or address.is_unspecified or address.is_multicast or address.is_reserved
                or (not address.is_global and not self.includes(str(address)))):
            raise ValueError("Resolved address is outside investigation scope")
