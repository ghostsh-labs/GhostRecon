"""Mail and policy DNS records of a domain: MX, TXT (SPF and service verification tokens), NS and DMARC.

Pure DNS-over-HTTPS through recon.Network, so the target's own servers are never contacted and exclusions
apply. These records name the mail provider and the SaaS services a domain has verified. They can also name the
real servers behind a CDN, because a small site often sends mail from the same machine that serves it. SPF
sender addresses are recorded as evidence and as candidates for the origin check. SPF ranges are listed,
never expanded or scanned.
"""

import ipaddress
import json
import re

from .collectors import tenant_passive
from .recon import json_response
from .scope import domain
from .secrets import digest

QUERIES = (("", "MX"), ("", "TXT"), ("", "NS"), ("_dmarc.", "TXT"))
STATUS = {0: "NOERROR", 3: "NXDOMAIN"}
MAX_SPF = 50
SPF_TERM = re.compile(r"^[+?~-]?(ip4|ip6|a|mx|all)(?::(\S+))?$", re.I)


def txt_value(value):
    """A TXT answer as one string, whether the resolver quoted its character-strings or not."""
    value = str(value)
    return "".join(re.findall(r'"([^"]*)"', value)) if value.strip().startswith('"') else value


def member(name, root):
    return name == root or name.endswith("." + root)


def spf_facts(records, target, scope):
    """SPF sender addresses, ranges and in-family host names from the domain's own v=spf1 record."""
    addresses, networks, hosts, policy = set(), set(), set(), "none"
    for record in records:
        if record["name"] != target or record["type"] != "TXT":
            continue
        text = txt_value(record["value"])
        if not text.lower().startswith("v=spf1 "):
            continue
        policy = "missing_all"
        for term in text.split()[1:]:
            match = SPF_TERM.match(term)
            if not match:
                continue
            mechanism, argument = match[1].lower(), match[2]
            if mechanism == "all":
                policy = {"+": "pass_all", "?": "neutral_all", "~": "softfail_all", "-": "fail_all"}.get(
                    term[0], "pass_all")
                continue
            if mechanism in ("ip4", "ip6") and argument:
                try:
                    network = ipaddress.ip_network(argument, strict=False)
                except ValueError:
                    continue
                if network.num_addresses == 1:
                    address = network.network_address
                    if address.is_global and not scope.excluded(str(address)):
                        addresses.add(str(address))
                elif network.is_global:
                    networks.add(str(network))
            elif mechanism in ("a", "mx") and argument:
                try:
                    name = domain(argument.split("/", 1)[0])
                except ValueError:
                    continue
                if member(name, target) and not scope.excluded(name):
                    hosts.add(name)
    return {"spf_addresses": sorted(addresses)[:MAX_SPF], "spf_networks": sorted(networks)[:MAX_SPF],
            "spf_hosts": sorted(hosts)[:MAX_SPF], "spf_policy": policy}


def dmarc_policy(records, target):
    """none, quarantine or reject from the domain's DMARC record; "missing" without one."""
    for record in records:
        text = txt_value(record["value"]).strip()
        if record["name"] == "_dmarc." + target and record["type"] == "TXT" and text.lower().startswith("v=dmarc1"):
            policy = re.search(r"(?i)(?:^|;)\s*p\s*=\s*([a-z]+)", text)
            return policy[1].lower() if policy else "invalid"
    return "missing"


def collect(network, target, scope):
    """Query the fixed record set and return (facts, sha256 of the raw resolver answers, exposure candidates)."""
    target = domain(target)
    records, queries, bodies = [], [], []
    for prefix, kind in QUERIES:
        name = prefix + target
        exchange, answers = network.dns(name, kind)
        status = json_response(exchange, "dns.google").get("Status")
        bodies.append(exchange[2])
        queries.append({"name": name, "type": kind,
                        "status": "NODATA" if status == 0 and not answers else STATUS.get(status, str(status))})
        records += [{"name": name, "type": kind, "value": str(value)} for value in answers]
    raw = json.dumps({"records": records, "queries": queries, "resolution": {}}).encode("utf-8")
    facts, _, candidates = tenant_passive.posture(raw, target, scope)
    spf = spf_facts(records, target, scope)
    facts.update(spf)
    facts["hostnames"] = sorted(set(facts.get("hostnames", [])) | set(spf["spf_hosts"]))[:100]
    facts["record_counts"] = {kind: sum(1 for record in records if record["type"] == kind and record["name"] == target)
                              for _, kind in QUERIES[:3]}
    facts["dmarc_policy"] = dmarc_policy(records, target)
    if spf["spf_policy"] == "pass_all":
        candidates = [*candidates, {"category": "weak_email_posture",
                                    "facts": {"host": target, "reason": "spf_allows_any_sender"}}]
    return facts, digest(b"\n".join(bodies)), candidates
