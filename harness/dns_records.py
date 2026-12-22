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

from . import recon
from .collectors import tenant_passive
from .recon import json_response
from .scope import domain
from .secrets import digest

QUERIES = (
    ("", "MX"), ("", "TXT"), ("", "NS"), ("_dmarc.", "TXT"),
    ("_mta-sts.", "TXT"), ("_smtp._tls.", "TXT"), ("", "CAA"),
)
STATUS = {0: "NOERROR", 3: "NXDOMAIN"}
MAX_SPF = 50
MAX_SPF_INCLUDES = 20
SPF_TERM = re.compile(r"^([+?~-]?)(ip4|ip6|include|a|mx|ptr|exists|all)(?:(?::(\S+))|(/\S+))?$", re.I)
SPF_REDIRECT = re.compile(r"^redirect=(\S+)$", re.I)
SPF_LOOKUP_MECHANISMS = frozenset({"include", "a", "mx", "ptr", "exists"})
CAA_RECORD = re.compile(r'^\s*\d+\s+(issue|issuewild|iodef)\s+"?([^"]*)"?\s*$', re.I)


def txt_value(value):
    """A TXT answer as one string, whether the resolver quoted its character-strings or not."""
    value = str(value)
    return "".join(re.findall(r'"([^"]*)"', value)) if value.strip().startswith('"') else value


def member(name, root):
    return name == root or name.endswith("." + root)


def spf_domain(value):
    """Validate an SPF include/redirect target domain (allowing leading underscores like _spf.google.com)."""
    name = str(value).strip().lower().rstrip(".")
    labels = name.split(".")
    if len(name) > 253 or len(labels) < 2 or not re.fullmatch(r"[a-z][a-z0-9-]*", labels[-1]):
        return None
    if any(not re.fullmatch(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?", label) for label in labels[:-1]):
        return None
    return name


def spf_facts(records, target, scope):
    """SPF sender addresses, ranges, includes, DNS lookup count and policy from the domain's v=spf1 record(s)."""
    addresses, networks, hosts, includes = set(), set(), set(), set()
    policy, record_count, dns_lookups = "none", 0, 0
    for record in records:
        if record["name"] != target or record["type"] != "TXT":
            continue
        text = txt_value(record["value"]).strip()
        low = text.lower()
        if low != "v=spf1" and not low.startswith("v=spf1 "):
            continue
        record_count += 1
        if policy == "none":
            policy = "missing_all"
        record_lookups = 0
        for term in text.split()[1:]:
            redirect = SPF_REDIRECT.match(term)
            if redirect:
                record_lookups += 1
                inc = spf_domain(redirect.group(1))
                if inc and not scope.excluded(inc):
                    includes.add(inc)
                continue
            match = SPF_TERM.match(term)
            if not match:
                continue
            qualifier, mechanism, argument = match[1], match[2].lower(), match[3]
            if mechanism == "all":
                policy = {"+": "pass_all", "?": "neutral_all", "~": "softfail_all", "-": "fail_all"}.get(
                    qualifier, "pass_all")
                continue
            if mechanism in SPF_LOOKUP_MECHANISMS:
                record_lookups += 1
            if mechanism == "include" and argument:
                inc = spf_domain(argument)
                if inc and not scope.excluded(inc):
                    includes.add(inc)
            elif mechanism in ("ip4", "ip6") and argument:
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
        dns_lookups = max(dns_lookups, record_lookups)
    return {
        "spf_addresses": sorted(addresses)[:MAX_SPF],
        "spf_networks": sorted(networks)[:MAX_SPF],
        "spf_hosts": sorted(hosts)[:MAX_SPF],
        "spf_includes": sorted(includes)[:MAX_SPF_INCLUDES],
        "spf_dns_lookups": dns_lookups,
        "spf_record_count": record_count,
        "spf_policy": policy,
    }


def caa_facts(records, target):
    """Authorized certificate authority domains from apex CAA issue/issuewild records."""
    present, issuers = False, set()
    for record in records:
        if record["name"] != target or record["type"] != "CAA":
            continue
        present = True
        match = CAA_RECORD.match(str(record["value"]))
        if not match or match.group(1).lower() not in ("issue", "issuewild"):
            continue
        ca = match.group(2).split(";", 1)[0].strip()
        if not ca:
            continue
        try:
            issuers.add(domain(ca))
        except ValueError:
            continue
    return {"caa_present": present, "caa_issuers": sorted(issuers)[:20]}


def mta_sts_facts(records, target):
    """Parsed MTA-STS policy marker from _mta-sts.<target> TXT."""
    owner = "_mta-sts." + target
    for record in records:
        if record["name"] != owner or record["type"] != "TXT":
            continue
        text = txt_value(record["value"]).strip()
        if re.match(r"(?i)^v\s*=\s*stsv1(?:\s*;|$)", text):
            match = re.search(r"(?i)(?:^|;)\s*id\s*=\s*([A-Za-z0-9]{1,32})\s*(?:;|$)", text)
            return {"present": True, "id": match.group(1) if match else None}
    return {"present": False, "id": None}


def tls_rpt_present(records, target):
    """True when _smtp._tls.<target> publishes a v=TLSRPTv1 record with a rua= destination."""
    owner = "_smtp._tls." + target
    for record in records:
        if record["name"] != owner or record["type"] != "TXT":
            continue
        text = txt_value(record["value"]).strip()
        if re.match(r"(?i)^v\s*=\s*tlsrptv1(?:\s*;|$)", text) and re.search(r"(?i)(?:^|;)\s*rua\s*=\s*\S+", text):
            return True
    return False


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
        if kind not in recon.DNS_TYPES:
            continue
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
    facts.update(caa_facts(records, target))
    facts["mta_sts"] = mta_sts_facts(records, target)
    facts["tls_rpt"] = tls_rpt_present(records, target)
    facts["hostnames"] = sorted(set(facts.get("hostnames", [])) | set(spf["spf_hosts"]))[:100]
    facts["record_counts"] = {kind: sum(1 for record in records if record["type"] == kind and record["name"] == target)
                              for _, kind in QUERIES[:3]}
    facts["dmarc_policy"] = dmarc_policy(records, target)
    extra = []
    if spf["spf_policy"] == "pass_all":
        extra.append({"category": "weak_email_posture",
                      "facts": {"host": target, "reason": "spf_allows_any_sender"}})
    if spf["spf_dns_lookups"] > 10:
        extra.append({"category": "weak_email_posture",
                      "facts": {"host": target, "reason": "spf_too_many_lookups",
                                "spf_dns_lookups": spf["spf_dns_lookups"]}})
    if spf["spf_record_count"] > 1:
        extra.append({"category": "weak_email_posture",
                      "facts": {"host": target, "reason": "spf_multiple_records",
                                "spf_record_count": spf["spf_record_count"]}})
    if spf["spf_policy"] in ("softfail_all", "neutral_all") and facts["dmarc_policy"] in ("missing", "none"):
        extra.append({"category": "weak_email_posture",
                      "facts": {"host": target, "reason": "spf_weak_without_dmarc",
                                "spf_policy": spf["spf_policy"], "dmarc_policy": facts["dmarc_policy"]}})
    if extra:
        candidates = [*candidates, *extra]
    return facts, digest(b"\n".join(bodies)), candidates
