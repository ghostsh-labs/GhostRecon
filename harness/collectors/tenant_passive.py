
"""Microsoft tenant metadata and posture from previously captured DNS evidence."""

import json
import re
from urllib.parse import urlsplit

from .. import takeover
from ..pivots import pivot_value
from ..recon import clean_facts, observation
from ..scope import domain
from ..secrets import detect, digest

HOST = "login.microsoftonline.com"
VERIFICATION = {
    "ms=": "microsoft", "google-site-verification=": "google",
    "atlassian-domain-verification=": "atlassian", "slack-domain-verification=": "slack",
    "docusign=": "docusign", "facebook-domain-verification=": "facebook",
    "apple-domain-verification=": "apple", "stripe-verification=": "stripe",
    "zoom-domain-verification": "zoom", "adobe-idp-site-verification=": "adobe",
    "dropbox-domain-verification=": "dropbox", "hubspot-developer-verification=": "hubspot",
    "cisco-ci-domain-verification=": "cisco", "globalsign-domain-verification=": "globalsign",
    "mongodb-site-verification=": "mongodb", "openai-domain-verification=": "openai",
    "vc-domain-verify=": "vercel", "github-domain-verification=": "github",
    "_github-challenge": "github", "anthropic-domain-verification=": "anthropic",
    "cloudflare-verify=": "cloudflare", "okta-verification=": "okta",
    "auth0-domain-verification=": "auth0", "amazonses:": "aws-ses",
    "fastly-domain-delegation-": "fastly", "datadog-domain-verification=": "datadog",
    "notion-domain-verification=": "notion", "figma-domain-verification=": "figma",
    "linear-domain-verification=": "linear", "postman-domain-verification=": "postman",
    "hackerone-domain-verification=": "hackerone", "bugcrowd-verification=": "bugcrowd",
    "workos-domain-verification=": "workos", "clerk-domain-verification=": "clerk",
    "resend-domain-verification=": "resend", "zoho-verification=": "zoho",
    "have-i-been-pwned-verification=": "hibp", "miro-verification=": "miro",
    "docker-verification=": "docker",
}
CLOUD = {"login.microsoftonline.com": "public", "login.microsoftonline.us": "us-government",
         "login.chinacloudapi.cn": "china", "sts.windows.net": "public"}


def provider(network, target):
    if network.mode != "passive":
        raise ValueError("Tenant metadata requires passive mode")
    host_ip = network.provider_address(HOST, target)
    exchange = network.fetch(HOST, host_ip, "GET", f"/{target}/.well-known/openid-configuration")
    if exchange[0] in (400, 404):
        raise ValueError(f"No Microsoft Entra tenant is registered for {target}")
    if exchange[0] != 200:
        raise ValueError(f"Microsoft tenant metadata unavailable (HTTP {exchange[0]})")
    data = json.loads(exchange[2])
    issuer = urlsplit(data["issuer"])
    segments = issuer.path.strip("/").split("/")
    tenant = pivot_value("tenant_id", segments[0]) if segments else None
    if (issuer.scheme != "https" or issuer.netloc not in CLOUD or issuer.query or issuer.fragment
            or segments[1:] not in ([], ["v2.0"]) or tenant is None):
        raise ValueError("No tenant GUID in Microsoft issuer")
    cloud = data.get("cloud_instance_name")
    environment = CLOUD.get(cloud if isinstance(cloud, str) else "", CLOUD[issuer.netloc])
    facts, sha256, _, platform = observation(
        HOST, exchange, {"host": target, "tenant_id": tenant, "cloud_environment": environment})
    return facts, sha256, [], platform


def member(name, root):
    return name == root or name.endswith("." + root)


def name_or_none(value):
    try:
        if isinstance(value, str) and value.lower().startswith("_dmarc."):
            return "_dmarc." + domain(value[7:])
        return domain(value)
    except ValueError:
        return None


def posture(raw, target, scope):
    data = json.loads(raw)
    if not isinstance(data, dict) or not isinstance(data.get("records"), list):
        raise ValueError("Expected a passive DNS evidence object")
    negative = data.get("resolution", {})
    queries = data.get("queries", [])
    if not isinstance(negative, dict) or not isinstance(queries, list):
        raise ValueError("Invalid DNS evidence metadata")
    failed = {name for value, result in negative.items()
              if result == "NXDOMAIN" and (name := name_or_none(value)) is not None}
    verification, spf, mail, ns, aliases = set(), set(), set(), set(), set()
    triage = []
    dmarc_name = "_dmarc." + target
    has_dmarc = False
    for record in data["records"]:
        raw_name = record["name"].lower().rstrip(".") if isinstance(record.get("name"), str) else ""
        name, kind, value = name_or_none(record["name"]), record["type"].upper(), record["value"]
        if kind == "TXT" and isinstance(value, str) and raw_name.startswith("_github-challenge"):
            _, _, parent = raw_name.partition(".")
            parent_domain = name_or_none(parent)
            if (parent_domain and member(parent_domain, target)
                    and not scope.excluded(raw_name) and not scope.excluded(parent_domain)):
                verification.add("github")
            continue
        if not isinstance(value, str) or not name or not member(name, target) or scope.excluded(name):
            continue
        if kind == "TXT":
            txt = "".join(re.findall(r'"([^"]*)"', value)) if value.strip().startswith('"') else value
            if name == target:
                text = txt.lower()
                verification.update(label for prefix, label in VERIFICATION.items() if text.startswith(prefix))
                if text.startswith("v=spf1 "):
                    for item in re.findall(r"(?:^|\s)[+\-~?]?include:([^\s]+)", text):
                        provider = name_or_none(item)
                        if provider and not scope.excluded(provider):
                            spf.add(provider)
            if name == dmarc_name and re.match(r"(?i)^v=dmarc1(?:\s*;|$)", txt):
                has_dmarc = True
                if re.search(r"(?i)(?:^|;)\s*p\s*=\s*none\s*(?:;|$)", txt):
                    triage.append(("weak_email_posture", {"host": target, "reason": "dmarc_monitoring_policy"}))
        elif kind in {"MX", "NS", "CNAME"}:
            destination = value.split()[-1] if value.split() else ""
            if destination == ".":
                continue
            try:
                destination = domain(destination)
            except ValueError:
                continue
            if scope.excluded(destination):
                continue
            if kind == "MX":
                mail.add(destination)
            elif kind == "NS":
                ns.add(destination)
            else:
                aliases.add((name, destination))
                service, _ = takeover.service_for(destination)
                if destination in failed and service:
                    triage.append(("dangling_dns", {"host": name, "target": destination, "service": service,
                                                    "reason": "observed_nxdomain"}))
    if not has_dmarc and not scope.excluded(dmarc_name) and any(
        name_or_none(item["name"]) == dmarc_name and item["type"].upper() == "TXT"
        and item["status"] in ("NXDOMAIN", "NODATA") for item in queries
    ):
        triage.append(("weak_email_posture", {"host": target, "reason": "dmarc_absence_observed"}))
    names = {host for pair in aliases for host in pair} | mail | ns | spf
    facts = {"host": target, "verification_providers": sorted(verification), "spf_includes": sorted(spf)[:100],
             "mx": sorted(mail)[:100], "ns": sorted(ns)[:100], "cname": sorted(aliases)[:100],
             "hostnames": sorted(names)[:100]}
    known = [value for _, value in detect(raw.decode("utf-8", errors="replace"))]
    return clean_facts(facts, known), digest(raw), clean_facts([
        {"category": category, "facts": evidence} for category, evidence in triage[:100]
    ], known)
