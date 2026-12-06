"""Known vulnerabilities for software versions the case already recorded, looked up in the NVD.

Nothing here contacts a target. The input is version strings GhostRecon already saw: Server and X-Powered-By
headers from probe and verify, httpx technology tags, and nmap service versions. The NVD is asked which published
CVEs list each version, and which of those are in CISA's Known Exploited Vulnerabilities catalog. Only a product
name and version leave the machine, never a target's name.

A version banner is a claim, not proof: Linux distributions backport security fixes without changing the version
string. Every match is therefore a lead to check, never a confirmed exposure.
"""

import json
import os
import re
import time
from urllib.parse import urlencode

from .recon import json_response
from .secrets import digest

HOST = "services.nvd.nist.gov"
PATH = "/rest/json/cves/2.0"
# The NVD allows 5 requests per rolling 30 s without a key and 50 with one (NVD_API_KEY).
DELAY = 6.5
KEYED_DELAY = 0.7
MAX_PRODUCTS = 8
MAX_LISTED = 10
# Lowercased product name as servers, httpx and nmap print it -> (CPE vendor, CPE product). "*" lets the NVD
# match any vendor, for products whose CPE vendor changed (nginx is listed under both nginx and f5).
PRODUCTS = {
    "nginx": ("*", "nginx"), "apache": ("apache", "http_server"), "apache httpd": ("apache", "http_server"),
    "apache http server": ("apache", "http_server"), "php": ("php", "php"),
    "microsoft-iis": ("microsoft", "internet_information_services"),
    "iis": ("microsoft", "internet_information_services"),
    "microsoft iis httpd": ("microsoft", "internet_information_services"),
    "openssl": ("openssl", "openssl"), "openresty": ("openresty", "openresty"), "lighttpd": ("lighttpd", "lighttpd"),
    "jetty": ("eclipse", "jetty"), "apache tomcat": ("apache", "tomcat"), "tomcat": ("apache", "tomcat"),
    "caddy": ("caddyserver", "caddy"), "envoy": ("envoyproxy", "envoy"), "gunicorn": ("gunicorn", "gunicorn"),
    "werkzeug": ("palletsprojects", "werkzeug"), "openssh": ("openbsd", "openssh"), "exim": ("exim", "exim"),
    "exim smtpd": ("exim", "exim"), "proftpd": ("proftpd", "proftpd"), "vsftpd": ("beasts", "vsftpd"),
    "mysql": ("oracle", "mysql"), "squid": ("squid-cache", "squid"), "squid http proxy": ("squid-cache", "squid"),
    "jquery": ("jquery", "jquery"), "jquery ui": ("jqueryui", "jquery_ui"), "bootstrap": ("getbootstrap", "bootstrap"),
    "wordpress": ("wordpress", "wordpress"), "drupal": ("drupal", "drupal"), "angularjs": ("angularjs", "angular.js"),
    "lodash": ("lodash", "lodash"), "moment.js": ("momentjs", "moment"),
}
LABELS = {"http_server": "apache", "internet_information_services": "iis", "jquery_ui": "jquery ui",
          "litespeed_web_server": "litespeed", "angular.js": "angularjs", "moment": "moment.js"}
# major.minor at least: "Drupal 9" alone would match every 9.x CVE. OpenSSL letter releases (1.0.2k) are versions.
VERSION = re.compile(r"\d+(?:\.\d+){1,3}")
OPENSSL_VERSION = re.compile(r"\d+\.\d+\.\d+[a-z]?")
BANNER = re.compile(r"([A-Za-z][A-Za-z0-9._-]{0,39})/(\d+(?:\.\d+){1,3}[a-z]?)")
DISTRIBUTION = re.compile(r"(?i)ubuntu|debian|deb\d|centos|red ?hat|rhel|\.el\d|fedora|amzn|alpine|suse")


def version_of(product, text):
    match = (OPENSSL_VERSION if product == "openssl" else VERSION).match(text.strip())
    return match.group(0) if match else ""


def sightings(db):
    """{(product, version): {"hosts": set, "distribution": bool}} from confirmed evidence."""
    found = {}

    def add(name, raw, host, distribution):
        key = name.strip().lower()
        if key not in PRODUCTS or not isinstance(raw, str) or not isinstance(host, str):
            return
        version = version_of(key, raw)
        if not version:
            return
        product = LABELS.get(PRODUCTS[key][1], PRODUCTS[key][1])
        row = found.setdefault((product, version), {"hosts": set(), "distribution": False, "cpe": PRODUCTS[key]})
        row["hosts"].add(host)
        row["distribution"] = row["distribution"] or distribution

    for artifact in db.planner["artifacts"].values():
        facts = artifact.get("facts")
        if artifact.get("confidence") != "confirmed" or not isinstance(facts, dict):
            continue
        host = facts.get("host") or facts.get("ip")
        headers = facts.get("headers")
        if isinstance(headers, dict):
            for key in ("server", "x-powered-by"):
                value = headers.get(key)
                if isinstance(value, str):
                    for name, raw in BANNER.findall(value):
                        add(name, raw, host, bool(DISTRIBUTION.search(value)))
        for row in facts.get("observations") if isinstance(facts.get("observations"), list) else []:
            tags = row.get("technologies") if isinstance(row, dict) else None
            for tag in tags if isinstance(tags, list) else []:
                if isinstance(tag, str) and ":" in tag:
                    name, _, raw = tag.rpartition(":")
                    add(name, raw, host, bool(DISTRIBUTION.search(tag)))
        for row in facts.get("services") if isinstance(facts.get("services"), list) else []:
            if isinstance(row, dict) and isinstance(row.get("product"), str):
                add(row["product"], row.get("version"), host, row.get("distribution_package") is True)
    return found


def inputs(db):
    """A digest of the product versions on record: the lookup is worth repeating when it changes."""
    return digest(json.dumps(sorted(f"{product}:{version}" for product, version in sightings(db)),
                             ensure_ascii=True).encode("ascii"))


def score(cve):
    metrics = cve.get("metrics") if isinstance(cve.get("metrics"), dict) else {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"):
        rows = metrics.get(key)
        if isinstance(rows, list) and rows and isinstance(rows[0], dict):
            value = rows[0].get("cvssData", {}).get("baseScore")
            if isinstance(value, (int, float)):
                return float(value)
    return None


def listed(data):
    rows = []
    for item in data.get("vulnerabilities", []) if isinstance(data, dict) else []:
        cve = item.get("cve") if isinstance(item, dict) else None
        if not isinstance(cve, dict) or not re.fullmatch(r"CVE-\d{4}-\d{4,7}", str(cve.get("id"))):
            continue
        row = {"id": cve["id"], "cvss": score(cve)}
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(cve.get("cisaExploitAdd"))):
            row["kev_added"] = cve["cisaExploitAdd"]
        rows.append(row)
    rows.sort(key=lambda row: (-(row["cvss"] or 0), row["id"]))
    return rows


def lookup(network, address, cpe, credential, pause):
    """KEV-listed and critical CVEs for one CPE: two NVD queries. Returns (facts, raw bodies)."""
    facts, bodies = {}, []
    for label, extra in (("kev", {"hasKev": ""}), ("critical", {"cvssV3Severity": "CRITICAL"})):
        if bodies:
            pause()
        query = urlencode({"virtualMatchString": cpe, "resultsPerPage": 20, **extra}).replace("hasKev=", "hasKev")
        exchange = network.fetch(HOST, address, "GET", f"{PATH}?{query}", provider_credential=credential)
        data = json_response(exchange, HOST)
        bodies.append(exchange[2])
        facts[label] = listed(data)[:MAX_LISTED]
        facts[f"{label}_total"] = data.get("totalResults") if isinstance(data.get("totalResults"), int) else 0
    return facts, bodies


def candidate(product, version, row, facts):
    """An inferred lead when the version has a KEV-listed or critical CVE, else None."""
    if not facts["kev"] and not facts["critical"]:
        return None
    severity = "high" if facts["kev"] else "medium"
    named = ", ".join(item["id"] for item in (facts["kev"] or facts["critical"])[:3])
    note = (f"{product} {version} is listed by {facts['kev_total']} known-exploited (CISA KEV) and "
            f"{facts['critical_total']} critical CVE(s), e.g. {named}.")
    if row["distribution"]:
        note += " The banner names a distribution package, which often carries backported fixes: check the patch level."
    return {"product": product, "version": version, "hosts": sorted(row["hosts"])[:20], "severity": severity,
            "kev": [item["id"] for item in facts["kev"]], "critical": [item["id"] for item in facts["critical"]],
            "note": note}


def collect(network, db, subject, sleep=None):
    """Look up the case's product versions. Returns (observations, candidates, summary)."""
    sleep = sleep or time.sleep
    found = sightings(db)
    ranked = sorted(found.items(), key=lambda item: (-len(item[1]["hosts"]), item[0]))
    chosen, skipped = ranked[:MAX_PRODUCTS], [f"{product} {version}" for (product, version), _ in ranked[MAX_PRODUCTS:]]
    key = os.getenv("NVD_API_KEY", "").strip()
    credential = key or None
    delay = KEYED_DELAY if key else DELAY
    address = network.provider_address(HOST, subject) if chosen else None
    observations, candidates, failed = [], [], []
    for index, ((product, version), row) in enumerate(chosen):
        if index:
            sleep(delay)
        vendor, name = row["cpe"]
        cpe = f"cpe:2.3:a:{vendor}:{name}:{version}"
        try:
            facts, bodies = lookup(network, address, cpe, credential, lambda: sleep(delay))
        except Exception as error:  # one product's failure never loses the others
            failed.append({"product": f"{product} {version}", "reason": str(error)[:160]})
            continue
        facts = {"product": product, "version": version, "cpe": cpe, "hosts": sorted(row["hosts"])[:20],
                 "distribution_package": row["distribution"], **facts}
        observations.append((facts, digest(b"\n".join(bodies))))
        lead = candidate(product, version, row, facts)
        if lead:
            candidates.append(lead)
    summary = {"looked_up": [f"{product} {version}" for (product, version), _ in chosen], "skipped": skipped,
               "failed": failed, "inputs": inputs(db),
               "flagged": [f"{item['product']} {item['version']}" for item in candidates]}
    return observations, candidates, summary
