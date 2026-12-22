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
MAX_PRODUCTS = 12
MAX_LISTED = 10
# Lowercased product name as servers, httpx, nmap and CPEs print it -> (CPE vendor, CPE product) for
# applications (part "a"), or (part, CPE vendor, CPE product) where part is "o" (OS/firmware) or "a".
# "*" lets the NVD match any vendor, for products whose CPE vendor changed (nginx is under nginx and f5).
PRODUCTS = {
    # Web servers, proxies, runtimes, JS libraries and classic services
    "nginx": ("*", "nginx"), "apache": ("apache", "http_server"), "apache httpd": ("apache", "http_server"),
    "apache http server": ("apache", "http_server"), "php": ("php", "php"),
    "microsoft-iis": ("microsoft", "internet_information_services"),
    "iis": ("microsoft", "internet_information_services"),
    "iis httpd": ("microsoft", "internet_information_services"),
    "microsoft iis httpd": ("microsoft", "internet_information_services"),
    "asp.net": ("microsoft", "asp.net"),
    "openssl": ("openssl", "openssl"), "openresty": ("openresty", "openresty"), "lighttpd": ("lighttpd", "lighttpd"),
    "litespeed": ("litespeedtech", "litespeed_web_server"),
    "jetty": ("eclipse", "jetty"), "apache tomcat": ("apache", "tomcat"), "tomcat": ("apache", "tomcat"),
    "caddy": ("caddyserver", "caddy"), "envoy": ("envoyproxy", "envoy"), "gunicorn": ("gunicorn", "gunicorn"),
    "werkzeug": ("palletsprojects", "werkzeug"), "openssh": ("openbsd", "openssh"), "exim": ("exim", "exim"),
    "exim smtpd": ("exim", "exim"), "proftpd": ("proftpd", "proftpd"), "vsftpd": ("beasts", "vsftpd"),
    "mysql": ("oracle", "mysql"), "squid": ("squid-cache", "squid"), "squid http proxy": ("squid-cache", "squid"),
    "jquery": ("jquery", "jquery"), "jquery ui": ("jqueryui", "jquery_ui"), "bootstrap": ("getbootstrap", "bootstrap"),
    "wordpress": ("wordpress", "wordpress"), "drupal": ("drupal", "drupal"), "angularjs": ("angularjs", "angular.js"),
    "lodash": ("lodash", "lodash"), "moment.js": ("momentjs", "moment"),
    # Edge, VPN and network appliances (CPE part matches NIST NVD dictionary: "o" for OS/firmware, "a" for apps)
    "pan-os": ("o", "paloaltonetworks", "pan-os"),
    "globalprotect": ("o", "paloaltonetworks", "pan-os"),
    "fortios": ("o", "fortinet", "fortios"),
    "fortigate": ("o", "fortinet", "fortios"),
    "ivanti connect secure": ("a", "ivanti", "connect_secure"),
    "pulse connect secure": ("a", "ivanti", "connect_secure"),
    "citrix adc": ("a", "citrix", "netscaler_adc"),
    "netscaler": ("a", "citrix", "netscaler_adc"),
    "f5 big-ip": ("a", "f5", "big-ip_access_policy_manager"),
    "big-ip": ("a", "f5", "big-ip_access_policy_manager"),
    "cisco ios xe": ("o", "cisco", "ios_xe"),
    "cisco asa": ("o", "cisco", "adaptive_security_appliance_software"),
    "junos": ("o", "juniper", "junos"),
    "sonicos": ("o", "sonicwall", "sonicos"),
    # Modern web, API and reverse-proxy stacks (CPE part "a")
    "next.js": ("vercel", "next.js"), "nextjs": ("vercel", "next.js"),
    "nuxt": ("nuxt", "nuxt"), "nuxt.js": ("nuxt", "nuxt"),
    "react": ("*", "react"),
    "node.js": ("nodejs", "node.js"), "nodejs": ("nodejs", "node.js"),
    "express": ("expressjs", "express"),
    "fastapi": ("tiangolo", "fastapi"),
    "django": ("djangoproject", "django"),
    "flask": ("palletsprojects", "flask"),
    "spring boot": ("*", "spring_boot"), "spring": ("*", "spring_framework"),
    "rails": ("rubyonrails", "rails"), "ruby on rails": ("rubyonrails", "rails"),
    "laravel": ("laravel", "laravel"),
    "traefik": ("traefik", "traefik"),
    "haproxy": ("haproxy", "haproxy"),
    "varnish": ("varnish-cache", "varnish"),
    "kong": ("konghq", "kong"),
    # Enterprise, DevOps, databases and AI platforms (CPE part "a")
    "jenkins": ("jenkins", "jenkins"),
    "gitlab": ("gitlab", "gitlab"),
    "confluence": ("atlassian", "confluence_server"),
    "jira": ("atlassian", "jira"),
    "grafana": ("grafana", "grafana"),
    "kibana": ("elastic", "kibana"),
    "elasticsearch": ("elastic", "elasticsearch"),
    "redis": ("redis", "redis"),
    "postgresql": ("postgresql", "postgresql"),
    "mongodb": ("mongodb", "mongodb"),
    "mariadb": ("mariadb", "mariadb"),
    "keycloak": ("*", "keycloak"),
    "minio": ("minio", "minio"),
    "harbor": ("*", "harbor"),
    "argocd": ("argoproj", "argo_cd"), "argo cd": ("argoproj", "argo_cd"),
    "sonarqube": ("sonarsource", "sonarqube"),
    "teamcity": ("jetbrains", "teamcity"),
    "veeam": ("veeam", "veeam_backup_and_replication"),
    "crushftp": ("crushftp", "crushftp"),
    "moveit": ("progress", "moveit_transfer"), "moveit transfer": ("progress", "moveit_transfer"),
    "struts": ("apache", "struts"), "apache struts": ("apache", "struts"),
    "activemq": ("apache", "activemq"), "apache activemq": ("apache", "activemq"),
    "airflow": ("apache", "airflow"), "apache airflow": ("apache", "airflow"),
    "superset": ("apache", "superset"), "apache superset": ("apache", "superset"),
    "ollama": ("ollama", "ollama"),
    "mlflow": ("*", "mlflow"),
    "ray": ("*", "ray"),
    "jupyter": ("jupyter", "jupyter_notebook"), "jupyterlab": ("jupyter", "jupyterlab"),
    "n8n": ("n8n", "n8n"),
    "dify": ("langgenius", "dify"),
}
LABELS = {
    "http_server": "apache", "internet_information_services": "iis", "jquery_ui": "jquery ui",
    "litespeed_web_server": "litespeed", "angular.js": "angularjs", "moment": "moment.js",
    "connect_secure": "ivanti connect secure", "netscaler_adc": "citrix adc",
    "big-ip_access_policy_manager": "f5 big-ip", "ios_xe": "cisco ios xe",
    "adaptive_security_appliance_software": "cisco asa", "spring_boot": "spring boot",
    "spring_framework": "spring", "confluence_server": "confluence", "argo_cd": "argocd",
    "veeam_backup_and_replication": "veeam", "moveit_transfer": "moveit", "jupyter_notebook": "jupyter",
}
EDGE_PRODUCTS = frozenset({
    "pan-os",
    "fortios",
    "connect_secure",
    "netscaler_adc",
    "big-ip_access_policy_manager",
    "ios_xe",
    "adaptive_security_appliance_software",
    "junos",
    "sonicos",
})
BANNER_HEADERS = ("server", "x-powered-by", "x-generator", "via", "x-drupal-cache")
VERSION_HEADERS = {"x-aspnet-version": "asp.net", "x-jenkins": "jenkins", "x-grafana-version": "grafana"}
# major.minor at least: "Drupal 9" alone would match every 9.x CVE. OpenSSL letter releases (1.0.2k) are versions.
VERSION = re.compile(r"\d+(?:\.\d+){1,3}")
OPENSSL_VERSION = re.compile(r"\d+\.\d+\.\d+[a-z]?")
BANNER = re.compile(r"([A-Za-z][A-Za-z0-9._-]{0,39})/(\d+(?:\.\d+){1,3}[a-z]?)")
SPACE_BANNER = re.compile(r"\b([A-Za-z][A-Za-z0-9._-]*(?:\s+[A-Za-z0-9._-]+){0,3})\s+v?(\d+(?:\.\d+){1,3}[a-z]?)\b")
CPE_URI = re.compile(r"^cpe:(?:2\.3:|/)([ao]):([A-Za-z0-9._-]+):([A-Za-z0-9._-]+):([A-Za-z0-9._-]+)", re.I)
DISTRIBUTION = re.compile(r"(?i)ubuntu|debian|deb\d|centos|red ?hat|rhel|\.el\d|fedora|amzn|alpine|suse")


def cpe_spec(entry):
    """Normalize a PRODUCTS entry to (part, vendor, product)."""
    return entry if len(entry) == 3 else ("a", entry[0], entry[1])


_CPE_EXACT = {}
_CPE_BY_NAME = {}
for _alias, _entry in PRODUCTS.items():
    _, _vendor, _prod = cpe_spec(_entry)
    _CPE_EXACT.setdefault((_vendor, _prod), _alias)
    _CPE_BY_NAME.setdefault(_prod, _alias)


def version_of(product, text):
    match = (OPENSSL_VERSION if product == "openssl" else VERSION).match(text.strip())
    return match.group(0) if match else ""


def sightings(db):
    """{(product, version): {"hosts": set, "distribution": bool, "cpe": tuple}} from confirmed evidence."""
    found = {}

    def add(name, raw, host, distribution):
        key = name.strip().lower()
        if key not in PRODUCTS or not isinstance(raw, str) or not isinstance(host, str):
            return
        version = version_of(key, raw)
        if not version:
            return
        spec = cpe_spec(PRODUCTS[key])
        product = LABELS.get(spec[2], spec[2])
        row = found.setdefault((product, version), {"hosts": set(), "distribution": False, "cpe": spec})
        row["hosts"].add(host)
        row["distribution"] = row["distribution"] or distribution

    def add_text(value, host):
        if not isinstance(value, str) or not value.strip():
            return
        dist = bool(DISTRIBUTION.search(value))
        for name, raw in BANNER.findall(value):
            add(name, raw, host, dist)
        for prefix, raw in SPACE_BANNER.findall(value):
            words = prefix.split()
            for width in range(min(4, len(words)), 0, -1):
                candidate_name = " ".join(words[-width:]).lower()
                if candidate_name in PRODUCTS:
                    add(candidate_name, raw, host, dist)
                    break

    def add_cpe(value, host):
        if not isinstance(value, str):
            return
        match = CPE_URI.match(value.strip())
        if not match:
            return
        vendor, prod, raw = match.group(2).lower(), match.group(3).lower(), match.group(4)
        alias = _CPE_EXACT.get((vendor, prod)) or _CPE_EXACT.get(("*", prod)) or _CPE_BY_NAME.get(prod)
        if alias:
            add(alias, raw, host, False)

    for artifact in db.planner["artifacts"].values():
        facts = artifact.get("facts")
        if artifact.get("confidence") != "confirmed" or not isinstance(facts, dict):
            continue
        host = facts.get("host") or facts.get("ip") or facts.get("domain")
        headers = facts.get("headers")
        if isinstance(headers, dict):
            for raw_key, value in headers.items():
                if not isinstance(raw_key, str) or not isinstance(value, str):
                    continue
                key = raw_key.lower()
                if key in VERSION_HEADERS:
                    add(VERSION_HEADERS[key], value, host, bool(DISTRIBUTION.search(value)))
                    add_text(value, host)
                elif key in BANNER_HEADERS:
                    add_text(value, host)
        meta_gen = facts.get("meta_generator")
        if isinstance(meta_gen, str):
            add_text(meta_gen, host)
        elif isinstance(meta_gen, list):
            for item in meta_gen:
                add_text(item, host)
        for server in facts.get("servers") if isinstance(facts.get("servers"), list) else []:
            add_text(server, host)
        for cpe_key in ("internetdb_cpes", "cpes"):
            for item in facts.get(cpe_key) if isinstance(facts.get(cpe_key), list) else []:
                add_cpe(item, host)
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
    ranked = sorted(
        found.items(),
        key=lambda item: (0 if cpe_spec(item[1]["cpe"])[2] in EDGE_PRODUCTS else 1, -len(item[1]["hosts"]), item[0]),
    )
    chosen, skipped = ranked[:MAX_PRODUCTS], [f"{product} {version}" for (product, version), _ in ranked[MAX_PRODUCTS:]]
    key = os.getenv("NVD_API_KEY", "").strip()
    credential = key or None
    delay = KEYED_DELAY if key else DELAY
    address = network.provider_address(HOST, subject) if chosen else None
    observations, candidates, failed = [], [], []
    for index, ((product, version), row) in enumerate(chosen):
        if index:
            sleep(delay)
        part, vendor, name = cpe_spec(row["cpe"])
        cpe = f"cpe:2.3:{part}:{vendor}:{name}:{version}"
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
