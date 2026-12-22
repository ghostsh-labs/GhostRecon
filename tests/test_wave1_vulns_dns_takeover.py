"""Wave 1B tests: vulns CPE part/prioritization/sightings, InternetDB cpes/vulns, takeover services,
tenant_passive delegation & 2026 TXT verifications, and DNS posture (CAA/MTA-STS/TLS-RPT/SPF)."""

import hashlib
import json
import socket
from urllib.parse import parse_qs, urlsplit

import pytest

import ghostrecon
from harness import dns_records, recon, takeover, vulns
from harness.collectors import ioc_enrich, kali_runner, tenant_passive
from harness.recon import Network
from harness.scope import Scope
from harness.state import Investigation, lock

TYPES = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257}


@pytest.fixture
def case(tmp_path, monkeypatch):
    (tmp_path / "scope.json").write_text(json.dumps({
        "investigation": "wave1b",
        "allow": ["example.test", "*.example.test"],
        "exclude": ["excluded.example.test", "9.9.9.9"],
    }))
    monkeypatch.setattr(ghostrecon, "rate_limit", lambda *args, **kwargs: lambda: None)
    monkeypatch.setattr(kali_runner, "locate", lambda name: None)
    return tmp_path


def record(case, source, seed, facts, kind="domain", mode="passive"):
    with lock(case):
        db = Investigation(case)
        edge = ghostrecon.pivot(db, kind, seed, source, mode)
        uid = ghostrecon.observe(
            db, edge, "fixture", facts,
            hashlib.sha256(json.dumps([source, seed, facts], sort_keys=True).encode()).hexdigest(),
        )["artifact"]
        db.save()
    return uid


class DoHNet:
    def __init__(self, records=None):
        self.records = records or {}
        self.queries = []

    def __call__(self, host, address, method, path, **kwargs):
        assert host == "dns.google"
        query = parse_qs(urlsplit(path).query)
        name, kind = query["name"][0].rstrip("."), query["type"][0]
        self.queries.append((name, kind))
        rows = [{"name": name + ".", "type": TYPES[kind], "data": value}
                for value in self.records.get((name, kind), [])]
        known = any(owner == name for owner, _ in self.records)
        return 200, [], json.dumps({"Status": 0 if known else 3, "Answer": rows}).encode()


# 1. harness/vulns.py ----------------------------------------------------------------------------

def test_vulns_products_catalog_size_and_os_cpe_specs():
    distinct_products = {vulns.cpe_spec(spec) for spec in vulns.PRODUCTS.values()}
    assert len(distinct_products) >= 60
    assert vulns.MAX_PRODUCTS == 12
    # OS/firmware edge appliances use CPE part "o"; application-packaged edge appliances use NIST NVD part "a"
    for key, expected in (
        ("pan-os", ("o", "paloaltonetworks", "pan-os")),
        ("globalprotect", ("o", "paloaltonetworks", "pan-os")),
        ("fortios", ("o", "fortinet", "fortios")),
        ("fortigate", ("o", "fortinet", "fortios")),
        ("ivanti connect secure", ("a", "ivanti", "connect_secure")),
        ("pulse connect secure", ("a", "ivanti", "connect_secure")),
        ("citrix adc", ("a", "citrix", "netscaler_adc")),
        ("netscaler", ("a", "citrix", "netscaler_adc")),
        ("f5 big-ip", ("a", "f5", "big-ip_access_policy_manager")),
        ("big-ip", ("a", "f5", "big-ip_access_policy_manager")),
        ("cisco ios xe", ("o", "cisco", "ios_xe")),
        ("cisco asa", ("o", "cisco", "adaptive_security_appliance_software")),
        ("junos", ("o", "juniper", "junos")),
        ("sonicos", ("o", "sonicwall", "sonicos")),
    ):
        assert vulns.cpe_spec(vulns.PRODUCTS[key]) == expected
        assert vulns.cpe_spec(vulns.PRODUCTS[key])[2] in vulns.EDGE_PRODUCTS
    # Classic 2-tuples default to part "a"
    assert vulns.cpe_spec(vulns.PRODUCTS["nginx"]) == ("a", "*", "nginx")
    assert vulns.cpe_spec(vulns.PRODUCTS["next.js"]) == ("a", "vercel", "next.js")
    assert vulns.cpe_spec(vulns.PRODUCTS["ollama"]) == ("a", "ollama", "ollama")
    assert vulns.cpe_spec(vulns.PRODUCTS["dify"]) == ("a", "langgenius", "dify")


def test_vulns_sightings_reads_extra_headers_meta_servers_and_cpes(case):
    record(case, "probe", "app.example.test", {
        "host": "app.example.test",
        "headers": {
            "x-aspnet-version": "4.0.30319",
            "x-generator": "Drupal 10.1.0 (https://www.drupal.org)",
            "x-jenkins": "2.440.1",
            "x-grafana-version": "10.2.3",
            "via": "1.1 squid/5.7, 1.1 varnish/7.4.0",
            "x-drupal-cache": "HIT",
        },
        "meta_generator": "WordPress 6.4.2",
    })
    record(case, "urlscan", "example.test", {
        "domain": "example.test",
        "servers": ["openresty/1.25.3", "LiteSpeed 6.2.1"],
    })
    record(case, "ioc-enrich", "93.184.215.14", {
        "ip": "93.184.215.14",
        "cpes": [
            "cpe:/a:igor_sysoev:nginx:1.25.3",
            "cpe:2.3:o:paloaltonetworks:pan-os:10.2.3:*:*:*:*:*:*:*",
            "cpe:/a:nginx:nginx:*",  # wildcard version ignored
        ],
        "internetdb_cpes": [
            "cpe:/o:fortinet:fortios:7.2.4",
            "cpe:/a:apache:http_server:2.4.58",
        ],
    }, kind="ip")

    found = vulns.sightings(Investigation(case))
    assert ("asp.net", "4.0.30319") in found
    assert ("drupal", "10.1.0") in found
    assert ("jenkins", "2.440.1") in found
    assert ("grafana", "10.2.3") in found
    assert ("squid", "5.7") in found
    assert ("varnish", "7.4.0") in found
    assert ("wordpress", "6.4.2") in found
    assert ("openresty", "1.25.3") in found
    assert ("litespeed", "6.2.1") in found
    assert ("nginx", "1.25.3") in found
    assert ("pan-os", "10.2.3") in found
    assert ("fortios", "7.2.4") in found
    assert ("apache", "2.4.58") in found
    assert found[("pan-os", "10.2.3")]["cpe"] == ("o", "paloaltonetworks", "pan-os")
    assert found[("fortios", "7.2.4")]["cpe"] == ("o", "fortinet", "fortios")


def test_vulns_collect_uses_os_cpe_part_and_prioritizes_edge_appliances(case, monkeypatch):
    # 13 web/app products on multiple hosts each, plus 2 OS edge appliances on 1 host each
    app_products = [
        ("nginx", "1.25.3"), ("php", "8.3.6"), ("jquery", "3.7.1"), ("bootstrap", "5.3.2"),
        ("wordpress", "6.4.2"), ("drupal", "10.1.0"), ("redis", "7.2.4"), ("postgresql", "16.1"),
        ("mongodb", "7.0.5"), ("mariadb", "11.2.2"), ("grafana", "10.2.3"), ("jenkins", "2.440.1"),
        ("gitlab", "16.8.1"),
    ]
    for prod, ver in app_products:
        for idx in range(3):
            record(case, "run-httpx", f"h{idx}.example.test", {
                "host": f"h{idx}.example.test",
                "observations": [{"technologies": [f"{prod}:{ver}"]}],
            })
    record(case, "run-httpx", "vpn.example.test", {
        "host": "vpn.example.test",
        "observations": [{"technologies": ["GlobalProtect:10.2.3", "FortiOS:7.2.4"]}],
    })

    seen_cpes = []

    def fake_request(self, host, address, method, path, *, provider_credential=None):
        query = parse_qs(urlsplit(path).query, keep_blank_values=True)
        seen_cpes.append(query["virtualMatchString"][0])
        return 200, [], json.dumps({"totalResults": 0, "vulnerabilities": []}).encode()

    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [(0, 0, 0, "", ("129.6.13.50", 443))])
    monkeypatch.setattr(Network, "request", fake_request)
    monkeypatch.delenv("NVD_API_KEY", raising=False)

    network = Network(Scope(case / "scope.json"), "passive", lambda: None)
    observations, _, summary = vulns.collect(network, Investigation(case), "example.test", sleep=lambda _: None)

    assert len(observations) == 12
    assert len(summary["looked_up"]) == 12
    assert len(summary["skipped"]) == 3
    # The two OS/appliance products MUST come first despite having only 1 host vs 3 hosts for apps.
    assert summary["looked_up"][:2] == ["fortios 7.2.4", "pan-os 10.2.3"]
    assert seen_cpes[0] == "cpe:2.3:o:fortinet:fortios:7.2.4"
    assert seen_cpes[2] == "cpe:2.3:o:paloaltonetworks:pan-os:10.2.3"
    # Applications still use cpe:2.3:a:
    assert seen_cpes[4].startswith("cpe:2.3:a:")


def test_vulns_collect_prioritizes_part_a_edge_appliances_via_edge_products(case, monkeypatch):
    # 12 multi-host web apps + 3 single-host part-"a" edge appliances (Ivanti, Citrix, F5)
    app_products = [
        ("nginx", "1.25.3"), ("php", "8.3.6"), ("jquery", "3.7.1"), ("bootstrap", "5.3.2"),
        ("wordpress", "6.4.2"), ("drupal", "10.1.0"), ("redis", "7.2.4"), ("postgresql", "16.1"),
        ("mongodb", "7.0.5"), ("mariadb", "11.2.2"), ("grafana", "10.2.3"), ("jenkins", "2.440.1"),
    ]
    for prod, ver in app_products:
        for idx in range(3):
            record(case, "run-httpx", f"h{idx}.example.test", {
                "host": f"h{idx}.example.test",
                "observations": [{"technologies": [f"{prod}:{ver}"]}],
            })
    record(case, "run-httpx", "edge.example.test", {
        "host": "edge.example.test",
        "observations": [{"technologies": [
            "Ivanti Connect Secure:22.4",
            "Citrix ADC:13.1",
            "F5 BIG-IP:17.1.0",
        ]}],
    })

    seen_cpes = []

    def fake_request(self, host, address, method, path, *, provider_credential=None):
        query = parse_qs(urlsplit(path).query, keep_blank_values=True)
        seen_cpes.append(query["virtualMatchString"][0])
        return 200, [], json.dumps({"totalResults": 0, "vulnerabilities": []}).encode()

    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [(0, 0, 0, "", ("129.6.13.50", 443))])
    monkeypatch.setattr(Network, "request", fake_request)
    monkeypatch.delenv("NVD_API_KEY", raising=False)

    network = Network(Scope(case / "scope.json"), "passive", lambda: None)
    _, _, summary = vulns.collect(network, Investigation(case), "example.test", sleep=lambda _: None)

    assert summary["looked_up"][:3] == [
        "citrix adc 13.1",
        "f5 big-ip 17.1.0",
        "ivanti connect secure 22.4",
    ]
    assert seen_cpes[0] == "cpe:2.3:a:citrix:netscaler_adc:13.1"
    assert seen_cpes[2] == "cpe:2.3:a:f5:big-ip_access_policy_manager:17.1.0"
    assert seen_cpes[4] == "cpe:2.3:a:ivanti:connect_secure:22.4"


# 2. harness/collectors/ioc_enrich.py ------------------------------------------------------------

def test_ioc_enrich_retains_sanitized_cpes_and_vulns_without_extra_requests(case, monkeypatch):
    monkeypatch.setattr(Network, "provider_address", lambda *args: recon.ip("1.1.1.1"))
    calls = []
    raw_cpes = [f"cpe:/a:vendor{i}:prod:1.0" for i in range(35)] + [
        "not-a-cpe",
        "cpe:/a:bad:prod:1.0\ninjected",
        "cpe:2.3:o:paloaltonetworks:pan-os:10.2.3:*:*:*:*:*:*:*",
    ]
    raw_vulns = [f"CVE-2024-{1000 + i}" for i in range(55)] + [
        "cve-2023-22515",
        "unprojected",
        "CVE-2024-99",
    ]

    def fake_request(self, host, address, method, path, **kwargs):
        calls.append((host, path))
        if host == "internetdb.shodan.io":
            return 200, [], json.dumps({
                "ip": "93.184.215.14",
                "ports": [443, 8443],
                "hostnames": ["vpn.example.test"],
                "tags": ["vpn"],
                "cpes": raw_cpes,
                "vulns": raw_vulns,
            }).encode()
        return 200, [], json.dumps({"data": {"prefix": "", "asns": []}}).encode()

    monkeypatch.setattr(Network, "request", fake_request)
    net = Network(Scope(case / "scope.json"), "passive", lambda: None)
    records = ioc_enrich.collect(net, "93.184.215.14", "93.184.215.14")

    # Still only 1 Shodan InternetDB call + 1 RIPE network-info call (zero extra requests)
    assert calls == [("internetdb.shodan.io", "/93.184.215.14"),
                     ("stat.ripe.net", "/data/network-info/data.json?resource=93.184.215.14")]
    facts = records[0][0]
    assert len(facts["cpes"]) == 30
    assert all(c.startswith("cpe:") and "\n" not in c for c in facts["cpes"])
    assert "not-a-cpe" not in facts["cpes"]
    assert len(facts["vulns"]) == 50
    assert "CVE-2023-22515" in facts["vulns"]
    assert "unprojected" not in facts["vulns"]
    assert "CVE-2024-99" not in facts["vulns"]


# 3. harness/takeover.py -------------------------------------------------------------------------

@pytest.mark.parametrize("host,expected", [
    ("app.vercel-dns.com", ("Vercel", "fingerprint")),
    ("demo.vercel.app", ("Vercel", "fingerprint")),
    ("api.onrender.com", ("Render", "fingerprint")),
    ("edge.fly.dev", ("Fly.io", "fingerprint")),
    ("site.pages.dev", ("Cloudflare Pages", "fingerprint")),
    ("docs.gitlab.io", ("GitLab Pages", "fingerprint")),
    ("main.d123.amplifyapp.com", ("AWS Amplify", "nxdomain")),
    ("web.azurestaticapps.net", ("Azure Static Web Apps", "nxdomain")),
    ("svc.eastus.azurecontainerapps.io", ("Azure Container Apps", "nxdomain")),
    ("edge.azurefd.net", ("Azure Front Door", "nxdomain")),
    ("gw.azure-api.net", ("Azure API Management", "nxdomain")),
    ("site.proxy-ssl.webflow.com", ("Webflow", "fingerprint")),
    ("proxy-ssl.webflow.com", ("Webflow", "fingerprint")),
    ("blog.sites.hubspot.net", ("HubSpot", "fingerprint")),
    ("sites.hubspot.net", ("HubSpot", "fingerprint")),
    ("help.custom.intercom.help", ("Intercom", "fingerprint")),
    ("custom.intercom.help", ("Intercom", "fingerprint")),
    ("support.freshdesk.com", ("Freshdesk", "fingerprint")),
    ("docs.hosting.gitbook.io", ("GitBook", "fingerprint")),
    ("hosting.gitbook.io", ("GitBook", "fingerprint")),
    ("api.readme.io", ("ReadMe", "fingerprint")),
    ("docs.mintlify.dev", ("Mintlify", "fingerprint")),
    ("site.cargocollective.com", ("Cargo", "fingerprint")),
    ("shop.kinsta.cloud", ("Kinsta", "fingerprint")),
    ("blog.domains.tumblr.com", ("Tumblr", "fingerprint")),
    ("domains.tumblr.com", ("Tumblr", "fingerprint")),
    ("news.wordpress.com", ("WordPress.com", "fingerprint")),
    ("lp.strikinglydns.com", ("Strikingly", "fingerprint")),
    ("waitlist.launchrock.com", ("LaunchRock", "fingerprint")),
    ("l10n.smartling.com", ("Smartling", "fingerprint")),
    ("notvercel.app", (None, None)),
    ("notfly.dev", (None, None)),
    ("notgithub.io", (None, None)),
    ("github.io", (None, None)),
    ("notproxy-ssl.webflow.com", (None, None)),
    ("example.com", (None, None)),
])
def test_takeover_expanded_services(host, expected):
    assert takeover.service_for(host) == expected


def test_takeover_assess_nxdomain_vs_fingerprint_new_services(case, monkeypatch):
    net = DoHNet({
        ("old.example.test", "A"): [],
        ("app.example.test", "A"): [],
    })

    def fake_request(self, host, address, method, path, **kwargs):
        query = parse_qs(urlsplit(path).query)
        name, kind = query["name"][0].rstrip("."), query["type"][0]
        if name == "old.example.test" and kind == "A":
            return 200, [], json.dumps({
                "Status": 0,
                "Answer": [{"name": "old.example.test.", "type": 5, "data": "dead.azurestaticapps.net."}],
            }).encode()
        if name == "app.example.test" and kind == "A":
            return 200, [], json.dumps({
                "Status": 0,
                "Answer": [{"name": "app.example.test.", "type": 5, "data": "demo.vercel.app."}],
            }).encode()
        if name == "dead.azurestaticapps.net":
            return 200, [], json.dumps({"Status": 3, "Answer": []}).encode()
        if name == "demo.vercel.app" and kind == "A":
            return 200, [], json.dumps({
                "Status": 0,
                "Answer": [{"name": "demo.vercel.app.", "type": 1, "data": "76.76.21.21"}],
            }).encode()
        return 200, [], json.dumps({"Status": 3, "Answer": []}).encode()

    monkeypatch.setattr(Network, "request", fake_request)
    network = Network(Scope(case / "scope.json"), "passive", lambda: None)

    dangling_facts = takeover.assess(network, "old.example.test")[0]
    assert dangling_facts["service"] == "Azure Static Web Apps"
    assert dangling_facts["classification"] == "dangling"
    assert takeover.reportable(dangling_facts) is True

    review_facts = takeover.assess(network, "app.example.test")[0]
    assert review_facts["service"] == "Vercel"
    assert review_facts["classification"] == "review"
    assert takeover.reportable(review_facts) is False


# 4. harness/collectors/tenant_passive.py --------------------------------------------------------

def test_tenant_passive_delegates_takeover_and_detects_2026_verifications(case):
    assert not hasattr(tenant_passive, "SUFFIXES")
    scope = Scope(case / "scope.json")
    raw = json.dumps({
        "records": [
            {"name": "example.test", "type": "TXT", "value": "vc-domain-verify=example.test,abc"},
            {"name": "example.test", "type": "TXT", "value": "github-domain-verification=tok1"},
            {"name": "_github-challenge-acme.example.test", "type": "TXT", "value": "secret-gh-challenge"},
            {"name": "example.test", "type": "TXT", "value": "anthropic-domain-verification=tok2"},
            {"name": "example.test", "type": "TXT", "value": "openai-domain-verification=tok3"},
            {"name": "example.test", "type": "TXT", "value": "cloudflare-verify=tok4"},
            {"name": "example.test", "type": "TXT", "value": "okta-verification=tok5"},
            {"name": "example.test", "type": "TXT", "value": "auth0-domain-verification=tok6"},
            {"name": "example.test", "type": "TXT", "value": "amazonses:tok7"},
            {"name": "example.test", "type": "TXT", "value": "fastly-domain-delegation-tok8"},
            {"name": "example.test", "type": "TXT", "value": "datadog-domain-verification=tok9"},
            {"name": "example.test", "type": "TXT", "value": "notion-domain-verification=tok10"},
            {"name": "example.test", "type": "TXT", "value": "figma-domain-verification=tok11"},
            {"name": "example.test", "type": "TXT", "value": "linear-domain-verification=tok12"},
            {"name": "example.test", "type": "TXT", "value": "postman-domain-verification=tok13"},
            {"name": "example.test", "type": "TXT", "value": "hackerone-domain-verification=tok14"},
            {"name": "example.test", "type": "TXT", "value": "bugcrowd-verification=tok15"},
            {"name": "example.test", "type": "TXT", "value": "workos-domain-verification=tok16"},
            {"name": "example.test", "type": "TXT", "value": "clerk-domain-verification=tok17"},
            {"name": "example.test", "type": "TXT", "value": "resend-domain-verification=tok18"},
            {"name": "example.test", "type": "TXT", "value": "zoho-verification=tok19"},
            {"name": "example.test", "type": "TXT", "value": "have-i-been-pwned-verification=tok20"},
            {"name": "example.test", "type": "TXT", "value": "stripe-verification=tok21"},
            {"name": "example.test", "type": "TXT", "value": "miro-verification=tok22"},
            {"name": "example.test", "type": "TXT", "value": "docker-verification=tok23"},
            {"name": "app.example.test", "type": "CNAME", "value": "abandoned.amplifyapp.com."},
            {"name": "edge.example.test", "type": "CNAME", "value": "unclaimed.azurefd.net."},
            {"name": "safe.example.test", "type": "CNAME", "value": "unregistered.other-domain.net."},
        ],
        "resolution": {
            "abandoned.amplifyapp.com": "NXDOMAIN",
            "unclaimed.azurefd.net": "NXDOMAIN",
            "unregistered.other-domain.net": "NXDOMAIN",
        },
        "queries": [],
    }).encode()

    facts, _, candidates = tenant_passive.posture(raw, "example.test", scope)
    expected_providers = sorted({
        "vercel", "github", "anthropic", "openai", "cloudflare", "okta", "auth0", "aws-ses",
        "fastly", "datadog", "notion", "figma", "linear", "postman", "hackerone", "bugcrowd",
        "workos", "clerk", "resend", "zoho", "hibp", "stripe", "miro", "docker",
    })
    assert facts["verification_providers"] == expected_providers
    assert "secret-gh-challenge" not in json.dumps(facts)
    dangling = [(c["facts"]["host"], c["facts"]["target"], c["facts"]["service"])
                for c in candidates if c["category"] == "dangling_dns"]
    assert dangling == [
        ("app.example.test", "abandoned.amplifyapp.com", "AWS Amplify"),
        ("edge.example.test", "unclaimed.azurefd.net", "Azure Front Door"),
    ]


def test_tenant_passive_respects_wildcard_exclusion_on_github_challenge_raw_name(tmp_path):
    scope_path = tmp_path / "scope.json"
    scope_path.write_text(json.dumps({
        "investigation": "gh-excl",
        "allow": ["example.test", "*.example.test"],
        "exclude": ["*.sub.example.test"],
    }))
    scope = Scope(scope_path)
    raw = json.dumps({
        "records": [
            {"name": "_github-challenge-acme.sub.example.test", "type": "TXT", "value": "tok-excluded"},
        ],
        "resolution": {},
        "queries": [],
    }).encode()
    facts, _, _ = tenant_passive.posture(raw, "example.test", scope)
    assert "github" not in facts["verification_providers"]


# 5. harness/dns_records.py ----------------------------------------------------------------------

def test_dns_records_parses_caa_mta_sts_tls_rpt_and_spf_includes(case, monkeypatch):
    monkeypatch.setitem(recon.DNS_TYPES, "CAA", 257)
    net = DoHNet({
        ("example.test", "MX"): ["10 mail.example.test."],
        ("example.test", "TXT"): [
            "v=spf1 ip4:93.184.215.20 a:mail.example.test mx include:_spf.google.com "
            "redirect=spf.mail.test -all",
        ],
        ("example.test", "NS"): ["ns1.example.test."],
        ("_dmarc.example.test", "TXT"): ["v=DMARC1; p=reject; rua=mailto:dmarc@example.test"],
        ("_mta-sts.example.test", "TXT"): ['"v=STSv1; id=20260401T120000;"'],
        ("_smtp._tls.example.test", "TXT"): ['"v=TLSRPTv1; rua=mailto:tlsrpt@example.test"'],
        ("example.test", "CAA"): [
            '0 issue "letsencrypt.org"',
            '0 issuewild "digicert.com; accounturi=https://acme.digicert.com/v2"',
            '0 iodef "mailto:security@example.test"',
        ],
    })
    monkeypatch.setattr(Network, "request", net)
    scope = Scope(case / "scope.json")
    facts, _, candidates = dns_records.collect(Network(scope, "passive", lambda: None), "example.test", scope)

    assert ("example.test", "CAA") in net.queries
    assert ("_mta-sts.example.test", "TXT") in net.queries
    assert ("_smtp._tls.example.test", "TXT") in net.queries
    assert facts["caa_present"] is True
    assert facts["caa_issuers"] == ["digicert.com", "letsencrypt.org"]
    assert facts["mta_sts"] == {"present": True, "id": "20260401T120000"}
    assert facts["tls_rpt"] is True
    assert facts["spf_record_count"] == 1
    assert facts["spf_dns_lookups"] == 4  # a + mx + include + redirect
    assert facts["spf_includes"] == ["_spf.google.com", "spf.mail.test"]
    assert candidates == []


def test_dns_records_spf_deep_analysis_flags_permerrors_and_weak_without_dmarc(case, monkeypatch):
    monkeypatch.setitem(recon.DNS_TYPES, "CAA", 257)
    scope = Scope(case / "scope.json")
    includes = " ".join(f"include:s{i}.mail.test" for i in range(11))
    net = DoHNet({
        ("example.test", "MX"): ["10 mail.example.test."],
        ("example.test", "TXT"): [
            f"v=spf1 {includes} ~all",
            "v=spf1 ip4:93.184.215.20 ~all",
        ],
        ("example.test", "NS"): ["ns1.example.test."],
        ("_dmarc.example.test", "TXT"): ["v=DMARC1; p=none"],
    })
    monkeypatch.setattr(Network, "request", net)
    facts, _, candidates = dns_records.collect(Network(scope, "passive", lambda: None), "example.test", scope)

    assert facts["spf_dns_lookups"] == 11
    assert facts["spf_record_count"] == 2
    assert facts["spf_policy"] == "softfail_all"
    assert facts["dmarc_policy"] == "none"
    assert facts["caa_present"] is False and facts["caa_issuers"] == []
    assert facts["mta_sts"] == {"present": False, "id": None}
    assert facts["tls_rpt"] is False
    reasons = sorted(c["facts"]["reason"] for c in candidates if c["category"] == "weak_email_posture")
    assert reasons == [
        "dmarc_monitoring_policy",
        "spf_multiple_records",
        "spf_too_many_lookups",
        "spf_weak_without_dmarc",
    ]


def test_dns_records_softfail_with_enforced_dmarc_is_not_flagged_weak(case, monkeypatch):
    monkeypatch.setitem(recon.DNS_TYPES, "CAA", 257)
    scope = Scope(case / "scope.json")
    includes = " ".join(f"include:s{i}.mail.test" for i in range(10))  # exactly 10 is RFC-legal
    net = DoHNet({
        ("example.test", "TXT"): [f"v=spf1 {includes} ~all"],
        ("_dmarc.example.test", "TXT"): ["v=DMARC1; p=quarantine"],
    })
    monkeypatch.setattr(Network, "request", net)
    facts, _, candidates = dns_records.collect(Network(scope, "passive", lambda: None), "example.test", scope)

    assert facts["spf_dns_lookups"] == 10
    assert facts["spf_record_count"] == 1
    assert candidates == []


def test_dns_records_neutral_all_with_missing_dmarc_flags_weak_without_dmarc(case, monkeypatch):
    monkeypatch.setitem(recon.DNS_TYPES, "CAA", 257)
    scope = Scope(case / "scope.json")
    net = DoHNet({
        ("example.test", "TXT"): ["v=spf1 ptr exists:%{i}.spf.example.test ?all"],
    })
    monkeypatch.setattr(Network, "request", net)
    facts, _, candidates = dns_records.collect(Network(scope, "passive", lambda: None), "example.test", scope)

    assert facts["spf_dns_lookups"] == 2  # ptr + exists
    assert facts["spf_policy"] == "neutral_all"
    assert facts["dmarc_policy"] == "missing"
    reasons = sorted(c["facts"]["reason"] for c in candidates if c["category"] == "weak_email_posture")
    assert reasons == ["dmarc_absence_observed", "spf_weak_without_dmarc"]
