"""Digging deeper without guessing: archived paths, robots.txt Disallow lines, mail and SPF records, origin
candidates from DNS, HEAD-only checks of data files, and session cookies that are not leaks."""

import hashlib
import json
import socket
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest

import ghostrecon
from harness import followup, recon, secrets, sweep_engine
from harness.collectors import active_probe, kali_runner
from harness.recon import Network
from harness.scope import Scope
from harness.state import Investigation, lock

TYPES = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257}
CERT_SHA = "a" * 64


@pytest.fixture
def case(tmp_path, monkeypatch):
    (tmp_path / "scope.json").write_text(json.dumps({
        "investigation": "fixture", "allow": ["example.test", "*.example.test"],
        "exclude": ["excluded.example.test", "9.9.9.9"]}))
    monkeypatch.setattr(ghostrecon, "rate_limit", lambda *args, **kwargs: lambda: None)
    monkeypatch.setattr(kali_runner, "locate", lambda name: None)
    return tmp_path


def run(case, *args):
    return ghostrecon.main(["--state-dir", str(case), *args])


def output(capsys):
    return json.loads(capsys.readouterr().out)


def record(case, source, seed, facts, kind="domain", mode="passive"):
    with lock(case):
        db = Investigation(case)
        edge = ghostrecon.pivot(db, kind, seed, source, mode)
        uid = ghostrecon.observe(db, edge, "fixture", facts,
                                 hashlib.sha256(json.dumps([source, seed, facts]).encode()).hexdigest())["artifact"]
        db.save()
    return uid


class Net:
    """Fake network: DoH answers for any record type, plus per-path responses for target hosts."""

    def __init__(self, records=None, pages=None, default=(404, [], b"not found")):
        self.records = records or {}  # (name, type) -> [data]
        self.pages = pages or {}
        self.default = default
        self.requests = []

    def __call__(self, host, address, method, path, **kwargs):
        if host == "dns.google":
            query = parse_qs(urlsplit(path).query)
            name, kind = query["name"][0].rstrip("."), query["type"][0]
            rows = [{"name": name + ".", "type": TYPES[kind], "data": value}
                    for value in self.records.get((name, kind), [])]
            known = any(owner == name for owner, _ in self.records)
            return 200, [], json.dumps({"Status": 0 if known else 3, "Answer": rows}).encode()
        self.requests.append((host, method, path))
        return self.pages.get((host, path)) or self.default


MAIL = {
    ("example.test", "MX"): ["10 mail.example.test.", "20 aspmx.l.google.com."],
    ("example.test", "TXT"): ["v=spf1 ip4:93.184.215.20 ip4:52.10.0.0/16 a:mail.example.test "
                              "include:_spf.google.com +all",
                              "google-site-verification=abc123", "facebook-domain-verification=xyz789"],
    ("example.test", "NS"): ["ns1.cloudflare.com."],
    ("_dmarc.example.test", "TXT"): ["v=DMARC1; p=none; rua=mailto:reports@example.test"],
}


# dns-records ------------------------------------------------------------------------------------

def test_dns_records_reads_mail_spf_dmarc_and_verification_tokens(case, monkeypatch, capsys):
    net = Net(MAIL)
    monkeypatch.setattr(Network, "request", net)
    assert run(case, "dns-records", "--target", "example.test") == 0
    result = output(capsys)
    assert result["spf_addresses"] == ["93.184.215.20"] and result["spf_policy"] == "pass_all"
    assert result["dmarc_policy"] == "none" and result["verification_providers"] == ["facebook", "google"]
    assert net.requests == []  # public resolver only: the domain's own servers are never contacted
    db = Investigation(case)
    facts = db.planner["artifacts"][result["artifacts"][0]]["facts"]
    assert facts["spf_networks"] == ["52.10.0.0/16"] and facts["spf_hosts"] == ["mail.example.test"]
    assert facts["mx"] == ["aspmx.l.google.com", "mail.example.test"]
    reasons = sorted(db.planner["artifacts"][row["artifact"]]["facts"]["reason"]
                     for row in db.findings["findings"].values() if row["category"] == "weak_email_posture")
    assert reasons == ["dmarc_monitoring_policy", "spf_allows_any_sender"]
    assets = sweep_engine.collect_assets(db, "example.test")
    assert "93.184.215.20" in assets["ip"] and "mail.example.test" in assets["domain"]
    assert "aspmx.l.google.com" not in assets["domain"] and "52.10.0.0" not in assets["ip"]  # ranges stay evidence


def test_dns_records_flags_a_missing_dmarc_record(case, monkeypatch, capsys):
    monkeypatch.setattr(Network, "request", Net({("example.test", "MX"): ["10 mail.example.test."]}))
    assert run(case, "dns-records", "--target", "example.test") == 0
    result = output(capsys)
    assert result["dmarc_policy"] == "missing" and result["spf_policy"] == "none"
    db = Investigation(case)
    reasons = [db.planner["artifacts"][row["artifact"]]["facts"]["reason"] for row in db.findings["findings"].values()]
    assert reasons == ["dmarc_absence_observed"]


def test_dns_records_refuses_an_excluded_domain(case, monkeypatch, capsys):
    net = Net(MAIL)
    monkeypatch.setattr(Network, "request", net)
    assert run(case, "dns-records", "--target", "excluded.example.test") == 1
    assert "excluded" in capsys.readouterr().err


# origin candidates from DNS ---------------------------------------------------------------------

def test_origin_tries_spf_senders_and_the_domains_own_mail_servers(case, monkeypatch, capsys):
    record(case, "probe", "www.example.test", {"host": "www.example.test", "address": "104.16.1.1",
                                               "certificate_sha256": CERT_SHA, "metadata_path": "/"}, mode="active")
    record(case, "dns-records", "example.test", {"host": "example.test", "spf_addresses": ["93.184.215.20"],
                                                 "mx": ["aspmx.l.google.com", "mail.example.test"]})
    net = Net({("www.example.test", "A"): ["104.16.1.1"], ("mail.example.test", "A"): ["93.184.215.30"]})
    monkeypatch.setattr(Network, "request", net)
    assert run(case, "origin", "--target", "www.example.test") == 0
    summary = output(capsys)["summary"]
    assert summary["candidates"] == [
        {"ip": "93.184.215.20", "sources": ["dns:spf"], "result": "not contacted (passive mode)"},
        {"ip": "93.184.215.30", "sources": ["dns:mx"], "result": "not contacted (passive mode)"}]
    assert summary["inputs"] == followup.origin_inputs(Investigation(case), "www.example.test")


def test_a_candidate_servers_certificate_is_not_counted_as_the_hosts_own(case):
    record(case, "origin", "www.example.test", {"host": "www.example.test", "candidate_ip": "93.184.215.20",
                                                "certificate_sha256": "b" * 64, "matches_certificate": False},
           mode="active")
    assert not followup.has_fingerprint(Investigation(case), "www.example.test")


def test_origin_is_offered_again_when_its_inputs_change(case):
    # An origin run recorded before origin kept its inputs, made before the probe saw the certificate.
    record(case, "origin", "www.example.test", {"host": "www.example.test", "cdn_fronted": True, "candidates": [],
                                                "fingerprints": {"certificate_sha256": 0, "tls_spki_sha256": 0,
                                                                 "favicon_mmh3": 0}}, mode="active")
    assert sweep_engine.refreshed_pairs(Investigation(case)) == set()
    record(case, "probe", "www.example.test", {"host": "www.example.test", "certificate_sha256": CERT_SHA},
           mode="active")
    assert sweep_engine.refreshed_pairs(Investigation(case)) == {("origin", "www.example.test")}

    # A current origin run keeps its inputs; it is offered again only once they change.
    db = Investigation(case)
    record(case, "origin", "www.example.test", {"host": "www.example.test", "cdn_fronted": True, "candidates": [],
                                                "fingerprints": {"certificate_sha256": 1, "tls_spki_sha256": 0,
                                                                 "favicon_mmh3": 0},
                                                "inputs": followup.origin_inputs(db, "www.example.test")},
           mode="active")
    assert sweep_engine.refreshed_pairs(Investigation(case)) == set()
    record(case, "dns-records", "example.test", {"host": "example.test", "spf_addresses": ["93.184.215.20"]})
    assert sweep_engine.refreshed_pairs(Investigation(case)) == {("origin", "www.example.test")}


# archive ----------------------------------------------------------------------------------------

def test_archive_facts_list_subdomains_and_only_risky_paths_without_query_strings():
    rows = [["20200101000000", "http://example.test/"],
            ["20200101000000", "http://shop.example.test/index.php?id=4"],
            ["20200101000000", "https://www.example.test/backup/site.zip?token=abc"],
            ["20200101000000", "http://old.example.test:80/db.sql"],
            ["20200101000000", "https://www.example.test/admin/login.php"],
            ["20200101000000", "https://www.example.test/blog/hello-world"],
            ["20200101000000", "https://notexample.test/admin/"],
            ["20200101000000", "https://www.example.test:8443/admin/"],
            ["bad", "https://www.example.test/.env"],
            # Crawlers provoke 404s, and /.well-known/ files are standard metadata: neither is worth a check.
            ["20200101000000", "https://www.example.test/backup.sql", "404"],
            ["20200101000000", "https://www.example.test/.well-known/assetlinks.json", "200"],
            ["20200101000000", "https://legacy.example.test/api/v1/users", "200"]]
    facts = recon.archive_facts(rows, "example.test")
    assert facts["hostnames"] == ["example.test", "legacy.example.test", "old.example.test", "shop.example.test",
                                  "www.example.test"]
    # Files that are usually backups or dumps rank first; the token in the query string is never kept.
    assert facts["url_references"] == ["https://old.example.test/db.sql", "https://www.example.test/backup/site.zip",
                                       "https://legacy.example.test/api/v1/users",
                                       "https://www.example.test/admin/login.php"]
    assert facts["archived_urls"] == len(rows)


def test_archive_queries_every_subdomain_and_turns_risky_paths_into_leads(case, monkeypatch, capsys):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [(0, 0, 0, "", ("207.241.224.2", 443))])
    seen = []

    def request(self, host, address, method, path, **kwargs):
        seen.append((host, path))
        return 200, [], json.dumps([["timestamp", "original"],
                                    ["20210101000000", "http://dev.example.test/config.yml"],
                                    ["20210101000000", "https://www.example.test/about"]]).encode()

    monkeypatch.setattr(Network, "request", request)
    assert run(case, "run", "--kind", "domain", "--seed", "example.test", "--source", "archive") == 0
    query = parse_qs(urlsplit(seen[0][1]).query)
    assert seen[0][0] == "web.archive.org" and query["url"] == ["example.test"] and query["matchType"] == ["domain"]
    db = Investigation(case)
    assets = sweep_engine.collect_assets(db, "example.test")
    assert "dev.example.test" in assets["domain"] and assets["url"] == ["https://dev.example.test/config.yml"]
    leads = sweep_engine.collect_leads(db, "example.test", set(), set())
    assert [(lead["type"], lead["target"]) for lead in leads] == [
        ("endpoint_reference", "https://dev.example.test/config.yml")]


# robots.txt -------------------------------------------------------------------------------------

def test_robots_disallow_lines_become_references_but_patterns_and_allow_lines_do_not(case):
    network = SimpleNamespace(scope=Scope(case / "scope.json"))
    body = (b"User-agent: *\nDisallow: /private/\nDisallow: /cgi-bin/\nDisallow: /*?sort=\nDisallow: /\n"
            b"Disallow: /search$\nAllow: /public/\nAllow: /api/docs\nDisallow: https://outside.test/x\n"
            b"Sitemap: https://www.example.test/sitemap.xml\n")
    names, urls = active_probe.references(network, "www.example.test", "/robots.txt", body)
    assert urls == ["https://www.example.test/api/docs", "https://www.example.test/cgi-bin/",
                    "https://www.example.test/private/"]
    facts = {"metadata_path": "/robots.txt", "url_references": urls}
    assert active_probe.exposure_references(facts) == urls
    # A sitemap lists ordinary pages, so only admin/API-style ones are kept there.
    sitemap = (b'<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
               b"<url><loc>https://www.example.test/private/</loc></url>"
               b"<url><loc>https://www.example.test/admin/</loc></url></urlset>")
    assert active_probe.references(network, "www.example.test", "/sitemap.xml", sitemap)[1] == [
        "https://www.example.test/admin/"]


# verify -----------------------------------------------------------------------------------------

def test_verify_asks_only_for_the_headers_of_a_data_file(case, monkeypatch, capsys):
    net = Net({("www.example.test", "A"): ["93.184.215.14"]}, pages={
        ("www.example.test", "/backup/site.zip"): (200, [("Content-Type", "application/zip"),
                                                         ("Content-Length", "52428800")], b"")})
    monkeypatch.setattr(Network, "request", net)
    assert run(case, "verify", "--url", "https://www.example.test/backup/site.zip", "--mode", "active") == 0
    facts = output(capsys)["facts"]
    assert net.requests == [("www.example.test", "HEAD", "/backup/site.zip")]
    assert facts["method"] == "HEAD" and facts["content_length"] == 52428800 and facts["http_status"] == 200


# session cookies --------------------------------------------------------------------------------

def test_a_session_cookie_is_recorded_as_issued_not_leaked_and_never_becomes_a_lead(case):
    assert secrets.classify("session_cookie", "pr9dQx7wLm2fr") == ("issued_session", "info", "")
    facts, sha256, rows, _ = recon.observation(
        "www.example.test", (200, [("Set-Cookie", "PHPSESSID=pr9dQx7wLm2fr; path=/")], b"<html></html>"),
        {"host": "www.example.test"})
    assert [(row["secret_type"], row["classification"], row["severity"]) for row in rows] == [
        ("session_cookie", "issued_session", "info")]
    with lock(case):
        db = Investigation(case)
        edge = ghostrecon.pivot(db, "domain", "www.example.test", "probe", "active")
        ghostrecon.observe(db, edge, "www.example.test", facts, sha256, rows)
        db.save()
    db = Investigation(case)
    # Kept on the evidence, never a finding to triage or a lead to chase.
    assert [row["secret_type"] for row in db.planner["artifacts"].values() if row.get("secret_type")] == [
        "session_cookie"]
    assert db.findings["findings"] == {}
    assert sweep_engine.collect_leads(db, "example.test", set(), set()) == []
