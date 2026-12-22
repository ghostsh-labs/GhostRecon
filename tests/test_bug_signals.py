"""Finding likely bugs without fuzzing or guessing: debug pages and listings in responses already fetched, source
maps a bundle names, API routes named in the site's own code, and known CVEs for versions already on record."""

import hashlib
import json
import socket
from urllib.parse import parse_qs, urlsplit

import pytest

import ghostrecon
from harness import sweep_engine, vulns, web_posture
from harness.collectors import active_probe, kali_runner, kali_wrappers
from harness.recon import Network
from harness.state import Investigation, lock

DJANGO_404 = (b"<html><body><h1>Page not found</h1><p>You're seeing this error because you have "
              b"<code>DEBUG = True</code> in your Django settings file.</p></body></html>")


@pytest.fixture
def case(tmp_path, monkeypatch):
    (tmp_path / "scope.json").write_text(json.dumps({
        "investigation": "fixture", "allow": ["example.test", "*.example.test"], "exclude": []}))
    monkeypatch.setattr(ghostrecon, "rate_limit", lambda *args, **kwargs: lambda: None)
    monkeypatch.setattr(kali_runner, "locate", lambda name: None)
    return tmp_path


def run(case, *args):
    return ghostrecon.main(["--state-dir", str(case), *args])


def output(capsys):
    return json.loads(capsys.readouterr().out)


def record(case, source, seed, facts, kind="domain", mode="active"):
    with lock(case):
        db = Investigation(case)
        edge = ghostrecon.pivot(db, kind, seed, source, mode)
        uid = ghostrecon.observe(db, edge, "fixture", facts,
                                 hashlib.sha256(json.dumps([source, seed, facts]).encode()).hexdigest())["artifact"]
        db.save()
    return uid


class Web:
    """Fake network: DoH A records for example.test hosts, then per-path pages, else a plain 404."""

    def __init__(self, pages, default=(404, [("Content-Type", "text/html")], b"<html>Not Found</html>")):
        self.pages = pages
        self.default = default
        self.requests = []

    def __call__(self, host, address, method, path, **kwargs):
        if host == "dns.google":
            name = parse_qs(urlsplit(path).query)["name"][0].rstrip(".")
            kind = parse_qs(urlsplit(path).query)["type"][0]
            rows = [{"name": name + ".", "type": 1, "data": "93.184.215.14"}] if kind == "A" else []
            return 200, [], json.dumps({"Status": 0, "Answer": rows}).encode()
        self.requests.append((method, path))
        for (prefix, page) in self.pages.items():
            if path == prefix or (prefix.endswith("*") and path.startswith(prefix[:-1])):
                return page
        return self.default


# Responses already fetched ----------------------------------------------------------------------

def test_posture_flags_debug_pages_and_listings_but_not_a_traceback_in_an_article():
    assert web_posture.reportable(web_posture.inspect(404, [], DJANGO_404)) == (
        "medium", "The response shows django debug: server internals an outsider should not see.")
    article = b"<pre>Traceback (most recent call last):\n  File \"app.py\", line 3</pre>"
    assert web_posture.inspect(200, [], article).get("debug_page") is None  # a blog post about Python
    assert web_posture.inspect(500, [], article)["debug_page"] == ["python_traceback"]
    listing = web_posture.inspect(200, [], b"<html><title>Index of /backup</title></html>")
    assert listing["directory_listing"] is True and web_posture.reportable(listing)[0] == "low"
    assert web_posture.reportable(web_posture.inspect(500, [], b"<h1>Whitelabel Error Page</h1>")) is None


def test_posture_records_missing_headers_weak_cookies_and_cors_without_a_finding():
    headers = [("Set-Cookie", "sid=abc; Path=/; HttpOnly"), ("Set-Cookie", "pref=1; Secure; HttpOnly; SameSite=Lax"),
               ("Access-Control-Allow-Origin", "*"), ("X-Frame-Options", "DENY")]
    posture = web_posture.inspect(200, headers, b"<html></html>")
    assert posture["missing_headers"] == ["hsts", "csp", "x_content_type_options"]
    assert posture["weak_cookies"] == [{"name": "sid", "missing": ["secure", "samesite"]}]
    assert posture["cors"] == {"allow_origin": "*", "allow_credentials": False}
    assert web_posture.reportable(posture) is None


def test_exposures_records_the_debug_404_page_once_as_a_medium_finding(case, monkeypatch, capsys):
    web = Web({"/ghostrecon-*": (404, [("Content-Type", "text/html")], DJANGO_404)},
              default=(404, [("Content-Type", "text/html")], DJANGO_404))
    monkeypatch.setattr(Network, "request", web)
    assert run(case, "exposures", "--target", "www.example.test", "--mode", "active") == 0
    result = output(capsys)
    assert len(result["debug_pages"]) == 1 and result["debug_pages"][0].startswith("/ghostrecon-")
    db = Investigation(case)
    flagged = [db.planner["artifacts"][row["artifact"]]["facts"] for row in db.findings["findings"].values()]
    assert [(facts["severity"], facts["posture"]["debug_page"]) for facts in flagged] == [("medium", ["django_debug"])]


def test_exposures_reads_the_first_error_page_when_the_not_found_page_is_clean(case, monkeypatch, capsys):
    trace = b"<pre>Traceback (most recent call last):\n  File \"/srv/app/views.py\", line 41</pre>"
    monkeypatch.setattr(Network, "request", Web({"/graphql": (500, [("Content-Type", "text/html")], trace)}))
    assert run(case, "exposures", "--target", "www.example.test", "--mode", "active") == 0
    assert output(capsys)["debug_pages"] == ["/graphql"]


def test_verify_opens_a_finding_for_a_debug_page(case, monkeypatch, capsys):
    page = b"<html><title>Whoops! There was an error.</title></html>"
    monkeypatch.setattr(Network, "request", Web({"/api/orders": (500, [("Content-Type", "text/html")], page)}))
    assert run(case, "verify", "--url", "https://www.example.test/api/orders", "--mode", "active") == 0
    result = output(capsys)
    assert result["facts"]["severity"] == "medium" and result["facts"]["posture"]["debug_page"] == ["laravel_debug"]
    assert len(result["findings"]) == 1


# Source maps and API routes the site's own code names -----------------------------------------

BUNDLE = (b'fetch("/api/v2/orders");post("/api/v2/users/delete");get(`/api/v2/session`);'
          b'load("/static/app.css");x("/graphql");y("/api/v2/${id}/items");z("https://www.example.test/admin/x")\n'
          b"//# sourceMappingURL=main.4f1a.js.map\n")
SOURCE_MAP = json.dumps({"version": 3, "mappings": "AAAA", "sources": [
    "webpack:///./src/services/billing.ts", "webpack:///./node_modules/react/index.js", "webpack:///src/admin/Panel.tsx"],
    "sourcesContent": ['const token = "ghp_' + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8" + '"; fetch("/api/internal/reports")']}).encode()


def test_api_routes_keep_same_origin_api_paths_and_drop_actions_assets_and_templates():
    assert active_probe.api_routes("www.example.test", BUNDLE.decode()) == [
        "https://www.example.test/api/v2/orders", "https://www.example.test/api/v2/session",
        "https://www.example.test/graphql"]


def test_probe_follows_a_named_source_map_and_flags_it(case, monkeypatch, capsys):
    monkeypatch.setattr(active_probe, "tls_observation", lambda network, host, address: (
        {"host": host}, "0" * 64, [], host))
    web = Web({"/": (200, [("Content-Type", "text/html"), ("Server", "nginx/1.18.0")],
                     b'<html><title>Shop</title><script src="/static/main.4f1a.js"></script></html>'),
               "/static/main.4f1a.js": (200, [("Content-Type", "application/javascript")], BUNDLE),
               "/static/main.4f1a.js.map": (200, [("Content-Type", "application/json")], SOURCE_MAP)})
    monkeypatch.setattr(Network, "request", web)
    assert run(case, "probe", "--target", "www.example.test", "--mode", "active") == 0
    assert ("GET", "/static/main.4f1a.js.map") in web.requests
    db = Investigation(case)
    maps = [row for row in db.planner["artifacts"].values() if "source_map_path" in row.get("facts", {})]
    facts = maps[0]["facts"]
    assert facts["source_files"] == 3 and facts["source_sample"] == ["src/admin/Panel.tsx", "src/services/billing.ts"]
    assert facts["severity"] == "low" and facts["disclosure"] is True
    assert "https://www.example.test/api/internal/reports" in facts["url_references"]
    categories = sorted(row["category"] for row in db.findings["findings"].values())
    assert "leaked_credential" in categories  # the token in sourcesContent, masked before storage
    assert "ghp_A1b2" not in (case / "planner.json").read_text()
    leads = {lead["target"] for lead in sweep_engine.collect_leads(db, "example.test", set(), set())}
    assert {"https://www.example.test/api/v2/orders", "https://www.example.test/api/internal/reports"} <= leads
    assert not any("delete" in lead for lead in leads)
    # The posture of the root page is on its evidence.
    root = next(row for row in db.planner["artifacts"].values() if row.get("facts", {}).get("metadata_path") == "/")
    assert "hsts" in root["facts"]["posture"]["missing_headers"]


def test_a_map_on_another_host_or_a_data_uri_is_never_fetched():
    network = None
    text = "x()\n//# sourceMappingURL=https://cdn.other.test/main.js.map\n"
    assert active_probe.source_map_target(network, "www.example.test", "/main.js", [], text) is None
    text = "x()\n//# sourceMappingURL=data:application/json;base64,eyJ9\n"
    assert active_probe.source_map_target(network, "www.example.test", "/main.js", [], text) is None
    assert active_probe.source_map_target(network, "www.example.test", "/js/main.js", [("SourceMap", "main.js.map")],
                                          "x()") == "/js/main.js.map"
    assert active_probe.source_map_target(network, "www.example.test", "/main.js", [], "x()") is None


# Known CVEs for versions on record ----------------------------------------------------------------

def nvd_reply(ids, kev=False, score=9.8):
    return json.dumps({"totalResults": len(ids), "vulnerabilities": [
        {"cve": {"id": cve, "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": score}}]},
                 **({"cisaExploitAdd": "2021-11-03"} if kev else {})}} for cve in ids]}).encode()


class NVD:
    def __init__(self, answers):
        self.answers = answers  # cpe -> (kev ids, critical ids)
        self.queries = []

    def __call__(self, host, address, method, path, *, provider_credential=None):
        assert host == "services.nvd.nist.gov" and method == "GET"
        query = parse_qs(urlsplit(path).query, keep_blank_values=True)
        self.queries.append((path, provider_credential))
        kev, critical = self.answers.get(query["virtualMatchString"][0], ([], []))
        return 200, [], nvd_reply(kev, kev=True) if "hasKev" in query else nvd_reply(critical)


def versions_case(case):
    record(case, "probe", "www.example.test", {"host": "www.example.test", "metadata_path": "/",
                                               "headers": {"server": "Apache/2.4.49 (Ubuntu)",
                                                           "x-powered-by": "PHP/8.3.6"}})
    record(case, "run-httpx", "shop.example.test", {"host": "shop.example.test", "observations": [
        {"address": "93.184.215.15", "http_status": 200, "technologies": ["jQuery UI:1.8.21", "Nginx:1.25.3", "HSTS"]}]})
    record(case, "run-nmap", "93.184.215.14", {"ip": "93.184.215.14", "services": [
        {"protocol": "tcp", "port": 22, "service": "ssh", "product": "openssh", "version": "8.2",
         "distribution_package": True}]}, kind="ip")


def test_sightings_read_banners_httpx_tags_and_nmap_versions(case):
    versions_case(case)
    found = vulns.sightings(Investigation(case))
    assert sorted(found) == [("apache", "2.4.49"), ("jquery ui", "1.8.21"), ("nginx", "1.25.3"), ("openssh", "8.2"),
                             ("php", "8.3.6")]
    assert found["apache", "2.4.49"]["distribution"] is True and found["php", "8.3.6"]["distribution"] is False
    assert found["openssh", "8.2"]["hosts"] == {"93.184.215.14"}


def test_vulns_looks_up_versions_and_opens_leads_never_confirmed_findings(case, monkeypatch, capsys):
    versions_case(case)
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [(0, 0, 0, "", ("129.6.13.50", 443))])
    monkeypatch.setattr(vulns.time, "sleep", lambda seconds: None)
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    nvd = NVD({"cpe:2.3:a:apache:http_server:2.4.49": (["CVE-2021-41773"], ["CVE-2021-41773", "CVE-2021-44790"]),
               "cpe:2.3:a:openbsd:openssh:8.2": ([], ["CVE-2023-38408"])})
    monkeypatch.setattr(Network, "request", nvd)
    assert run(case, "vulns", "--root", "example.test") == 0
    result = output(capsys)
    assert result["flagged"] == ["apache 2.4.49", "openssh 8.2"] and result["failed"] == []
    assert len(nvd.queries) == 10 and all(credential is None for _, credential in nvd.queries)
    assert not any("example.test" in path for path, _ in nvd.queries)  # only products and versions leave
    db = Investigation(case)
    leads = {db.planner["artifacts"][row["artifact"]]["facts"]["product"]: (row, db.planner["artifacts"][row["artifact"]])
             for row in db.findings["findings"].values()}
    apache, artifact = leads["apache"]
    assert apache["category"] == "vulnerable_software" and apache["status"] == "unverified"
    assert artifact["confidence"] == "inferred" and artifact["facts"]["severity"] == "high"
    assert "backported" in artifact["facts"]["note"] and artifact["facts"]["kev"] == ["CVE-2021-41773"]
    assert leads["openssh"][1]["facts"]["severity"] == "medium"
    # Nothing a recon tool could do with them, so they never become planner leads.
    assert sweep_engine.collect_leads(db, "example.test", set(), set()) == []


def test_vulns_sends_the_nvd_key_only_to_the_nvd(case, monkeypatch, capsys):
    record(case, "probe", "www.example.test", {"host": "www.example.test", "headers": {"server": "nginx/1.25.3"}})
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [(0, 0, 0, "", ("129.6.13.50", 443))])
    monkeypatch.setattr(vulns.time, "sleep", lambda seconds: None)
    monkeypatch.setenv("NVD_API_KEY", "0b3c9a2e-1111-2222-3333-444455556666")
    nvd = NVD({})
    monkeypatch.setattr(Network, "request", nvd)
    assert run(case, "vulns", "--root", "example.test") == 0
    assert [credential for _, credential in nvd.queries] == ["0b3c9a2e-1111-2222-3333-444455556666"] * 2
    monkeypatch.undo()  # the real request: the credential check runs before any connection
    network = Network(None, "passive", lambda: None)
    with pytest.raises(ValueError, match="fixed provider endpoints"):
        network.request("otx.alienvault.com", "1.1.1.1", "GET", "/rest/json/cves/2.0?x=1",
                        provider_credential="0b3c9a2e-1111-2222-3333-444455556666")


def test_vulns_needs_versions_and_runs_again_when_new_ones_appear(case, monkeypatch, capsys):
    assert run(case, "vulns", "--root", "example.test") == 1
    assert "run probe, httpx or nmap first" in capsys.readouterr().err
    record(case, "probe", "www.example.test", {"host": "www.example.test", "headers": {"server": "nginx/1.25.3"}})
    db = Investigation(case)
    record(case, "vulns", "example.test", {"looked_up": ["nginx 1.25.3"], "skipped": [], "failed": [], "flagged": [],
                                           "inputs": vulns.inputs(db)}, mode="passive")
    assert sweep_engine.refreshed_pairs(Investigation(case)) == set()
    record(case, "probe", "shop.example.test", {"host": "shop.example.test", "headers": {"server": "Apache/2.4.58"}})
    assert sweep_engine.refreshed_pairs(Investigation(case)) == {("vulns", "example.test")}


def test_nmap_keeps_only_a_known_product_and_a_parsed_version():
    raw = (b'<nmaprun><host><address addrtype="ipv4" addr="93.184.215.14"/><ports>'
           b'<port protocol="tcp" portid="22"><state state="open"/>'
           b'<service name="ssh" product="OpenSSH" version="8.2p1 Ubuntu 4ubuntu0.5"/></port>'
           b'<port protocol="tcp" portid="8080"><state state="open"/>'
           b'<service name="http" product="Acme Internal Gateway" version="secret build 7"/></port>'
           b'</ports></host></nmaprun>').decode()
    facts = kali_wrappers.reviewed_ports("93.184.215.14", raw)
    assert facts["services"] == [
        {"protocol": "tcp", "port": 22, "service": "ssh", "product": "openssh", "version": "8.2",
         "distribution_package": True},
        {"protocol": "tcp", "port": 8080, "service": "http"}]


def test_posture_flags_open_cloud_bucket_xml_and_shadow_ai_workbenches():
    s3_xml = b'<?xml version="1.0"?><ListBucketResult><Name>acme-backups</Name></ListBucketResult>'
    inspected = web_posture.inspect(200, [("Content-Type", "application/xml")], s3_xml)
    assert inspected["open_bucket_listing"] is True
    assert web_posture.reportable(inspected)[0] == "high"

    ray_html = b"<html><head><title>Ray Dashboard</title></head><body>cluster</body></html>"
    ray_posture = web_posture.inspect(200, [("Content-Type", "text/html")], ray_html)
    assert ray_posture["ai_workbench"] == ["ray_dashboard"]
    assert web_posture.reportable(ray_posture)[0] == "high"


def test_probe_discovers_modulepreload_hydration_chunks_cross_origin_bundles_and_scoped_packages(case, monkeypatch):
    monkeypatch.setattr(active_probe, "tls_observation", lambda network, host, address: (
        {"host": host}, "0" * 64, [], host))
    openai_key = "sk-proj-" + "K1l2M3n4O5p6Q7r8S9t0U1v2W3x4Y5z6"
    smap = json.dumps({
        "version": 3, "mappings": "AAAA",
        "sources": [
            "webpack:///./node_modules/@react/index.js",
            "webpack:///./node_modules/@acme-internal/auth-client/src/index.ts",
            "webpack:///./src/app.tsx",
        ],
        "sourcesContent": ["export const ok = true;"],
    }).encode()
    html = (
        b'<html><head><title>AI Portal</title>'
        b'<link rel="modulepreload" href="/assets/app.99aa.mjs">'
        b'<script src="https://cdn.example.test/static/shared.js"></script>'
        b'</head><body>'
        b'<a href="https://huggingface.co/acme-ai">Models</a>'
        b'<script>self.__next_f=[1,"/_next/static/chunks/page-chat.12ab.js"];fetch("/api/v1/chat/completions");</script>'
        b'</body></html>'
    )
    pages = {
        ("www.example.test", "/"): (200, [("Content-Type", "text/html")], html),
        ("www.example.test", "/assets/app.99aa.mjs"): (
            200, [("Content-Type", "application/javascript")], b"console.log(1)\n//# sourceMappingURL=app.99aa.mjs.map\n"),
        ("www.example.test", "/assets/app.99aa.mjs.map"): (200, [("Content-Type", "application/json")], smap),
        ("www.example.test", "/_next/static/chunks/page-chat.12ab.js"): (
            200, [("Content-Type", "application/javascript")], f'const k="{openai_key}";'.encode()),
        ("cdn.example.test", "/static/shared.js"): (
            200, [("Content-Type", "application/javascript")], b'fetch("/api/v2/models");'),
    }

    def fake_request(self, host, address, method, path, **kwargs):
        if host == "dns.google":
            name = parse_qs(urlsplit(path).query)["name"][0].rstrip(".")
            kind = parse_qs(urlsplit(path).query)["type"][0]
            rows = [{"name": name + ".", "type": 1, "data": "93.184.215.14"}] if kind == "A" else []
            return 200, [], json.dumps({"Status": 0, "Answer": rows}).encode()
        return pages.get((host, path), (404, [("Content-Type", "text/html")], b"not found"))

    monkeypatch.setattr(Network, "request", fake_request)
    assert run(case, "probe", "--target", "www.example.test", "--mode", "active") == 0
    db = Investigation(case)
    artifacts = list(db.planner["artifacts"].values())
    root = next(a["facts"] for a in artifacts if a.get("facts", {}).get("metadata_path") == "/")
    assert root["huggingface_orgs"] == ["acme-ai"]
    assert "https://www.example.test/api/v1/chat/completions" in root["url_references"]
    map_facts = next(a["facts"] for a in artifacts if "source_map_path" in a.get("facts", {}))
    assert map_facts["scoped_packages"] == ["@acme-internal/auth-client"]
    cross_facts = next(a["facts"] for a in artifacts if a.get("facts", {}).get("host") == "cdn.example.test")
    assert cross_facts["referenced_from"] == "www.example.test"
    assert "https://www.example.test/api/v2/models" in cross_facts["url_references"]
    leaked = [a for a in artifacts if a.get("secret_type") == "ai_api_key"]
    assert len(leaked) == 1 and openai_key not in (case / "planner.json").read_text()
