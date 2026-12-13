import base64
import hashlib
import json
from urllib.parse import parse_qs, urlsplit

import pytest

import ghostrecon
from harness import orgs, recon, sweep_engine
from harness.collectors import kali_runner
from harness.pivots import certificate_pivots
from harness.recon import Network
from harness.scope import Scope, ip
from harness.state import Investigation, lock
from harness.sweep_store import SweepStore

# Throwaway self-signed certificate for www.example.test (P-256), so origin checks parse real DER.
DER = base64.b64decode(
    "MIIBijCCATGgAwIBAgIURXqbWZNPtGNcBoXUJ07x9h0y8/QwCgYIKoZIzj0EAwIwGzEZMBcGA1UEAwwQd3d3LmV4YW1wbGUudGVzdDAeFw0y"
    "NjEyMDMxMDE1MDdaFw0zNjExMzAxMDE1MDdaMBsxGTAXBgNVBAMMEHd3dy5leGFtcGxlLnRlc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNC"
    "AATaDtB0ZrvS0uKUKCKE8FWRneSv09BfgT3GPuuhgA0oKAsFrRkUUnwuCcHd0pTjUaewhqXMqjyUIiNicvd6VxnAo1MwUTAdBgNVHQ4EFgQU"
    "2trDRwwpITHkSsz0Ys3lUoTDISAwHwYDVR0jBBgwFoAU2trDRwwpITHkSsz0Ys3lUoTDISAwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQD"
    "AgNHADBEAiBQaJT7legPc/MsQfpHYx4KUB/rLvsFxSSR3ZqCkMIXbgIgPLCoj4894gf7I1AZRyQJ7EGbkMkRgLhULxQrV34oZXo=")
CERT_SHA = hashlib.sha256(DER).hexdigest()
SECRET = "Zq7vR2mK9xLp4Tn8Ws3Yb6Hc"
CATCH_ALL = b"<html><body>" + b"Nothing to see here. " * 40 + b"</body></html>"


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


class Web:
    """Fake network: DoH answers (with optional CNAMEs) plus per-path responses for target hosts."""

    def __init__(self, answers=None, cnames=None, pages=None, default=(404, [], b"not found")):
        self.answers = answers or {}
        self.cnames = cnames or {}
        self.pages = pages or {}
        self.default = default
        self.requests = []

    def __call__(self, host, address, method, path, **kwargs):
        if host == "dns.google":
            name = parse_qs(urlsplit(path).query)["name"][0].rstrip(".")
            rows = []
            target = name
            if name in self.cnames:
                target = self.cnames[name]
                rows.append({"name": name + ".", "type": 5, "data": target + "."})
            rows += [{"name": target + ".", "type": 1, "data": value} for value in self.answers.get(target, [])]
            return 200, [], json.dumps({"Status": 0 if rows else 3, "Answer": rows}).encode()
        self.requests.append((host, str(address), method, path))
        page = self.pages.get((host, path)) or self.pages.get(path)
        if page is None and path.startswith("/ghostrecon-"):
            page = self.pages.get("baseline")
        return page or self.default


def record(case, source, seed, facts, kind="domain", mode="active", platform="fixture"):
    with lock(case):
        db = Investigation(case)
        edge = ghostrecon.pivot(db, kind, seed, source, mode)
        uid = ghostrecon.observe(db, edge, platform, facts,
                                 hashlib.sha256(json.dumps([source, seed, facts]).encode()).hexdigest())["artifact"]
        db.save()
    return uid


# verify ----------------------------------------------------------------------------------------

def test_verify_records_status_title_auth_wall_and_masks_body(case, monkeypatch, capsys):
    page = (b"<html><head><title>Admin console</title></head><body><form action='/login'>"
            b"<input type='password' name='pw'></form><script>var token = '" + SECRET.encode() + b"';</script>")
    web = Web({"www.example.test": ["93.184.215.14"]},
              pages={("www.example.test", "/admin"): (200, [("Content-Type", "text/html; charset=utf-8"),
                                                            ("Strict-Transport-Security", "max-age=63072000")], page)})
    monkeypatch.setattr(Network, "request", web)
    assert run(case, "verify", "--url", "https://www.example.test/admin") == 1
    assert "pass --mode active" in capsys.readouterr().err
    assert run(case, "verify", "--url", "https://www.example.test/admin", "--mode", "active") == 0
    result = output(capsys)
    facts = result["facts"]
    assert facts["http_status"] == 200 and facts["title"] == "Admin console" and facts["auth_wall"] is True
    assert facts["content_type"] == "text/html" and "strict-transport-security" in facts["headers"]
    assert SECRET not in json.dumps(facts) and len(result["findings"]) == 1
    assert web.requests == [("www.example.test", "93.184.215.14", "GET", "/admin")]
    assert SECRET not in (case / "planner.json").read_text()


def test_verify_records_redirects_without_following_them(case, monkeypatch, capsys):
    web = Web({"www.example.test": ["93.184.215.14"]},
              pages={("www.example.test", "/old"): (302, [("Location", "https://evil.test/landing")], b"")})
    monkeypatch.setattr(Network, "request", web)
    assert run(case, "verify", "--url", "https://www.example.test/old", "--mode", "active") == 0
    facts = output(capsys)["facts"]
    assert facts["redirect_location"] == "https://evil.test/landing"
    assert [request[0] for request in web.requests] == ["www.example.test"]


@pytest.mark.parametrize(("url", "reason"), [
    ("https://outside.test/admin", "outside investigation scope"),
    ("https://excluded.example.test/", "outside investigation scope"),
    ("http://www.example.test/admin", "https:// URL"),
    ("https://www.example.test/search?q=1", "query string"),
    ("https://user:pw@www.example.test/", "credentials"),
    ("https://www.example.test:8443/", "port 443"),
])
def test_verify_refuses_out_of_scope_and_unsafe_urls_before_any_request(case, monkeypatch, capsys, url, reason):
    web = Web({"www.example.test": ["93.184.215.14"], "outside.test": ["1.1.1.1"]})
    monkeypatch.setattr(Network, "request", web)
    assert run(case, "verify", "--url", url, "--mode", "active") == 1
    assert reason in capsys.readouterr().err
    assert web.requests == []


def test_verify_refuses_a_cname_chain_that_leaves_scope(case, monkeypatch, capsys):
    web = Web({"cdn.evil.test": ["1.1.1.1"]}, cnames={"www.example.test": "cdn.evil.test"})
    monkeypatch.setattr(Network, "request", web)
    assert run(case, "verify", "--url", "https://www.example.test/", "--mode", "active") == 1
    error = capsys.readouterr().err
    assert "www.example.test is an alias for cdn.evil.test, which is outside investigation scope" in error
    assert "only if your authorization covers that service" in error and web.requests == []
    assert web.requests == []


# exposures -------------------------------------------------------------------------------------

def test_exposures_finds_real_files_suppresses_soft_404_and_never_stores_secret_values(case, monkeypatch, capsys):
    catch_all = (200, [("Content-Type", "text/html")], CATCH_ALL)
    web = Web({"www.example.test": ["93.184.215.14"]}, default=catch_all, pages={
        "baseline": catch_all,
        "/.git/HEAD": (200, [("Content-Type", "text/plain")], b"ref: refs/heads/main\n"),
        "/.env": (200, [("Content-Type", "text/plain")], b"DB_PASSWORD=hunter2hunter2xyz\nAPI_KEY=" + SECRET.encode()),
        "/swagger.json": (200, [("Content-Type", "application/json")], b'{"swagger": "2.0", "info": {}}'),
        "/.well-known/jwks.json": (200, [("Content-Type", "application/json")], b'{"keys": []}'),
        "/actuator/health": (404, [], b""),
    })
    monkeypatch.setattr(Network, "request", web)
    assert run(case, "exposures", "--target", "www.example.test", "--mode", "active") == 0
    result = output(capsys)
    paths = [request[3] for request in web.requests]
    assert paths[0].startswith("/ghostrecon-") and len(paths) == 1 + len(ghostrecon.followup.EXPOSURE_PATHS)
    assert set(result["exposed"]) == {"/.git/HEAD", "/.env", "/swagger.json", "/.well-known/jwks.json"}
    assert {row["path"] for row in result["responses"]} == set(result["exposed"])  # catch-all pages dropped
    db = Investigation(case)
    exposed = [row for row in db.findings["findings"].values() if row["category"] == "exposed_service"]
    assert len(exposed) == 3  # jwks is informational
    env = next(artifact for artifact in db.planner["artifacts"].values()
               if isinstance(artifact.get("facts"), dict) and artifact["facts"].get("path") == "/.env")
    assert env["facts"]["variables"] == ["API_KEY", "DB_PASSWORD"] and "preview" not in env["facts"]
    stored = (case / "planner.json").read_text()
    assert "hunter2" not in stored and SECRET not in stored


def test_exposures_requires_scope_before_connecting(case, monkeypatch, capsys):
    web = Web({"outside.test": ["1.1.1.1"]})
    monkeypatch.setattr(Network, "request", web)
    assert run(case, "exposures", "--target", "outside.test", "--mode", "active") == 1
    assert "outside investigation scope" in capsys.readouterr().err and web.requests == []


# origin ----------------------------------------------------------------------------------------

def origin_case(case):
    record(case, "probe", "www.example.test", {"host": "www.example.test", "address": "104.16.1.1",
                                               "certificate_sha256": CERT_SHA, "metadata_path": "/"})
    record(case, "run-httpx", "legacy.example.test", {"host": "legacy.example.test", "observations": [
        {"address": "8.8.4.4", "certificate_sha256": CERT_SHA, "http_status": 200}]})
    for address in ("10.0.0.5", "9.9.9.9"):  # private, and excluded by scope
        record(case, "run-httpx", f"h{address[0]}.example.test", {"host": "x", "observations": [
            {"address": address, "certificate_sha256": CERT_SHA}]})


def test_origin_passive_lists_candidates_without_contacting_them(case, monkeypatch, capsys):
    origin_case(case)
    monkeypatch.setattr(Network, "request", Web({"www.example.test": ["104.16.1.1"]}))
    monkeypatch.setattr(Network, "tls_certificate", lambda *args: pytest.fail("contacted a candidate"))
    assert run(case, "origin", "--target", "www.example.test") == 0
    summary = output(capsys)["summary"]
    assert summary["cdn_fronted"] is True and summary["resolved"] == ["104.16.1.1"]
    assert summary["candidates"] == [{"ip": "8.8.4.4", "sources": ["case:certificate_sha256"],
                                      "result": "not contacted (passive mode)"}]


def test_origin_active_confirms_by_sni_handshake(case, monkeypatch, capsys):
    origin_case(case)
    monkeypatch.setattr(Network, "request", Web({"www.example.test": ["104.16.1.1"]}))
    handshakes = []

    def tls_certificate(self, host, address):
        handshakes.append((host, str(address), self.mode))
        self.require_active(host)
        self.scope.require_address(host, address)
        return {}, DER, "TLSv1.3"

    monkeypatch.setattr(Network, "tls_certificate", tls_certificate)
    assert run(case, "origin", "--target", "www.example.test", "--mode", "active") == 0
    result = output(capsys)
    assert handshakes == [("www.example.test", "8.8.4.4", "active")]
    assert result["summary"]["candidates"][0]["result"] == "serves the target's certificate"
    db = Investigation(case)
    confirmed = next(a for a in db.planner["artifacts"].values()
                     if isinstance(a.get("facts"), dict) and a["facts"].get("candidate_ip") == "8.8.4.4")
    assert confirmed["facts"]["matches_certificate"] is True
    assert confirmed["facts"]["tls_spki_sha256"] == certificate_pivots(DER)["tls_spki_sha256"]
    assert confirmed["sha256_of_evidence"] == CERT_SHA
    assert any(row["category"] == "exposed_service" for row in db.findings["findings"].values())


def test_origin_requires_scope_for_active_confirmation(case, capsys):
    assert run(case, "origin", "--target", "outside.test", "--mode", "active") == 1
    assert "outside investigation scope" in capsys.readouterr().err


# github-pivot ----------------------------------------------------------------------------------

def test_github_pivot_only_follows_orgs_from_evidence_and_skips_vendors(case, monkeypatch, capsys):
    assert run(case, "github-pivot", "--org", "cloudflare") == 1
    assert "common third-party vendor" in capsys.readouterr().err
    assert run(case, "github-pivot", "--org", "someone-else") == 1
    assert "not found in this case's confirmed evidence" in capsys.readouterr().err

    record(case, "probe", "example.test", {"host": "example.test", "metadata_path": "/",
                                           "github_orgs": ["acme-corp"]})

    def request(self, host, address, method, path, **kwargs):
        assert host == "api.github.com" and path.startswith("/orgs/acme-corp/repos")
        return 200, [], json.dumps([{"name": "site", "private": False, "fork": False},
                                    {"name": "infra", "private": False, "fork": False}]).encode()

    monkeypatch.setattr(Network, "provider_address", lambda *args: ip("140.82.112.6"))
    monkeypatch.setattr(Network, "request", request)
    assert run(case, "github-pivot", "--org", "acme-corp") == 0
    result = output(capsys)
    assert result["repositories"] == ["site", "infra"]
    assert result["trufflehog"] == [{"skipped": "trufflehog is not installed (sudo apt install trufflehog)"}]
    assert ("github_pivot", "acme-corp") in sweep_engine.pivot_pairs(Investigation(case))


def test_homepage_github_links_become_org_assets():
    page = ('<a href="https://github.com/acme-corp">code</a> <a href="https://github.com/cloudflare/x">cf</a>'
            '<script src="https://github.com/acme-corp/site/raw/x.js"></script> https://github.com/features')
    assert orgs.github_orgs(page) == ["acme-corp"]


# leads and the analyst evidence gate ------------------------------------------------------------

def test_planner_receives_leads_and_lead_ids_are_validated(case):
    root = record(case, "probe", "www.example.test", {
        "host": "www.example.test", "address": "104.16.1.1", "http_status": 200, "metadata_path": "/robots.txt",
        "url_references": ["https://www.example.test/admin"], "github_orgs": ["acme-corp"]})
    with lock(case):
        db = Investigation(case)
        edge = db.planner["artifacts"][root]["pivot"]
        ghostrecon.record_probe_references(db, edge, db.planner["artifacts"][root]["facts"], root)
        db.save()
    replies = iter([None, json.dumps([])])
    payloads = []

    def engine(name, payload):
        payloads.append(payload)
        if len(payloads) == 1:
            leads = {lead["type"]: lead["lead_id"] for lead in payload["leads"]}
            return json.dumps([
                {"tool": "verify", "target": "https://www.example.test/admin", "lead_id": leads["endpoint_reference"]},
                {"tool": "github_pivot", "target": "acme-corp", "lead_id": "not-a-lead"}])
        return next(replies) or "[]"

    calls = []
    cfg = sweep_engine.SweepConfig(directory=case, named=False, scope=Scope(case / "scope.json"),
                                   seed_kind="domain", seed_value="example.test", mode="active", analyze=False)
    sweep_engine.run_sweep(cfg, execute=lambda argv: calls.append(argv) or {"artifacts": []},
                           describe=ghostrecon.describe_error, invoke=engine)
    types = [lead["type"] for lead in payloads[0]["leads"]]
    assert types[:3] == ["endpoint_reference", "cdn_fronted_host", "org_reference"]
    endpoint = payloads[0]["leads"][0]
    assert endpoint["target"] == "https://www.example.test/admin"
    assert len(endpoint["source_artifact_sha256"]) == 64
    assert calls == [["verify", "--url", "https://www.example.test/admin", "--mode", "active"],
                     ["github-pivot", "--org", "acme-corp", "--root", "example.test"]]
    rows = SweepStore(case).activity_since(0, 500)
    intents = [row["summary"] for row in rows if row["kind"] == "intent"]
    assert f"[lead {endpoint['lead_id']}]" in intents[0] and "[lead" not in intents[1]
    assert any("Ignored unknown lead_id 'not-a-lead'" in row["summary"] for row in rows)


# takeover --------------------------------------------------------------------------------------

def test_takeover_flags_a_dangling_cname_to_an_unclaimed_service(case, monkeypatch, capsys):
    # www.example.test is a CNAME to a Heroku app that no longer resolves (NXDOMAIN).
    web = Web(cnames={"www.example.test": "ghost-recon-demo.herokuapp.com"})
    monkeypatch.setattr(Network, "request", web)
    assert run(case, "takeover", "--target", "www.example.test") == 0
    result = output(capsys)
    assert result["classification"] == "dangling" and result["service"] == "Heroku"
    assert result["cname_target"] == "ghost-recon-demo.herokuapp.com"
    assert len(result["findings"]) == 1
    db = Investigation(case)
    assert next(iter(db.findings["findings"].values()))["category"] == "dangling_dns"
    assert web.requests == []  # pure DNS: the host and the service are never contacted


def test_takeover_treats_a_resolving_service_target_as_claimed(case, monkeypatch, capsys):
    web = Web({"ghost-recon-demo.herokuapp.com": ["50.19.1.1"]},
              cnames={"www.example.test": "ghost-recon-demo.herokuapp.com"})
    monkeypatch.setattr(Network, "request", web)
    assert run(case, "takeover", "--target", "www.example.test") == 0
    result = output(capsys)
    assert result["classification"] == "claimed" and result["findings"] == []


def test_takeover_flags_a_fingerprint_service_for_manual_review_without_a_finding(case, monkeypatch, capsys):
    # GitHub Pages keeps resolving even when the account is released, so DNS alone cannot confirm it.
    web = Web({"acme-docs.github.io": ["185.199.108.153"]},
              cnames={"www.example.test": "acme-docs.github.io"})
    monkeypatch.setattr(Network, "request", web)
    assert run(case, "takeover", "--target", "www.example.test") == 0
    result = output(capsys)
    assert result["classification"] == "review" and result["service"] == "GitHub Pages"
    assert result["findings"] == []


def test_takeover_ignores_a_cname_to_an_ordinary_host(case, monkeypatch, capsys):
    web = Web({"edge.example.test": ["93.184.215.14"]}, cnames={"www.example.test": "edge.example.test"})
    monkeypatch.setattr(Network, "request", web)
    assert run(case, "takeover", "--target", "www.example.test") == 0
    result = output(capsys)
    assert result["classification"] == "none" and result["findings"] == []


class StatusWeb(Web):
    """Web whose DoH answer for chosen names is a fixed status with no rows (0 = NODATA, 2 = SERVFAIL)."""

    def __init__(self, statuses, **kwargs):
        super().__init__(**kwargs)
        self.statuses = statuses

    def __call__(self, host, address, method, path, **kwargs):
        if host == "dns.google":
            name = parse_qs(urlsplit(path).query)["name"][0].rstrip(".")
            if name in self.statuses:
                return 200, [], json.dumps({"Status": self.statuses[name], "Answer": []}).encode()
        return super().__call__(host, address, method, path, **kwargs)


def test_takeover_only_calls_nxdomain_dangling_not_a_name_without_an_address(case, monkeypatch, capsys):
    # The Heroku name exists (NOERROR) but has no A/AAAA record: odd, but not proof it is unclaimed.
    web = StatusWeb({"ghost-recon-demo.herokuapp.com": 0}, cnames={"www.example.test": "ghost-recon-demo.herokuapp.com"})
    monkeypatch.setattr(Network, "request", web)
    assert run(case, "takeover", "--target", "www.example.test") == 0
    result = output(capsys)
    assert result["classification"] == "review" and result["findings"] == []


def test_takeover_fails_instead_of_guessing_when_the_service_lookup_errors(case, monkeypatch, capsys):
    web = StatusWeb({"ghost-recon-demo.herokuapp.com": 2}, cnames={"www.example.test": "ghost-recon-demo.herokuapp.com"})
    monkeypatch.setattr(Network, "request", web)
    assert run(case, "takeover", "--target", "www.example.test") == 1
    assert "DNS provider returned an error" in capsys.readouterr().err
    db = Investigation(case)
    assert db.findings["findings"] == {} and db.planner["artifacts"] == {}


def test_takeover_refuses_an_excluded_host_before_any_lookup(case, monkeypatch, capsys):
    web = Web()
    monkeypatch.setattr(Network, "request", web)
    assert run(case, "takeover", "--target", "excluded.example.test") == 1
    assert "excluded by investigation scope" in capsys.readouterr().err and web.requests == []


# dangling-CNAME and ASN leads -------------------------------------------------------------------

def test_dangling_cname_and_asn_leads_are_surfaced_to_the_planner(case):
    record(case, "dns", "legacy.example.test",
           {"host": "legacy.example.test", "record_type": "A", "answers": [],
            "hostnames": ["old-app.herokuapp.com"]}, mode="passive")
    record(case, "ioc-enrich", "203.0.113.10",
           {"ip": "203.0.113.10", "asn": "AS64500", "holder": "ACME-CORP example registrar"},
           kind="ip", mode="passive")
    record(case, "ioc-enrich", "203.0.113.20",
           {"ip": "203.0.113.20", "asn": "AS16509", "holder": "AMAZON-02"}, kind="ip", mode="passive")
    record(case, "ioc-enrich", "203.0.113.30",
           {"ip": "203.0.113.30", "asn": "AS99999", "holder": "CLOUDFLARENET-EU"}, kind="ip", mode="passive")
    # A page that loads a script from Netlify is not a CNAME to Netlify.
    record(case, "probe", "www.example.test", {"host": "www.example.test", "hostnames": ["widgets.netlify.app"]})
    db = Investigation(case)
    leads = sweep_engine.collect_leads(db, "example.test", set(), set())
    by_type = {lead["type"]: lead for lead in leads}
    assert by_type["dangling_cname"]["target"] == "legacy.example.test"
    assert [lead["target"] for lead in leads if lead["type"] == "dangling_cname"] == ["legacy.example.test"]
    # Shared hosting is never a netblocks lead, and an ASN alone is not an asset a sweep may enumerate.
    assert [lead["target"] for lead in leads if lead["type"] == "asn_reference"] == ["AS64500"]
    assert sweep_engine.collect_assets(db, "example.test")["asn"] == []


def test_analyst_confirmation_requires_a_verbatim_excerpt_from_stored_evidence(case):
    facts = {"host": "www.example.test", "path": "/swagger.json", "preview": '{"swagger":"2.0","info":{}}'}

    def execute(argv):
        return {"artifact": record(case, "exposures", "www.example.test", facts)}

    def engine(name, payload):
        if payload["instructions"].startswith("You are the REVIEWER"):
            (candidate,) = payload["candidates"]  # the made-up excerpt never reaches the reviewer
            assert candidate["category"] == "exposed_service" and "swagger" in candidate["evidence"]
            return json.dumps({"reviews": [{"id": candidate["id"], "verdict": "confirmed", "impact": "information",
                                            "preconditions": [], "reason": "the schema is served publicly"}]})
        if payload["instructions"].startswith("You are the ANALYST"):
            item = payload["artifacts"][0]
            assert item["artifact_sha256"] and '\\"swagger\\"' in item["content"]
            base = {"artifact": item["artifact"], "artifact_sha256": item["artifact_sha256"], "status": "confirmed"}
            return json.dumps({"observations": [], "exposures": [
                {**base, "category": "exposed_service", "note": "public API schema", "quoted_excerpt": '"swagger":"2.0"'},
                {**base, "category": "shadow_it", "note": "made up", "quoted_excerpt": "admin password is hunter2"}]})
        return json.dumps([{"tool": "exposures", "target": "www.example.test"}]) if not engine.done else "[]"

    engine.done = False

    def invoke(name, payload):
        reply = engine(name, payload)
        if payload["instructions"].startswith("You are the RECON PLANNER"):
            engine.done = True
        return reply

    cfg = sweep_engine.SweepConfig(directory=case, named=False, scope=Scope(case / "scope.json"),
                                   seed_kind="domain", seed_value="www.example.test", mode="active", analyze=True)
    record(case, "dns", "www.example.test", {"record_type": "A", "answers": ["93.184.215.14"]}, mode="passive")
    sweep_engine.run_sweep(cfg, execute=execute, describe=ghostrecon.describe_error, invoke=invoke)
    db = Investigation(case)
    findings = {row["category"]: row for row in db.findings["findings"].values()}
    assert findings["exposed_service"]["status"] == "confirmed_exposure"
    assert findings["exposed_service"]["history"][-1]["by"] == "analyst (excerpt verified), reviewer agreed"
    assert findings["exposed_service"]["severity"] == "low"  # information only, whatever the category
    assert db.planner["artifacts"][findings["exposed_service"]["artifact"]]["confidence"] == "confirmed"
    # The made-up excerpt is downgraded, and with no check that could settle it the claim is kept as a note.
    assert "shadow_it" not in findings
    assert any(artifact.get("facts", {}).get("note") == "made up" and artifact["confidence"] == "inferred"
               for artifact in db.planner["artifacts"].values())
    rows = SweepStore(case).activity_since(0, 500)
    assert any(row["summary"].startswith("Downgraded a 'confirmed' exposure") for row in rows)


def test_exposures_detects_shadow_ai_endpoints_and_checks_heapdump_with_head_only(case, monkeypatch, capsys):
    web = Web({"ai.example.test": ["93.184.215.14"]}, pages={
        "/api/tags": (200, [("Content-Type", "application/json")], b'{"models":[{"name":"llama3:70b"}]}'),
        "/v1/models": (200, [("Content-Type", "application/json")], b'{"object":"list","data":[{"id":"qwen","object":"model"}]}'),
        "/.env.production": (200, [("Content-Type", "text/plain")], b"OPENAI_API_KEY=sk-proj-secretValue123456789012345\n"),
        "/actuator/heapdump": (200, [("Content-Type", "application/octet-stream"), ("Content-Length", "10485760")], b""),
    })
    monkeypatch.setattr(Network, "request", web)
    assert run(case, "exposures", "--target", "ai.example.test", "--mode", "active") == 0
    result = output(capsys)
    assert {"/api/tags", "/v1/models", "/.env.production", "/actuator/heapdump"} <= set(result["exposed"])
    heap_calls = [req for req in web.requests if req[3] == "/actuator/heapdump"]
    assert len(heap_calls) == 1 and heap_calls[0][2] == "HEAD"
    stored = (case / "planner.json").read_text()
    assert "secretValue123456789012345" not in stored
