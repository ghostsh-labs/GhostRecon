
import csv
import io
import json

import pytest

import ghostrecon
from harness import recon
from harness.collectors import github_remote
from harness.secrets import digest
from harness.state import Investigation


@pytest.fixture
def case(tmp_path, monkeypatch):
    (tmp_path / "scope.json").write_text(json.dumps({
        "investigation": "probe fixture", "allow": ["*.example.test", "10.0.0.0/24"],
        "exclude": ["excluded.example.test", "8.8.4.4"],
    }))
    monkeypatch.setattr(ghostrecon, "rate_limit", lambda *args, **kwargs: lambda: None)
    return tmp_path


def run(case, *args):
    return ghostrecon.main(["--state-dir", str(case), *args])


def forbidden(*args, **kwargs):
    pytest.fail("Unexpected network or subprocess call")


def test_pinned_https_closes_when_request_fails(monkeypatch):
    connection = recon.PinnedHTTPS("example.test", "192.0.2.10")
    closed = []
    monkeypatch.setattr(connection, "close", lambda: closed.append(True))

    with pytest.raises(TimeoutError), connection as opened:
        assert opened is connection
        raise TimeoutError

    assert closed == [True]


def exchange(data):
    return 200, [], json.dumps(data).encode()


@pytest.mark.parametrize("args", [
    ("--target", "www.example.test"),
    ("--target", "outside.test", "--mode", "active"),
    ("--target", "excluded.example.test", "--mode", "active"),
    ("--target", "https://www.example.test/admin", "--mode", "active"),
])
def test_probe_refuses_before_network(case, monkeypatch, args):
    monkeypatch.setattr(recon.Network, "request", forbidden)
    monkeypatch.setattr(recon, "PinnedHTTPS", forbidden)
    assert run(case, "probe", *args) == 1
    assert not (case / "planner.json").exists()


@pytest.mark.parametrize("records", [
    [{"type": 5, "name": "www.example.test.", "data": "excluded.example.test."},
     {"type": 1, "name": "excluded.example.test.", "data": "1.1.1.1"}],
    [{"type": 1, "name": "www.example.test.", "data": "8.8.4.4"}],
    [{"type": 1, "name": "www.example.test.", "data": "10.0.0.8"}],
])
def test_probe_blocks_excluded_and_nonpublic_dns_answers(case, monkeypatch, records):
    def dns(self, host, address, method, path):
        assert host == "dns.google"
        return exchange({"Status": 0, "Answer": records})

    monkeypatch.setattr(recon.Network, "request", dns)
    monkeypatch.setattr(recon, "PinnedHTTPS", forbidden)
    assert run(case, "probe", "--target", "www.example.test", "--mode", "active") == 1
    assert not (case / "planner.json").exists()


def test_probe_projects_only_scoped_references_and_masks_evidence(case, monkeypatch, capsys):
    body = b"<title>Service homepage</title><p>password=fixture-unmasked-secret</p>"
    spki = bytes.fromhex("30063000030200aa")
    tbs = bytes.fromhex("020101") + bytes.fromhex("3000") * 4 + spki
    structure = bytes((0x30, len(tbs))) + tbs + bytes.fromhex("3000030200aa")
    cert = bytes((0x30, len(structure))) + structure
    response = (200, [("Server", "nginx"), ("X-Powered-By", "express fixture-unmasked-secret")], body)
    calls = []

    class Socket:
        def getpeercert(self, *, binary_form=False):
            if binary_form:
                return cert
            return {"subjectAltName": [("DNS", "www.example.test"), ("DNS", "stage.example.test"),
                                       ("DNS", "outside.test"), ("DNS", "*.example.test")],
                    "subject": ((("commonName", "www.example.test"),),),
                    "issuer": ((("commonName", "Sample CA"),),), "notAfter": "Sep 27 00:00:00 2027 GMT"}

        def version(self):
            return "TLSv1.3"

    class HTTPS:
        def __init__(self, host, address):
            assert host == "www.example.test" and str(address) == "1.1.1.1"
            self.sock = Socket()

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def connect(self):
            calls.append("TLS")

    def request(self, host, address, method, path):
        assert method == "GET"
        if host == "dns.google":
            assert "www.example.test" in path
            return exchange({"Status": 0, "Answer": [
                {"type": 5, "name": "www.example.test.", "data": "gateway.example.test."},
                {"type": 1, "name": "gateway.example.test.", "data": "1.1.1.1"}]})
        assert host == "www.example.test" and str(address) == "1.1.1.1"
        calls.append(path)
        return {
            "/": response,
            "/robots.txt": (200, [], b"Disallow: /admin\nDisallow: /api?token=fixture-token-1234\n"
                            b"Sitemap: https://stage.example.test/sitemap.xml\n"),
            "/sitemap.xml": (200, [], b"<urlset><url><loc>https://stage.example.test/api</loc></url>"
                             b"<url><loc>https://outside.test/swagger</loc></url></urlset>"),
            "/.well-known/security.txt": (302, [("Location", "https://outside.test/")], b""),
            "/favicon.ico": (200, [("Content-Type", "image/x-icon")], b"fixture-icon"),
        }[path]

    monkeypatch.setattr(recon, "PinnedHTTPS", HTTPS)
    monkeypatch.setattr(recon.Network, "request", request)
    assert run(case, "probe", "--target", "www.example.test", "--mode", "active") == 0
    result = json.loads(capsys.readouterr().out)
    db = Investigation(case)
    observations = [db.planner["artifacts"][uid] for uid in result["artifacts"]]
    assert calls == ["TLS", "/", "/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/favicon.ico"]
    assert observations[0]["facts"]["hostnames"] == ["stage.example.test"]
    assert observations[0]["facts"]["issuer"] == [[["commonName", "Sample CA"]]]
    assert observations[0]["sha256_of_evidence"] == digest(cert)
    assert observations[0]["facts"]["tls_spki_sha256"] == digest(spki)
    assert observations[0]["facts"]["serial_number"] == "1"
    assert type(observations[-1]["facts"]["favicon_mmh3"]) is int
    assert observations[1]["facts"]["headers"]["server"] == "nginx"
    assert observations[1]["facts"]["headers"]["x-powered-by"] == "express [redacted]"
    assert observations[1]["facts"]["title"] == "Service homepage"
    assert observations[1]["facts"]["technologies"] == ["express", "nginx"]
    assert observations[1]["sha256_of_evidence"] == recon.observation("fixture", response, {})[1]
    assert observations[2]["facts"]["url_references"] == ["https://www.example.test/admin"]
    assert observations[3]["facts"]["url_references"] == ["https://stage.example.test/api"]
    assert all(item["confidence"] == "confirmed" for item in observations)
    candidates = [item for item in db.findings["findings"].values() if item["category"] == "exposed_service"]
    # /admin (robots) and the in-scope /api (sitemap) both become endpoint leads; outside.test/swagger stays dropped.
    references = sorted(db.planner["artifacts"][item["artifact"]]["facts"]["url_reference"] for item in candidates)
    assert references == ["https://stage.example.test/api", "https://www.example.test/admin"]
    assert all(item["status"] == "unverified" for item in candidates)
    assert all(db.planner["artifacts"][item["artifact"]]["confidence"] == "inferred" for item in candidates)
    assert "fixture-unmasked-secret" not in (case / "planner.json").read_text()
    assert run(case, "export-iocs", "--format", "json") == 0
    rows = json.loads(capsys.readouterr().out)
    assert any(row["indicator_type"] == "exposure" and row["confidence_state"] == "unverified"
               and row["indicator_value"].endswith("/admin") for row in rows)
    assert not any(row["indicator_type"] == "url" and row["indicator_value"].endswith("/admin") for row in rows)


def test_probe_scans_same_origin_bundles_for_secrets_and_endpoints(case, monkeypatch, capsys):
    leaked = "ghp_" + "b" * 25
    home = (b'<title>App</title>'
            b'<script src="/static/app.js"></script>'
            b'<script src="https://cdn.example.test/vendor.js"></script>'
            b'<script src="https://evil.test/track.js"></script>')
    bundle = (b'const token="' + leaked.encode() + b'";'
              b'fetch("https://api.example.test/api/v1/users");'
              b'const home="https://www.example.test/api/health";')
    spki = bytes.fromhex("30063000030200aa")
    tbs = bytes.fromhex("020101") + bytes.fromhex("3000") * 4 + spki
    structure = bytes((0x30, len(tbs))) + tbs + bytes.fromhex("3000030200aa")
    cert = bytes((0x30, len(structure))) + structure
    calls = []

    class Socket:
        def getpeercert(self, *, binary_form=False):
            if binary_form:
                return cert
            return {"subjectAltName": [("DNS", "www.example.test")],
                    "subject": ((("commonName", "www.example.test"),),),
                    "issuer": ((("commonName", "Sample CA"),),), "notAfter": "Sep 27 00:00:00 2027 GMT"}

        def version(self):
            return "TLSv1.3"

    class HTTPS:
        def __init__(self, host, address):
            assert host == "www.example.test" and str(address) == "1.1.1.1"
            self.sock = Socket()

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def connect(self):
            calls.append("TLS")

    def request(self, host, address, method, path):
        assert method == "GET"
        if host == "dns.google":
            return exchange({"Status": 0, "Answer": [{"type": 1, "name": "www.example.test.", "data": "1.1.1.1"}]})
        assert host == "www.example.test"  # cross-origin bundles are never fetched from inside the probe
        calls.append(path)
        return {
            "/": (200, [("Content-Type", "text/html")], home),
            "/static/app.js": (200, [("Content-Type", "application/javascript")], bundle),
            "/robots.txt": (200, [], b""),
            "/sitemap.xml": (200, [], b""),
            "/.well-known/security.txt": (404, [], b""),
            "/favicon.ico": (404, [], b""),
        }[path]

    monkeypatch.setattr(recon, "PinnedHTTPS", HTTPS)
    monkeypatch.setattr(recon.Network, "request", request)
    assert run(case, "probe", "--target", "www.example.test", "--mode", "active") == 0
    capsys.readouterr()
    db = Investigation(case)

    # The same-origin bundle is fetched; cross-origin bundles only ever appear as leads.
    assert "/static/app.js" in calls
    assert not any("vendor.js" in path or "track.js" in path for path in calls)

    text = (case / "planner.json").read_text()
    assert leaked not in text          # the secret is masked before it touches disk
    assert "evil.test" not in text     # the out-of-scope bundle host is dropped entirely

    facts = [artifact.get("facts") for artifact in db.planner["artifacts"].values()]
    hostnames = {name for item in facts if isinstance(item, dict) for name in item.get("hostnames", [])}
    references = {url for item in facts if isinstance(item, dict) for url in item.get("url_references", [])}
    # cross-origin bundle host and the API host embedded in the bundle both become in-scope leads.
    assert "cdn.example.test" in hostnames
    assert "api.example.test" in hostnames
    assert "https://api.example.test/api/v1/users" in references

    # The GitHub token baked into the bundle is detected and raised as a credential finding.
    credentials = [item for item in db.findings["findings"].values() if item["category"] == "leaked_credential"]
    assert credentials and all(item["status"] in {"unverified", "confirmed_exposure"} for item in credentials)
    # The API URL from the bundle becomes an endpoint lead the planner can verify.
    endpoints = [item for item in db.findings["findings"].values() if item["category"] == "exposed_service"]
    assert any(db.planner["artifacts"][item["artifact"]]["facts"]["url_reference"]
               == "https://api.example.test/api/v1/users" for item in endpoints)


def test_github_inventory_projects_public_metadata_and_respects_backoff(case, monkeypatch, capsys):
    cap = []
    secret = "ghp_" + "a" * 25
    delays = []

    def request(self, host, address, method, path):
        assert (host, method) == ("api.github.com", "GET")
        cap.append(path)
        if len(cap) == 1:
            return 429, [("Retry-After", "2")], b""
        if "/repos?" in path:
            return exchange([{"name": "public", "private": False, "fork": False, "description": secret},
                             {"name": "fork", "private": False, "fork": True},
                             {"name": "private", "private": True, "fork": False},
                             {"name": secret, "private": False, "fork": False}])
        assert "/gists?" in path
        return exchange([{"public": True, "id": "123abcd", "description": secret},
                         {"public": False, "id": "456abcd"}])

    monkeypatch.setattr(github_remote.time, "sleep", delays.append)
    monkeypatch.setattr(recon.Network, "provider_address", lambda *args: recon.ip("1.1.1.1"))
    monkeypatch.setattr(recon.Network, "request", request)
    monkeypatch.setattr(ghostrecon.subprocess, "run", forbidden)
    assert run(case, "scan-github", "--user", "sample-user", "--max-repos", "10") == 0
    ids = json.loads(capsys.readouterr().out)["artifacts"]
    state = Investigation(case)
    assert len(ids) == 2 and delays == [2]
    entries = [state.planner["artifacts"][uid]["facts"]["entries"] for uid in ids]
    assert entries[0] == [{"name": "public", "fork": False}, {"name": "[redacted]", "fork": False}]
    assert entries[1] == [{"id": "123abcd"}]
    assert state.findings["findings"] == {}
    assert secret not in (case / "planner.json").read_text()


def test_export_iocs_separates_confirmed_infrastructure_from_inference(case, capsys):
    db = Investigation(case)
    edge = ghostrecon.pivot(db, "domain", "example.test", "ct", "passive")
    row = {"pivot": edge, "source_platform": "fixture", "confidence": "confirmed",
           "sha256_of_evidence": "f" * 64, "facts": ["www.example.test"]}
    confirmed = db.record("artifacts", row)
    first_seen = db.planner["artifacts"][confirmed]["first_seen"]
    assert db.record("artifacts", row) == confirmed
    assert first_seen == db.planner["artifacts"][confirmed]["first_seen"]
    inferred = ghostrecon.pivot(db, "domain", "inferred.example.test", "inferred", "passive")
    db.record("artifacts", {"pivot": inferred, "confidence": "inferred", "related": confirmed})
    db.save()
    assert run(case, "export-iocs", "--format", "csv") == 0
    result = list(csv.DictReader(io.StringIO(capsys.readouterr().out)))
    assert result == [{"indicator_type": "domain", "indicator_value": "www.example.test",
                       "confidence_state": "confirmed", "source_collector": "ct",
                       "evidence_sha256": "f" * 64, "first_seen": first_seen, "notes": ""}]


def test_probe_indicators_cover_metadata_and_bundle_paths():
    from harness import ioc_export
    # A JS bundle observation carries script_path, not metadata_path: both must yield a URL, never raise.
    meta = {"host": "www.example.test", "http_status": 200, "metadata_path": "/robots.txt"}
    bundle = {"host": "www.example.test", "http_status": 200, "script_path": "/_nuxt/app.9f3a.js"}
    assert ("url", "https://www.example.test/robots.txt", "Observed HTTPS success") in list(
        ioc_export.indicators("probe", meta))
    assert ("url", "https://www.example.test/_nuxt/app.9f3a.js", "Observed HTTPS success") in list(
        ioc_export.indicators("probe", bundle))  # the regression: this used to KeyError on metadata_path
