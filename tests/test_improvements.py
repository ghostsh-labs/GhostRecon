"""Tests for per-host rate buckets, npm tarball & HuggingFace raw file scanning, OpenAPI deep parsing,
built-in multi-cloud/Firebase/Entra recon, encrypted vault at rest, webhook SSRF guards, and capped Mermaid briefs."""

import hashlib
import io
import json
import tarfile
import time
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest

import ghostrecon
from harness import brief, vault, watch
from harness.collectors import kali_runner
from harness.recon import Network
from harness.scope import ip
from harness.secrets import project_credentials, value_hash
from harness.state import Investigation, lock


@pytest.fixture
def case(tmp_path, monkeypatch):
    (tmp_path / "scope.json").write_text(json.dumps({
        "investigation": "fixture",
        "allow": ["example.test", "*.example.test"],
        "exclude": ["excluded.example.test"],
    }))
    monkeypatch.setattr(ghostrecon, "rate_limit", lambda *args, **kwargs: lambda: None)
    monkeypatch.setattr(kali_runner, "locate", lambda name: None)
    return tmp_path


def run(case, *args):
    return ghostrecon.main(["--state-dir", str(case), *args])


def test_per_host_rate_buckets_run_independent_hosts_without_global_serialization(tmp_path):
    limiter = ghostrecon.rate_limit(tmp_path, jitter=False)
    t0 = time.monotonic()
    # First request to 4 distinct hosts + dns.google should return immediately (no 4-second global sleep).
    for host in ("a.example.test", "b.example.test", "c.example.test", "d.example.test", "dns.google"):
        limiter(host)
    elapsed = time.monotonic() - t0
    assert elapsed < 0.5


def test_npm_tarball_streaming_scans_bundled_env_and_npmrc_in_memory(case, monkeypatch, capsys):
    leaked = "sk-proj-" + "T1a2R3b4A5l6L7s8E9c0R1e2T3v4A5l6"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        content = f"OPENAI_API_KEY={leaked}\n".encode("utf-8")
        info = tarfile.TarInfo(name="package/.env")
        info.size = len(content)
        tar.addfile(info, io.BytesIO(content))
    tgz_bytes = buf.getvalue()

    def fake_request(self, host, address, method, path, **kwargs):
        assert host == "registry.npmjs.org"
        if path.startswith("/-/v1/search?"):
            return 200, [], json.dumps({
                "objects": [{
                    "package": {
                        "name": "@example/sdk",
                        "version": "1.0.0",
                        "publisher": {"email": "ci@example.test"},
                        "links": {},
                    }
                }]
            }).encode()
        if path == "/@example%2Fsdk/latest":
            return 200, [], json.dumps({
                "dist": {"tarball": "https://registry.npmjs.org/@example/sdk/-/sdk-1.0.0.tgz"}
            }).encode()
        if path == "/@example/sdk/-/sdk-1.0.0.tgz":
            return 200, [], tgz_bytes
        return 404, [], b"{}"

    monkeypatch.setattr(Network, "provider_address", lambda *args: ip("104.16.24.34"))
    monkeypatch.setattr(Network, "request", fake_request)

    assert run(case, "packages", "--root", "example.test") == 0
    out = json.loads(capsys.readouterr().out)
    assert out["facts"]["tarballs_scanned"] == ["@example/sdk"]
    assert out["facts"]["packaged_sensitive_files"] == [{"package": "@example/sdk", "file": ".env"}]
    assert out["facts"]["secret_hits"] == 1
    assert leaked not in (case / "planner.json").read_text()
    assert vault.get(case, value_hash(leaked))["value"] == leaked


def test_huggingface_fetches_exposed_raw_env_file_in_memory(case, monkeypatch, capsys):
    leaked = "sk-ant-api03-" + "H1f2R3a4W5e6N7v8F9i0L1e2S3e4C5r6"

    def fake_request(self, host, address, method, path, **kwargs):
        assert host == "huggingface.co"
        if path.startswith("/api/spaces?"):
            return 200, [], json.dumps([{
                "id": "acme-ai/demo-bot",
                "private": False,
                "siblings": [{"rfilename": ".env"}],
                "cardData": {"title": "Demo"},
            }]).encode()
        if path == "/spaces/acme-ai/demo-bot/raw/main/.env":
            return 200, [], f"ANTHROPIC_API_KEY={leaked}\n".encode()
        return 200, [], b"[]"

    monkeypatch.setattr(Network, "provider_address", lambda *args: ip("198.51.100.31"))
    monkeypatch.setattr(Network, "request", fake_request)

    assert run(case, "huggingface", "--org", "acme-ai") == 0
    out = json.loads(capsys.readouterr().out)
    assert out["facts"]["raw_files_inspected"] == ["acme-ai/demo-bot:.env"]
    assert out["facts"]["secret_hits"] == 1
    assert leaked not in (case / "planner.json").read_text()
    assert vault.get(case, value_hash(leaked))["value"] == leaked


def test_exposures_parses_openapi_servers_and_unauthenticated_get_routes(case, monkeypatch, capsys):
    spec = {
        "openapi": "3.0.3",
        "servers": [
            {"url": "https://api-v2.example.test/v2"},
            {"url": "https://internal-alb.corp.internal"},
        ],
        "security": [{"bearerAuth": []}],
        "paths": {
            "/users/export": {"get": {"security": []}},
            "/users/delete": {"get": {"security": []}},
            "/users/{id}": {"get": {"security": []}},
            "/admin/secret": {"get": {}},
        },
    }

    def fake_request(self, host, address, method, path, **kwargs):
        if host == "dns.google":
            name = parse_qs(urlsplit(path).query)["name"][0].rstrip(".")
            kind = parse_qs(urlsplit(path).query)["type"][0]
            rows = [{"name": name + ".", "type": 1, "data": "93.184.215.14"}] if kind == "A" else []
            return 200, [], json.dumps({"Status": 0, "Answer": rows}).encode()
        if path == "/openapi.json":
            return 200, [("Content-Type", "application/json")], json.dumps(spec).encode()
        return 404, [("Content-Type", "text/html")], b"not found"

    monkeypatch.setattr(Network, "request", fake_request)
    assert run(case, "exposures", "--target", "api.example.test", "--mode", "active") == 0
    db = Investigation(case)
    openapi_art = next(a["facts"] for a in db.planner["artifacts"].values()
                       if isinstance(a.get("facts"), dict) and a["facts"].get("path") == "/openapi.json")
    assert openapi_art["hostnames"] == ["api-v2.example.test"]
    assert openapi_art["internal_servers"] == ["internal-alb.corp.internal"]
    assert openapi_art["url_references"] == ["https://api.example.test/v2/users/export"]


def test_cloud_recon_discovers_open_s3_firebase_entra_federation_and_cert_siblings(case, monkeypatch, capsys):
    with lock(case):
        db = Investigation(case)
        edge = ghostrecon.pivot(db, "domain", "www.example.test", "probe", "active")
        ghostrecon.observe(db, edge, "www.example.test", {
            "host": "www.example.test",
            "sans": ["www.example.test", "acquired-brand.io"],
        }, hashlib.sha256(b"cert").hexdigest())
        db.save()

    def fake_request(self, host, address, method, path, **kwargs):
        if host == "example-backups.s3.amazonaws.com":
            return 200, [], b"<ListBucketResult><Contents><Key>db-2026.sql</Key></Contents></ListBucketResult>"
        if host == "example.firebaseio.com" and path == "/.json?shallow=true":
            return 200, [], json.dumps({"users": True, "api_keys": True}).encode()
        if host == "login.microsoftonline.com" and path.startswith("/getuserrealm.srf"):
            return 200, [], json.dumps({
                "NameSpaceType": "Federated",
                "FederationBrandName": "Acme Holdings",
                "AuthURL": "https://sso.acme-parent.com/adfs/ls/",
            }).encode()
        if host == "dns.google":
            return 200, [], json.dumps({"Status": 3, "Answer": []}).encode()
        return 404, [], b""

    monkeypatch.setattr(Network, "provider_address", lambda *args: ip("198.51.100.40"))
    monkeypatch.setattr(Network, "request", fake_request)

    assert run(case, "cloud-recon", "--target", "example.test") == 0
    out = json.loads(capsys.readouterr().out)
    facts = out["facts"]
    assert "https://example-backups.s3.amazonaws.com/" in facts["open_assets"]
    assert "https://example.firebaseio.com/.json?shallow=true" in facts["open_assets"]
    assert facts["federation"]["federation_idp_host"] == "sso.acme-parent.com"
    assert facts["sibling_domains"] == ["acquired-brand.io"]
    db = Investigation(case)
    assert sum(1 for row in db.findings["findings"].values() if row["category"] == "exposed_storage") == 2


def test_vault_is_encrypted_at_rest_supports_passphrase_and_migrates_legacy_plaintext(tmp_path, monkeypatch):
    secret = "sk-proj-VaultEncryptedSecret1234567890"
    # 1. Default encryption (Windows DPAPI on Windows, keyfile on POSIX): plaintext must NEVER appear on disk.
    monkeypatch.delenv("GHOSTRECON_VAULT_KEY", raising=False)
    vault.merge(tmp_path, {value_hash(secret): {"value": secret, "context": f"k={secret}"}})
    on_disk = (tmp_path / "vault.json").read_text(encoding="utf-8")
    assert secret not in on_disk
    assert json.loads(on_disk)["encoding"] in ("dpapi-v1", "pbkdf2-hmac-sha256-v1")
    assert vault.get(tmp_path, value_hash(secret))["value"] == secret

    # 2. Passphrase mode (GHOSTRECON_VAULT_KEY) encrypts & authenticates; wrong key raises.
    pdir = tmp_path / "passphrase"
    monkeypatch.setenv("GHOSTRECON_VAULT_KEY", "operator-master-passphrase")
    vault.merge(pdir, {value_hash(secret): {"value": secret, "context": ""}})
    assert secret not in (pdir / "vault.json").read_text(encoding="utf-8")
    assert vault.get(pdir, value_hash(secret))["value"] == secret
    monkeypatch.setenv("GHOSTRECON_VAULT_KEY", "wrong-passphrase")
    with pytest.raises(ValueError, match="decryption failed"):
        vault.get(pdir, value_hash(secret))

    # 3. Legacy plaintext vault.json loads seamlessly and upgrades to encrypted on save.
    legacy = tmp_path / "legacy"
    legacy.mkdir()
    (legacy / "vault.json").write_text(json.dumps({
        "version": 1, "secrets": {value_hash(secret): {"value": secret, "context": ""}}
    }), encoding="utf-8")
    monkeypatch.delenv("GHOSTRECON_VAULT_KEY", raising=False)
    assert vault.get(legacy, value_hash(secret))["value"] == secret
    vault.merge(legacy, {value_hash(secret): {"value": secret, "context": "updated"}})
    assert secret not in (legacy / "vault.json").read_text(encoding="utf-8")


def test_webhook_validation_blocks_http_and_loopback():
    assert watch.validate_webhook_url("https://hooks.slack.com/services/T1/B2/xyz")[0] == "hooks.slack.com"
    for bad in ("http://hooks.slack.com/services/T1/B2/xyz", "https://127.0.0.1/hook", "https://localhost/hook"):
        with pytest.raises(ValueError):
            watch.validate_webhook_url(bad)


def test_brief_caps_large_case_mermaid_graph_into_asset_summary(tmp_path):
    db = Investigation(tmp_path)
    for i in range(45):
        edge = ghostrecon.pivot(db, "domain", f"h{i}.example.test", "probe", "active")
        uid = ghostrecon.observe(db, edge, "fixture", {"host": f"h{i}.example.test", "http_status": 200},
                                 hashlib.sha256(f"h{i}".encode()).hexdigest())["artifact"]
        if i < 5:
            db.finding(uid, "exposed_service")
    rendered = brief.render(db.snapshot(), SimpleNamespace(investigation="big", allow=[], exclude=[]))
    mermaid = rendered.split("```mermaid", 1)[1].split("```", 1)[0]
    node_lines = [line for line in mermaid.splitlines() if '["' in line]
    assert len(node_lines) <= brief.MAX_SUMMARY_ASSETS + brief.MAX_SUMMARY_FINDINGS + 2
    assert "Summarized view:" in mermaid
