"""Off-domain OSINT collectors (URLScan, HuggingFace, GitHub code/repo search, npm package recon)
and direct multi-model API reasoning engines."""

import hashlib
import json

import pytest

import ghostrecon
from harness import reasoning, sweep_engine, vault
from harness.collectors import kali_runner
from harness.recon import Network
from harness.scope import ip
from harness.secrets import value_hash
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


def test_urlscan_extracts_subdomains_ips_asns_and_archived_endpoints_passively(case, monkeypatch, capsys):
    payload = {
        "results": [
            {
                "task": {"domain": "staging.example.test", "url": "https://staging.example.test/api/v1/users"},
                "page": {
                    "domain": "staging.example.test",
                    "ip": "93.184.215.44",
                    "asn": "AS64510",
                    "server": "nginx/1.24.0",
                    "url": "https://staging.example.test/backups/db.sql",
                },
            },
            {
                "task": {"domain": "excluded.example.test", "url": "https://excluded.example.test/admin"},
                "page": {"domain": "excluded.example.test"},
            },
        ]
    }

    def fake_request(self, host, address, method, path, **kwargs):
        assert host == "urlscan.io" and method == "GET"
        return 200, [], json.dumps(payload).encode()

    monkeypatch.setattr(Network, "provider_address", lambda *args: ip("198.51.100.30"))
    monkeypatch.setattr(Network, "request", fake_request)

    assert run(case, "urlscan", "--target", "example.test") == 0
    out = json.loads(capsys.readouterr().out)
    assert out["hostnames"] == ["staging.example.test"]
    assert "https://staging.example.test/backups/db.sql" in out["url_references"]
    assert "https://staging.example.test/api/v1/users" in out["url_references"]
    db = Investigation(case)
    assets = sweep_engine.collect_assets(db, "example.test")
    assert "staging.example.test" in assets["domain"] and "93.184.215.44" in assets["ip"]


def test_huggingface_flags_exposed_env_files_and_masks_leaked_hub_tokens(case, monkeypatch, capsys):
    hf_secret = "hf_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7"

    def fake_request(self, host, address, method, path, **kwargs):
        assert host == "huggingface.co" and method == "GET"
        if path.startswith("/api/spaces?"):
            return 200, [], json.dumps([
                {
                    "id": "acme-ai/internal-rag-assistant",
                    "private": False,
                    "siblings": [{"rfilename": "app.py"}, {"rfilename": ".env.production"}],
                    "cardData": {"title": "RAG", "note": f"Token: {hf_secret}"},
                }
            ]).encode()
        return 200, [], b"[]"

    monkeypatch.setattr(Network, "provider_address", lambda *args: ip("198.51.100.31"))
    monkeypatch.setattr(Network, "request", fake_request)

    assert run(case, "huggingface", "--org", "acme-ai") == 0
    out = json.loads(capsys.readouterr().out)
    assert out["facts"]["exposed_files"] == [
        {"kind": "spaces", "repo": "acme-ai/internal-rag-assistant", "file": ".env.production"}
    ]
    assert out["facts"]["secret_hits"] == 1
    assert hf_secret not in (case / "planner.json").read_text()
    assert vault.get(case, value_hash(hf_secret))["value"] == hf_secret
    db = Investigation(case)
    categories = sorted(row["category"] for row in db.findings["findings"].values())
    assert categories == ["exposed_storage", "leaked_credential"]


def test_github_search_discovers_external_repos_and_scans_code_fragments_with_token(case, monkeypatch, capsys):
    openai_secret = "sk-proj-" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4"
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_" + "t" * 36)

    def fake_request(self, host, address, method, path, *, provider_credential=None, etag=None):
        assert host == "api.github.com" and provider_credential.startswith("Bearer ghp_")
        if path.startswith("/search/repositories?"):
            return 200, [], json.dumps({
                "items": [{
                    "full_name": "alice-employee/dotfiles",
                    "private": False,
                    "owner": {"login": "alice-employee", "type": "User"},
                    "description": "work helpers for example.test",
                }]
            }).encode()
        if path.startswith("/search/code?"):
            return 200, [], json.dumps({
                "items": [{
                    "path": "docker/.env",
                    "repository": {"full_name": "alice-employee/dotfiles"},
                    "text_matches": [{"fragment": f"API_HOST=api.example.test\nOPENAI_API_KEY={openai_secret}"}],
                }]
            }).encode()
        return 404, [], b"{}"

    monkeypatch.setattr(Network, "provider_address", lambda *args: ip("140.82.112.6"))
    monkeypatch.setattr(Network, "request", fake_request)

    assert run(case, "github-search", "--domain", "example.test") == 0
    out = json.loads(capsys.readouterr().out)
    assert out["facts"]["code_matches"] == [{"repo": "alice-employee/dotfiles", "path": "docker/.env"}]
    assert out["facts"]["secret_hits"] == 1
    assert openai_secret not in (case / "planner.json").read_text()
    assert vault.get(case, value_hash(openai_secret))["value"] == openai_secret


def test_packages_flags_unclaimed_source_map_scoped_packages_on_npm(case, monkeypatch, capsys):
    with lock(case):
        db = Investigation(case)
        edge = ghostrecon.pivot(db, "domain", "www.example.test", "probe", "active")
        facts = {
            "host": "www.example.test",
            "source_map_path": "/app.js.map",
            "scoped_packages": ["@acme-internal/auth-sdk", "@acme-public/ui"],
        }
        ghostrecon.observe(db, edge, "www.example.test", facts, hashlib.sha256(b"map").hexdigest())
        db.save()

    def fake_request(self, host, address, method, path, **kwargs):
        assert host == "registry.npmjs.org" and method == "GET"
        if path == "/@acme-internal%2Fauth-sdk":
            return 404, [], b'{"error":"Not found"}'
        if path == "/@acme-public%2Fui":
            return 200, [], json.dumps({"name": "@acme-public/ui", "maintainers": [{"email": "eng@example.test"}]}).encode()
        if path.startswith("/-/v1/search?"):
            return 200, [], json.dumps({
                "objects": [{
                    "package": {
                        "name": "@example/cli",
                        "version": "1.2.0",
                        "publisher": {"email": "release@example.test"},
                        "links": {"repository": "https://api-dev.example.test/git/cli"},
                    }
                }]
            }).encode()
        return 404, [], b"{}"

    monkeypatch.setattr(Network, "provider_address", lambda *args: ip("104.16.24.34"))
    monkeypatch.setattr(Network, "request", fake_request)

    assert run(case, "packages", "--root", "example.test") == 0
    out = json.loads(capsys.readouterr().out)
    assert out["facts"]["unclaimed_packages"] == ["@acme-internal/auth-sdk"]
    assert out["facts"]["hostnames"] == ["api-dev.example.test"]
    db = Investigation(case)
    assert any(row["category"] == "exposed_service" for row in db.findings["findings"].values())


def test_direct_api_reasoning_engines_and_expanded_turn_budget(monkeypatch):
    assert reasoning.turn_bytes("claude") == 24 * 1024
    assert reasoning.turn_bytes("gemini-api") == 96 * 1024
    assert reasoning.turn_bytes("anthropic-api") == 96 * 1024
    assert reasoning.turn_bytes("openai-api") == 96 * 1024
    assert reasoning.turn_bytes("ollama") == 96 * 1024

    captured = []

    def fake_post(scheme, host, port, path, headers, body):
        captured.append((scheme, host, port, path, headers, body))
        if host == "generativelanguage.googleapis.com":
            return {"candidates": [{"content": {"parts": [{"text": "[]"}]}}]}
        if host == "api.anthropic.com":
            return {"content": [{"type": "text", "text": "[]"}]}
        if host == "api.openai.com":
            return {"choices": [{"message": {"content": "[]"}}]}
        return {"message": {"content": "[]"}}

    monkeypatch.setattr(reasoning, "_http_post_json", fake_post)
    monkeypatch.setenv("GEMINI_API_KEY", "AIzaTestKey1234567890")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-proj-test")

    # A 40 KiB snapshot exceeds CLI 24 KiB TURN_BYTES, but succeeds on direct API engines (96 KiB).
    large_snapshot = {"blob": "x" * 40_000}
    with pytest.raises(ValueError, match="exceeds the turn limit"):
        reasoning.invoke("claude", large_snapshot)

    assert reasoning.invoke("gemini-api", large_snapshot) == "[]"
    assert reasoning.invoke("anthropic-api", large_snapshot) == "[]"
    assert reasoning.invoke("openai-api", large_snapshot) == "[]"
    assert reasoning.invoke("ollama", {"ok": True}) == "[]"

    # Non-loopback ollama URLs are refused by default to prevent accidental plaintext exfiltration.
    monkeypatch.setenv("GHOSTRECON_LLM_URL", "http://evil.example.org:11434/api/chat")
    monkeypatch.delenv("GHOSTRECON_ALLOW_REMOTE_LLM", raising=False)
    with pytest.raises(ValueError, match="loopback"):
        reasoning.invoke("ollama", {"ok": True})
