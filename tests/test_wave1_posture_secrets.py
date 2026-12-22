"""Wave 1A tests: DNS types & GitHub text-match Accept header, expanded GitHub search & remote auth,
secret classification/patterns/span accuracy, AI workbenches, risky ports, appliance tightening, and TLS posture."""

from datetime import datetime, timezone
import json
from urllib.parse import parse_qs, urlsplit

import pytest

from harness import recon, secrets, web_posture
from harness.collectors import github_remote, github_search
from harness.scope import ip


# --- 1. recon.py: DNS_TYPES & GitHub Accept header ---

def test_dns_types_include_caa_and_srv_and_dns_facts_parses_them():
    assert recon.DNS_TYPES["CAA"] == 257
    assert recon.DNS_TYPES["SRV"] == 33

    caa = recon.dns_facts("CAA", ['0 issue "letsencrypt.org"', '0 issuewild ";"'])
    assert caa == [
        {"flags": 0, "tag": "issue", "value": "letsencrypt.org"},
        {"flags": 0, "tag": "issuewild", "value": ";"},
    ]
    srv = recon.dns_facts("SRV", ["10 5 443 sip.example.test.", "0 0 0 ."])
    assert srv == [
        {"priority": 10, "weight": 5, "port": 443, "target": "sip.example.test"},
        {"priority": 0, "weight": 0, "port": 0, "target": None},
    ]


def test_github_request_uses_text_match_accept_header_only_for_code_search(monkeypatch):
    captured = []

    class FakeResp:
        status = 200
        def __init__(self):
            self._done = False
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
        def read1(self, n):
            if self._done:
                return b""
            self._done = True
            return b'{"items":[]}'
        def getheaders(self):
            return [("Content-Type", "application/json")]

    class FakeConn:
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
        def request(self, method, path, body=None, headers=None):
            captured.append((path, dict(headers or {})))
        def getresponse(self):
            return FakeResp()

    net = recon.Network(None, "passive", lambda *a: None)
    monkeypatch.setattr(net, "connection", lambda host, addr: FakeConn())
    cred = "Bearer ghp_" + "A" * 36

    net.request("api.github.com", ip("140.82.112.6"), "GET", "/search/code?q=example.test", provider_credential=cred)
    net.request("api.github.com", ip("140.82.112.6"), "GET", "/search/repositories?q=example.test", provider_credential=cred)
    net.request("api.github.com", ip("140.82.112.6"), "GET", "/orgs/acme/repos?per_page=10", provider_credential=cred)

    assert captured[0][1]["Accept"] == "application/vnd.github.text-match+json"
    assert captured[1][1]["Accept"] == "application/vnd.github+json"
    assert captured[2][1]["Accept"] == "application/vnd.github+json"


# --- 2. github_search.py: expanded filename coverage within GitHub query limits ---

def test_github_search_queries_expanded_filenames_within_github_limits(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_" + "k" * 36)
    seen_queries = []
    vault_tok = "hvs." + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"

    class StubNet:
        mode = "passive"
        def provider_address(self, host, subject):
            return ip("140.82.112.6")
        def fetch(self, host, address, method, path, *, provider_credential=None):
            if path.startswith("/search/repositories?"):
                return 200, [], json.dumps({"items": []}).encode()
            if path.startswith("/search/code?"):
                q = parse_qs(urlsplit(path).query)["q"][0]
                seen_queries.append(q)
                if "mcp.json" in q:
                    return 200, [], json.dumps({
                        "items": [{
                            "path": ".cursor/mcp.json",
                            "repository": {"full_name": "dev-user/workspace"},
                            "text_matches": [{"fragment": f'"VAULT_TOKEN": "{vault_tok}"'}],
                        }]
                    }).encode()
                return 200, [], json.dumps({"items": []}).encode()
            return 404, [], b"{}"

    facts, _, rows, host = github_search.collect(StubNet(), "example.test")
    assert host == "api.github.com"
    expected_files = {
        ".env", "config", "docker-compose", ".npmrc", ".pypirc", "kubeconfig",
        "terraform.tfvars", "appsettings.json", "application.yml", "mcp.json", "service_account",
    }
    combined = " ".join(seen_queries)
    for fname in expected_files:
        assert f"filename:{fname}" in combined
    for q in seen_queries:
        assert len(q) <= 256
        assert q.count(" OR ") <= 4
    assert facts["code_matches"] == [{"repo": "dev-user/workspace", "path": ".cursor/mcp.json"}]
    assert facts["secret_hits"] == 1
    assert rows[0]["secret_type"] == "infra_vault_token"
    assert rows[0]["severity"] == "high"
    assert vault_tok not in json.dumps(facts)


def test_github_search_scans_raw_text_match_fragments_for_quoted_secrets(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_" + "m" * 36)
    gcp_fragment = json.dumps({
        "type": "service_account",
        "project_id": "acme-prod",
        "private_key_id": "0123456789abcdef0123456789abcdef01234567",
        "client_email": "sa@acme-prod.iam.gserviceaccount.com",
    })
    bundled_val = "K9mPx4vL8nR2wQ7tY5jB3cF6hN1z"
    env_fragment = f'process.env.NEXT_PUBLIC_APP_API_SECRET = "{bundled_val}"'

    class StubNet:
        mode = "passive"
        def provider_address(self, host, subject):
            return ip("140.82.112.6")
        def fetch(self, host, address, method, path, *, provider_credential=None):
            if path.startswith("/search/repositories?"):
                return 200, [], json.dumps({"items": []}).encode()
            if path.startswith("/search/code?"):
                q = parse_qs(urlsplit(path).query)["q"][0]
                if "service_account" in q:
                    return 200, [], json.dumps({
                        "items": [{
                            "path": "deploy/service_account.json",
                            "repository": {"full_name": "dev-user/infra"},
                            "text_matches": [
                                {"fragment": gcp_fragment},
                                {"fragment": env_fragment},
                            ],
                        }]
                    }).encode()
                return 200, [], json.dumps({"items": []}).encode()
            return 404, [], b"{}"

    facts, _, rows, _ = github_search.collect(StubNet(), "example.test")
    by_type = {row["secret_type"]: row for row in rows}
    assert "gcp_service_account" in by_type
    assert by_type["gcp_service_account"]["severity"] == "critical"
    assert "bundled_env_secret" in by_type
    assert by_type["bundled_env_secret"]["severity"] == "high"
    assert bundled_val not in json.dumps(facts)


# --- 3. github_remote.py: authenticated org/user inventory ---

def test_github_remote_passes_github_credential_when_token_set(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_" + "r" * 36)
    calls = []

    class StubNet:
        mode = "passive"
        def provider_address(self, host, subject):
            return ip("140.82.112.6")
        def request(self, host, address, method, path, *, provider_credential=None):
            calls.append((host, path, provider_credential))
            return 200, [], json.dumps([{"name": "infra", "private": False, "fork": False}]).encode()

    obs = list(github_remote.collect(StubNet(), "acme-org", organization=True, include_forks=False, limit=10))
    assert len(obs) == 1
    assert obs[0][0]["entries"] == [{"name": "infra", "fork": False}]
    assert calls[0][0] == "api.github.com"
    assert calls[0][1].startswith("/orgs/acme-org/repos?")
    assert calls[0][2] == "Bearer ghp_" + "r" * 36


def test_github_remote_works_unauthenticated_when_token_absent(monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    calls = []

    class StubNet:
        mode = "passive"
        def provider_address(self, host, subject):
            return ip("140.82.112.6")
        def request(self, host, address, method, path):
            calls.append((host, path))
            return 200, [], json.dumps([{"name": "public-app", "private": False, "fork": False}]).encode()

    obs = list(github_remote.collect(StubNet(), "acme-org", organization=True, include_forks=False, limit=10))
    assert len(obs) == 1
    assert calls[0][1].startswith("/orgs/acme-org/repos?")


# --- 4. secrets.py: severity classification, authorization FP fix, expanded patterns, span windows ---

def test_secret_classify_severity_tiers_and_publishable_overrides():
    assert secrets.classify("session_cookie", "abc123") == ("issued_session", "info", "")

    # Publishable keys remain low even when matched by high-precision kinds
    assert secrets.classify("service_token", "AIza" + "B" * 35)[:2] == ("public_client_key", "low")
    assert secrets.classify("cloud_baas_token", "sb_publishable_" + "A1b2C3d4E5f6G7h8I9j0")[:2] == ("public_client_key", "low")
    assert secrets.classify("credential_assignment", "pk_live_" + "A1b2C3d4E5f6G7")[:2] == ("public_client_key", "low")

    # Critical kinds
    for kind in ("private_key", "gcp_service_account", "azure_storage_connection"):
        assert secrets.classify(kind, "synthetic-secret-value-123456") == ("private_credential", "critical", "")

    # High-precision typed credential kinds -> high
    for kind in (
        "aws_access_key", "github_token", "gitlab_token", "ai_api_key", "azure_sas_url",
        "connection_string", "cloud_baas_token", "infra_vault_token", "service_token",
        "saas_api_token", "webhook_url", "bundled_env_secret",
    ):
        assert secrets.classify(kind, "synthetic-private-value-987654") == ("private_credential", "high", "")

    # Generic kinds stay medium
    for kind in ("credential_assignment", "authorization", "jwt"):
        assert secrets.classify(kind, "synthetic-generic-value-987654") == ("private_credential", "medium", "")


def test_authorization_rejects_short_and_low_entropy_false_positives():
    noisy = (
        "Authorization: Bearer token\n"
        "Authorization: Basic auth\n"
        "Authorization: Bearer your_access_token_here\n"
        "Authorization: Bearer aaaaaaaaaaaaaaaaaaaa\n"
        "Authorization: Basic abababababababababab\n"
        "Basic responsibilities include managing security.\n"
        "Basic responsibilities.\n"
        "Basic Responsibilities\n"
        "Bearer authorization_header\n"
        "Bearer authentication-provider\n"
        "Bearer internationalization\n"
    )
    assert list(secrets.detect(noisy)) == []

    real_b64 = "dXNlcjpzZWNyZXRwYXNzMTIzNDU2"
    real_b64_alpha = "dXNlcjpzZWNyZXRwYXNz"
    real_hex = "9f86d081884c7d659a2feaa0c55ad015"
    real_bearer = "K9mPx4vL8nR2wQ7tY5jB3cF6hN1z"
    hits = list(secrets.detect(
        f"Authorization: Basic {real_b64}\n"
        f"Authorization: Basic {real_b64_alpha}\n"
        f"Authorization: Bearer {real_hex}\n"
        f"Authorization: Bearer {real_bearer}"
    ))
    assert ("authorization", real_b64) in hits
    assert ("authorization", real_b64_alpha) in hits
    assert ("authorization", real_hex) in hits
    assert ("authorization", real_bearer) in hits


def test_saas_ai_infra_gcp_and_azure_secret_patterns():
    bare_sk_hex = "SK" + "0123456789abcdef" * 2
    assert list(secrets.detect(f"item_id = {bare_sk_hex}")) == []

    samples = [
        ("saas_api_token", "whsec_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"),
        ("saas_api_token", "key-" + "0123456789abcdef" * 2),
        ("saas_api_token", "ATATT3xFfGF0" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1"),
        ("saas_api_token", "figd_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"),
        ("saas_api_token", "sntrys_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"),
        ("saas_api_token", "sntryu_" + "0123456789abcdef" * 4),
        ("saas_api_token", "NRAK-" + "A1B2C3D4E5F6G7H8I9J0K1L2M3N"),
        ("saas_api_token", "xapp-1-" + "A0123456789-1700000000000-abcdef0123456789abcdef"),
        ("saas_api_token", "rubygems_" + "0123456789abcdef" * 3),
        ("saas_api_token", "oy2" + "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v"),
        ("ai_api_key", "xai-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7"),
        ("ai_api_key", "pcsk_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1"),
        ("ai_api_key", "sk-lf-" + "12345678-1234-1234-1234-1234567890ab"),
        ("ai_api_key", "sk-helicone-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3"),
        ("ai_api_key", "wandb_v1_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7"),
        ("ai_api_key", "sk_" + "0123456789abcdef" * 3),
        ("infra_vault_token", "hvs." + "A1b2C3d4E5f6G7h8I9j0K1l2"),
        ("infra_vault_token", "hvb." + "A1b2C3d4E5f6G7h8I9j0K1l2"),
        ("infra_vault_token", "hvr." + "A1b2C3d4E5f6G7h8I9j0K1l2"),
        ("infra_vault_token", "AbCdEfGhIjKlMn.atlasv1." + "A1b2C3d4E5f6G7h8I9j0" * 3),
        ("infra_vault_token", "tskey-auth-" + "A1b2C3d4E5f6G7h8I9j0K1l2"),
        ("infra_vault_token", "tskey-api-" + "A1b2C3d4E5f6G7h8I9j0K1l2"),
        ("infra_vault_token", "cfat_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"),
        ("infra_vault_token", "fo1_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"),
        ("infra_vault_token", "rnd_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3"),
        ("infra_vault_token", "dos_v1_" + "0123456789abcdef" * 4),
    ]
    for expected_kind, token in samples:
        found = list(secrets.detect(f'const k = "{token}";', code=True))
        assert (expected_kind, token) in found, f"failed for {expected_kind}: {token}"
        assert secrets.classify(expected_kind, token)[1] == "high"

    gcp_json = json.dumps({
        "type": "service_account",
        "project_id": "acme-prod",
        "private_key_id": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
        "private_key": "-----BEGIN " + "PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\n-----END PRIVATE KEY-----\n",
        "client_email": "sa@acme-prod.iam.gserviceaccount.com",
    })
    gcp_hits = list(secrets.detect(gcp_json))
    assert len(gcp_hits) == 1 and gcp_hits[0][0] == "gcp_service_account"
    assert secrets.classify(*gcp_hits[0]) == ("private_credential", "critical", "")
    assert secrets.mask(gcp_hits[0][1], "gcp_service_account") == "********"

    az_conn = (
        "DefaultEndpointsProtocol=https;AccountName=acmeprod;"
        "AccountKey=AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/AbCdEf==;"
        "EndpointSuffix=core.windows.net"
    )
    az_hits = list(secrets.detect(f'AZURE_STORAGE_CONNECTION_STRING="{az_conn}"'))
    assert az_hits == [("azure_storage_connection", az_conn)]
    assert secrets.classify("azure_storage_connection", az_conn) == ("private_credential", "critical", "")
    assert secrets.mask(az_conn, "azure_storage_connection") == "********"

    # Key-sorted GCP service account JSON (private_key/private_key_id before type) matches once without duplicates
    sorted_gcp = json.dumps({
        "auth_uri": "https://accounts.google.com/o/oauth2/auth",
        "client_email": "sa@acme-prod.iam.gserviceaccount.com",
        "private_key": "-----BEGIN " + "PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\n-----END PRIVATE KEY-----\n",
        "private_key_id": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
        "project_id": "acme-prod",
        "type": "service_account",
    }, sort_keys=True)
    sorted_gcp_hits = list(secrets.detect(sorted_gcp))
    assert len(sorted_gcp_hits) == 1 and sorted_gcp_hits[0][0] == "gcp_service_account"
    assert secrets.scrub(sorted_gcp) == "[redacted]"

    # Slack app-level token requires realistic segment lengths
    assert list(secrets.detect("xapp-1-AB-12-abc xapp-1-A123-12345-shorttok")) == []


def test_detect_findings_uses_exact_match_span_for_context_window():
    hex_key = "deadbeef00112233445566778899aabb"
    # First occurrence is private; second occurrence (far later) is inside a public ipgeolocation URL.
    text = (
        f'const internal = "https://internal.example.test/?apiKey={hex_key}";'
        + (" " * 200)
        + f'const geo = "https://api.ipgeolocation.io/ipgeo?apiKey={hex_key}";'
    )
    results = list(secrets.detect_findings(text))
    assert len(results) == 2
    assert results[0][2][:2] == ("private_credential", "medium")
    assert results[1][2][:2] == ("public_client_key", "low")


# --- 5. web_posture.py: AI workbenches, risky ports, appliance tightening, TLS posture ---

@pytest.mark.parametrize(("html", "expected_label", "expected_severity", "should_report"), [
    (b"<html><title>Open WebUI</title></html>", "open_webui", "medium", True),
    (b"<html><title>Dify - Studio</title></html>", "dify_ui", "medium", True),
    (b"<html><title>n8n.io - Workflow Automation</title></html>", "n8n_ui", "high", True),
    (b"<html><title>LiteLLM Proxy</title></html>", "litellm_proxy", "high", True),
    (b"<html><title>Langfuse</title></html>", "langfuse_ui", "medium", True),
    (b"<html><title>Flowise - Low-code LLM</title></html>", "flowise_ui", "high", True),
    (b"<html><title>AnythingLLM</title></html>", "anythingllm_ui", "medium", True),
    (b"<html><title>Chainlit</title></html>", "chainlit_ui", "low", False),
    (b'<html><div data-testid="stApp">App</div></html>', "streamlit_app", "low", False),
    (b"<html><title>TensorBoard</title></html>", "tensorboard_ui", "medium", True),
    (b"<html><title>Kubeflow Central Dashboard</title></html>", "kubeflow_ui", "medium", True),
])
def test_expanded_ai_workbenches_and_reportable_threshold(html, expected_label, expected_severity, should_report):
    posture = web_posture.inspect(200, [("Content-Type", "text/html")], html)
    assert expected_label in posture["ai_workbench"]
    assert web_posture.SEVERITY[expected_label] == expected_severity
    rep = web_posture.reportable(posture)
    if should_report:
        assert rep is not None and rep[0] == expected_severity
    else:
        assert rep is None


def test_flowise_embed_widget_does_not_trigger_flowise_ui_finding():
    embed_page = (
        b"<html><head><title>Acme Marketing</title></head><body>"
        b'<script type="module" src="https://cdn.jsdelivr.net/npm/flowise-embed/dist/web.js"></script>'
        b"<flowise-fullchatbot></flowise-fullchatbot></body></html>"
    )
    posture = web_posture.inspect(200, [("Content-Type", "text/html")], embed_page)
    assert "ai_workbench" not in posture
    assert web_posture.reportable(posture) is None

    # Real Flowise API endpoint reference still triggers flowise_ui
    real_flowise = b'<html><body><script>fetch("/api/v1/chatflows")</script></body></html>'
    real_posture = web_posture.inspect(200, [("Content-Type", "text/html")], real_flowise)
    assert "flowise_ui" in real_posture["ai_workbench"]
    assert web_posture.reportable(real_posture)[0] == "high"


def test_expanded_risky_ports_cover_cloud_native_ai_and_vector_dbs():
    expected = {
        2379: "critical", 10250: "critical",
        11434: "high", 6333: "high", 6334: "high", 19530: "high", 8265: "high",
        8888: "high", 8200: "high", 8500: "high", 5984: "high", 8123: "high",
        9000: "medium", 9090: "medium", 5000: "medium", 5672: "medium", 9092: "medium",
        4222: "medium", 7474: "medium", 7687: "medium",
    }
    for port, sev in expected.items():
        assert port in web_posture.RISKY_PORTS
        assert web_posture.RISKY_PORTS[port][1] == sev

    facts = {"ports": [443, 11434, 6333, 2379], "tags": []}
    assert web_posture.flag_risky_ports(facts) is True
    assert facts["severity"] == "critical"
    assert [row["port"] for row in facts["risky_ports"]] == [2379, 6333, 11434]

    cdn_facts = {"ports": [2379, 10250, 11434], "tags": ["cdn"]}
    assert web_posture.flag_risky_ports(cdn_facts) is False


def test_appliance_sigs_avoid_marketing_false_positives_but_catch_real_markers():
    marketing = (
        b"<html><head><title>Technology Partners</title></head><body>"
        b"We integrate with Citrix, Ivanti, Pulse Secure, Fortinet, Juniper, SonicWall, and F5 BIG-IP "
        b"for clientless enterprise connectivity.</body></html>"
    )
    clean_posture = web_posture.inspect(200, [("Server", "nginx")], marketing)
    assert "appliances" not in clean_posture

    # Real appliance headers/cookies/paths still match
    f5 = web_posture.inspect(200, [("Set-Cookie", "BIGipServerpool_web=12345; path=/")], b"<html>ok</html>")
    assert "F5 BIG-IP" in f5["appliances"]

    citrix = web_posture.inspect(302, [("Set-Cookie", "NSC_TMAS=xyz; path=/")], b"<html>/vpn/index.html</html>")
    assert "Citrix ADC / Gateway" in citrix["appliances"]

    forti = web_posture.inspect(200, [("Set-Cookie", "SVPN_COOKIE=abc")], b"<html>/remote/login</html>")
    assert "FortiGate / FortiOS" in forti["appliances"]

    pan = web_posture.inspect(200, [], b"<html><title>GlobalProtect Portal</title></html>")
    assert "PAN-OS / GlobalProtect" in pan["appliances"]

    sonic = web_posture.inspect(200, [("Server", "SonicWALL")], b"<html>NetExtender</html>")
    assert "SonicWall SSL-VPN" in sonic["appliances"]

    # Common CSS/JS class names containing "ns_af" and header-only markers appearing in body text must NOT trigger
    css_and_body_noise = (
        b"<html><style>.icons_after::after{content:'';}.buttons_after{display:block;}</style>"
        b"<script>const x = 'ns_af dsid=1 dshost=a bigipserver f5-trafficshield mrhsession "
        b"svpn_cookie gpsslvpn pan-os nsc_tmas citrix_ns_id';</script></html>"
    )
    noisy_posture = web_posture.inspect(200, [("Server", "nginx")], css_and_body_noise)
    assert "appliances" not in noisy_posture

    # Real ns_af= cookie in headers still detects Citrix ADC / Gateway
    ns_cookie = web_posture.inspect(200, [("Set-Cookie", "ns_af=abc123; Path=/; Secure")], b"<html>ok</html>")
    assert "Citrix ADC / Gateway" in ns_cookie["appliances"]

    # Real header-only markers still trigger their respective appliances
    ivanti_hdr = web_posture.inspect(200, [("Set-Cookie", "DSID=abc123; Path=/")], b"<html>ok</html>")
    assert "Ivanti Connect Secure" in ivanti_hdr["appliances"]
    f5_hdr = web_posture.inspect(200, [("Set-Cookie", "MRHSession=abc123; Path=/")], b"<html>ok</html>")
    assert "F5 BIG-IP" in f5_hdr["appliances"]
    pan_hdr = web_posture.inspect(200, [("Set-Cookie", "GPSSLVPN=1; Path=/")], b"<html>ok</html>")
    assert "PAN-OS / GlobalProtect" in pan_hdr["appliances"]


def test_tls_posture_and_reportable_tls():
    now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)

    # Healthy TLS 1.3 + 90 days remaining + complete chain
    ok = web_posture.tls_posture("TLSv1.3", "Aug 30 12:00:00 2026 GMT", chain_complete=True, now_dt=now)
    assert ok == {
        "weak_tls": False,
        "cert_expired": False,
        "cert_expiring_soon": False,
        "days_remaining": 90,
        "incomplete_chain": False,
    }
    assert web_posture.reportable_tls(ok) is None

    # Incomplete chain alone is tracked without opening a TLS finding
    incomplete = web_posture.tls_posture("TLSv1.2", "2026-09-01T12:00:00Z", chain_complete=False, now_dt=now)
    assert incomplete["incomplete_chain"] is True
    assert web_posture.reportable_tls(incomplete) is None

    # Deprecated TLS (<1.2) -> medium
    weak = web_posture.tls_posture("TLSv1.1", "Aug 30 12:00:00 2026 GMT", now_dt=now)
    assert weak["weak_tls"] is True
    sev, note = web_posture.reportable_tls(weak)
    assert sev == "medium" and "deprecated TLS" in note

    # Expired cert -> medium
    expired = web_posture.tls_posture("TLSv1.2", "May 20 12:00:00 2026 GMT", now_dt=now)
    assert expired["cert_expired"] is True and expired["cert_expiring_soon"] is False
    assert expired["days_remaining"] == -12
    sev, note = web_posture.reportable_tls(expired)
    assert sev == "medium" and "expired" in note

    # Expiring soon (<14 days) -> low
    soon = web_posture.tls_posture("TLSv1.3", "2026-06-08T12:00:00Z", now_dt=now)
    assert soon["cert_expired"] is False and soon["cert_expiring_soon"] is True
    assert soon["days_remaining"] == 7
    sev, note = web_posture.reportable_tls(soon)
    assert sev == "low" and "7d" in note

    # Exact 14-day boundary -> not expiring soon
    boundary = web_posture.tls_posture("TLSv1.3", "2026-06-15T12:00:00Z", now_dt=now)
    assert boundary["cert_expiring_soon"] is False and boundary["days_remaining"] == 14
    assert web_posture.reportable_tls(boundary) is None

    # Weak TLS + expiring soon -> medium dominates low
    both = web_posture.tls_posture("TLSv1", "2026-06-05T12:00:00Z", now_dt=now)
    sev, note = web_posture.reportable_tls(both)
    assert sev == "medium" and "deprecated TLS" in note and "4d" in note
