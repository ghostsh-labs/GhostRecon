import json

import pytest

import ghostrecon
from harness import recon
from harness.secrets import classify, detect, project_credentials, scrub, value_hash
from harness.state import Investigation, lock

REAL = "Zq7vR2mK9xLp4Tn8Ws3Yb6Hc"  # 24 chars, high entropy, no publishable prefix


def found(text):
    return [(kind, value) for kind, value in detect(text) if kind == "credential_assignment"]


@pytest.mark.parametrize("text", [
    'token = 12345', 'api_key: 0', 'version_token="2.10"', 'password = "changeme"', "apiKey='your_api_key'",
    'secret = undefined', 'token="null"', 'api_key = "xxxxxxxxxxxx"', 'password=aaaaaaaaaaaaaaaaaa',
])
def test_generic_assignment_noise_is_dropped(text):
    assert found(text) == []


def test_real_assignment_is_still_detected():
    assert found(f'const config = {{apiKey: "{REAL}"}};') == [("credential_assignment", REAL)]


@pytest.mark.parametrize("wrapper", [
    '<svg viewBox="0 0 24 24"><path d="M1 token={}"/></svg>',
    '<style>.btn{{--secret-token: {};}}</style>',
    '<img src="data:image/png;base64,iVBORw0KGgo{}token={}AAAA">',
])
def test_assignment_inside_svg_css_and_data_uri_is_ignored(wrapper):
    text = wrapper.format(REAL, REAL) if wrapper.count("{}") == 2 else wrapper.format(REAL)
    assert found(text) == []
    assert found("<p>token=" + REAL + "</p>" + text) == [("credential_assignment", REAL)]


def test_precise_patterns_still_scan_noise_regions_and_scrub_is_unchanged():
    aws = "AKIA" + "ABCDEFGHIJKLMNOP"
    text = f"<style>/* {aws} */</style>"
    assert ("aws_access_key", aws) in list(detect(text))
    assert "changeme" not in scrub('password = "changeme"')


def test_code_mode_drops_generic_assignments_but_keeps_typed_secrets():
    # A minified bundle: the generic apiKey= shape is caught normally; AIza is a real typed key.
    google = "AIza" + "C" * 35
    bundle = f'e}}))}}catch(e){{}};const apiKey="{REAL}";g="{google}";'
    assert ("credential_assignment", REAL) in list(detect(bundle))        # caught in normal text mode
    kinds = {kind for kind, _ in detect(bundle, code=True)}
    assert "credential_assignment" not in kinds                           # suppressed as code
    assert ("service_token", google) in list(detect(bundle, code=True))   # typed AIza key still found


@pytest.mark.parametrize(("value", "window", "expected"), [
    ("AIza" + "B" * 35, "", "public_client_key"),
    ("pk_live_" + "a1B2c3D4e5F6g7", "", "public_client_key"),
    ("pk_test_" + "a1B2c3D4e5F6g7", "", "public_client_key"),
    ("https://0123456789abcdef0123456789abcdef@o1.ingest.sentry.io/42", "", "public_client_key"),
    ("deadbeef00112233445566778899aabb", "https://api.ipgeolocation.io/ipgeo?apiKey=", "public_client_key"),
    ("deadbeef00112233445566778899aabb", "https://internal.example.test/?apiKey=", "private_credential"),
    ("sk_live_" + "a1B2c3D4e5F6g7", "", "private_credential"),
])
def test_publishable_keys_are_classified_low(value, window, expected):
    classification, severity, remediation = classify("credential_assignment", value, window)
    assert classification == expected
    assert severity == ("low" if expected == "public_client_key" else "medium")
    assert ("restrictions" in remediation) == (expected == "public_client_key")


def test_rows_carry_hash_and_classification_but_never_the_raw_value():
    key = "deadbeef00112233445566778899aabb"
    page = f'ipLookupUrl:"https://api.ipgeolocation.io/ipgeo?apiKey={key}"'
    (row,) = project_credentials([("credential_assignment", key, {})], "site", "site", context=page)
    # The raw value rides only on the transient _reveal key (stripped at record() into the local vault); the
    # masked projection that reaches the graph never carries it.
    reveal = row.pop("_reveal")
    assert reveal["value"] == key and key in reveal["context"]
    assert row["secret_value_hash"] == value_hash(key) and key not in json.dumps(row)
    assert row["classification"] == "public_client_key" and row["severity"] == "low"
    assert row["masked_preview"] == "dead********bb"
    assert value_hash(key) != value_hash(key + "x") and len(value_hash(key)) == 64


def test_same_secret_on_two_pages_is_one_finding_with_occurrences(tmp_path):
    (tmp_path / "scope.json").write_text(json.dumps({"investigation": "x", "allow": [], "exclude": []}))
    page = f'<script>var cfg = {{apiKey: "{REAL}"}};</script>'.encode()
    results = []
    for path in ("/", "/about"):
        facts, sha256, rows, platform = recon.observation("site.example.test", (200, [], page + path.encode()), {})
        with lock(tmp_path):
            db = Investigation(tmp_path)
            edge = ghostrecon.pivot(db, "domain", "site.example.test", "probe", "active")
            results.append(ghostrecon.observe(db, edge, platform, {"path": path}, sha256, rows))
            db.save()
    assert len(results[0]["findings"]) == 1 and results[1]["findings"] == []
    db = Investigation(tmp_path)
    assert len(db.findings["findings"]) == 1
    (credential,) = [row for row in db.planner["artifacts"].values() if row.get("secret_value_hash")]
    assert credential["occurrences"] == 2 and len(credential["seen_in_evidence"]) == 1
    assert REAL not in (tmp_path / "planner.json").read_text()


def test_one_page_repeating_a_secret_yields_one_finding(tmp_path):
    (tmp_path / "scope.json").write_text(json.dumps({"investigation": "x", "allow": [], "exclude": []}))
    page = f'token="{REAL}"; backup_token="{REAL}"; other_secret="{REAL}"'.encode()
    facts, sha256, rows, platform = recon.observation("site.example.test", (200, [], page), {})
    assert len(rows) == 3
    with lock(tmp_path):
        db = Investigation(tmp_path)
        edge = ghostrecon.pivot(db, "domain", "site.example.test", "probe", "active")
        result = ghostrecon.observe(db, edge, platform, {}, sha256, rows)
        db.save()
    assert len(result["findings"]) == 1


def test_2026_ai_baas_webhook_and_bundled_env_secrets_in_code_mode():
    openai_key = "sk-proj-" + "A9b8C7d6E5f4G3h2I1j0K9l8M7n6O5p4"
    anthropic_key = "sk-ant-api03-" + "Z1y2X3w4V5u6T7s8R9q0P1o2N3m4L5k6"
    hf_token = "hf_" + "Q1w2E3r4T5y6U7i8O9p0A1s2D3f4G5h6J7"
    supabase_pat = "sbp_" + "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
    slack_hook = ("https://hooks.slack.com/" + "services/" + "T12345678/" + "B87654321/"
                  + "AbCdEfGhIjKlMnOpQrStUvWx")
    sas_url = ("https://acmeprod.blob.core.windows.net/backups/db.bak?sv=2024-05-04&sp=r&"
               + "sig=AbCdEfGhIjKlMnOpQrStUvWxYz0123456789%3D")
    custom_env = "Xq9mP4vL8nK2wR7tY5jB3cF6hN1zD8sA"

    bundle = (
        f'const a="{openai_key}",b="{anthropic_key}",c="{hf_token}",d="{supabase_pat}";'
        f'const hook="{slack_hook}",sas="{sas_url}";'
        f'const env={{"NEXT_PUBLIC_INTERNAL_API_SECRET":"{custom_env}","apiKey":"ignored_minifier_var"}};'
    )
    hits = dict((value, kind) for kind, value in detect(bundle, code=True))
    assert hits[openai_key] == "ai_api_key"
    assert hits[anthropic_key] == "ai_api_key"
    assert hits[hf_token] == "ai_api_key"
    assert hits[supabase_pat] == "cloud_baas_token"
    assert hits[slack_hook] == "webhook_url"
    assert hits[sas_url] == "azure_sas_url"
    assert hits[custom_env] == "bundled_env_secret"
    assert "ignored_minifier_var" not in hits


def test_jwt_claim_decoding_separates_supabase_anon_from_service_role():
    import base64
    from harness import priority

    def make_jwt(payload):
        hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
        body = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
        return f"{hdr}.{body}.signatureValue123456"

    anon = make_jwt({"iss": "supabase", "ref": "abcdefghijklm", "role": "anon", "exp": 1999999999})
    service = make_jwt({"iss": "supabase", "ref": "abcdefghijklm", "role": "service_role", "exp": 1999999999})

    (anon_row,) = project_credentials([("jwt", anon, {})], "site", "site")
    (svc_row,) = project_credentials([("jwt", service, {})], "site", "site")
    anon_row.pop("_reveal", None)
    svc_row.pop("_reveal", None)

    assert anon_row["classification"] == "public_client_key" and anon_row["severity"] == "low"
    assert anon_row["jwt_claims"]["role"] == "anon"
    assert svc_row["classification"] == "private_credential" and svc_row["severity"] == "critical"
    assert svc_row["jwt_claims"]["role"] == "service_role"
    assert priority.tier({"status": "unverified", "category": "leaked_credential"},
                         {**anon_row, "confidence": "confirmed"}) == "low"
    assert priority.tier({"status": "unverified", "category": "leaked_credential"},
                         {**svc_row, "confidence": "confirmed"}) == "critical"
