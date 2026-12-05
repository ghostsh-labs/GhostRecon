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
    ("9873f8ff0353402b9fdb876ad10000b9", "https://api.ipgeolocation.io/ipgeo?apiKey=", "public_client_key"),
    ("9873f8ff0353402b9fdb876ad10000b9", "https://internal.example.test/?apiKey=", "private_credential"),
    ("sk_live_" + "a1B2c3D4e5F6g7", "", "private_credential"),
])
def test_publishable_keys_are_classified_low(value, window, expected):
    classification, severity, remediation = classify("credential_assignment", value, window)
    assert classification == expected
    assert severity == ("low" if expected == "public_client_key" else "medium")
    assert ("restrictions" in remediation) == (expected == "public_client_key")


def test_rows_carry_hash_and_classification_but_never_the_raw_value():
    key = "9873f8ff0353402b9fdb876ad10000b9"
    page = f'ipLookupUrl:"https://api.ipgeolocation.io/ipgeo?apiKey={key}"'
    (row,) = project_credentials([("credential_assignment", key, {})], "site", "site", context=page)
    assert row["secret_value_hash"] == value_hash(key) and key not in json.dumps(row)
    assert row["classification"] == "public_client_key" and row["severity"] == "low"
    assert row["masked_preview"] == "9873********b9"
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
