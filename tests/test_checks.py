from harness.checks import analyze_response, rank


def names(sigs):
    return {s.name for s in sigs}


def test_sql_error_and_stack():
    body = b'{"error":"You have an error in your SQL syntax near x"}'
    assert "sql-error" in names(analyze_response("u", 500, {}, body))
    tb = b"Traceback (most recent call last):\n  File app.py line 3"
    assert "stack-trace" in names(analyze_response("u", 500, {}, tb))


def test_secret_and_jwt():
    body = (b'{"key":"AKIAIOSFODNN7EXAMPLE","t":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9'
            b'.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF1234567890ghiJKL"}')
    n = names(analyze_response("u", 200, {}, body))
    assert "secret" in n and "jwt" in n


def test_internal_host():
    assert "internal-host" in names(
        analyze_response("u", 200, {}, b'{"backend":"10.0.3.14:8080"}'))


def test_cors_star_with_credentials_is_low():
    # invalid combo (browsers reject) -> not exploitable -> low, not high
    sigs = analyze_response("u", 200, {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Credentials": "true"}, b"{}")
    cors = [s for s in sigs if s.name == "cors"]
    assert cors and cors[0].severity == "low"


def test_cors_specific_origin_with_credentials_is_medium():
    sigs = analyze_response("u", 200, {
        "Access-Control-Allow-Origin": "https://evil.example",
        "Access-Control-Allow-Credentials": "true"}, b"{}")
    cors = [s for s in sigs if s.name == "cors"]
    assert cors and cors[0].severity == "medium"


def test_reflection_marker():
    body = b'{"q":"claudeprobe7319"}'
    assert "reflection" in names(
        analyze_response("u", 200, {}, body, sent_marker="claudeprobe7319"))


def test_clean_response_has_no_high_signals():
    sigs = analyze_response("u", 200, {"content-type": "application/json"},
                            b'{"ok":true,"items":[]}')
    assert all(s.severity in ("info", "low") for s in sigs)


def test_rank_orders_by_severity():
    body = b'{"err":"SQL syntax error","note":"10.0.0.1"}'
    r = rank(analyze_response("u", 500, {"server": "nginx/1.2"}, body))
    assert r[0].severity == "high"       # sql-error first
    assert r[-1].severity == "info"      # version-disclosure last
