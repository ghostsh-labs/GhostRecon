import json

import pytest

from harness import pwbrowser


def _state(tmp_path, name, cookies):
    p = tmp_path / name
    p.write_text(json.dumps({"cookies": cookies, "origins": []}), encoding="utf-8")
    return str(p)


def test_have_playwright_is_bool():
    assert isinstance(pwbrowser.have_playwright(), bool)


def test_storage_state_to_cookie_header(tmp_path):
    s = _state(tmp_path, "a.json", [
        {"name": "sess", "value": "ALICE", "domain": ".wolt.com"},
        {"name": "csrf", "value": "t1", "domain": "wolt.com"},
        {"name": "other", "value": "x", "domain": "google.com"}])
    hdr = pwbrowser.storage_state_to_cookie_header(s, "restaurant-api.wolt.com")
    assert "sess=ALICE" in hdr and "csrf=t1" in hdr and "other=x" not in hdr


def test_build_identities_from_states(tmp_path):
    a = _state(tmp_path, "a.json", [{"name": "sess", "value": "ALICE", "domain": ".wolt.com"}])
    b = _state(tmp_path, "b.json", [{"name": "sess", "value": "BOB", "domain": ".wolt.com"}])
    cfg = pwbrowser.build_identities_from_states(a, {"B": b}, "wolt.com", owner_markers=["uid-1"])
    assert cfg["owner"]["headers"]["Cookie"] == "sess=ALICE"
    assert cfg["others"][0]["label"] == "B"
    assert cfg["others"][0]["headers"]["Cookie"] == "sess=BOB"
    assert cfg["owner_markers"] == ["uid-1"] and cfg["include_anon"] is True


def test_build_identities_no_cookies_raises(tmp_path):
    empty = _state(tmp_path, "e.json", [])
    with pytest.raises(ValueError):
        pwbrowser.build_identities_from_states(empty, {}, "wolt.com")
