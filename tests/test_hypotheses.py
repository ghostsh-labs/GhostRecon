"""Hypotheses get a test, not a shrug: every lead the analyst raises names the check that would settle it, the
sweep runs that check, and the lead ends up confirmed (with a verbatim excerpt), ruled out, or open for a stated
reason. Leads that recorded responses already answer are settled in code."""

import json

import pytest

import ghostrecon
from harness import checks, sweep_engine
from harness.state import Investigation, lock
from test_sweep_engine import Planner, Tools, activity, case, config, record, sweep  # noqa: F401 (case: fixture)

SHELL = {"http_status": 200, "title": "GLI Binary Request", "content_type": "text/html", "content_length": 562}


def response(case, url, **facts):
    host = url.split("/")[2]
    return record(case, "verify", url, {"url": url, "host": host, **facts}, kind="url")


def references(case, urls):
    with lock(case):
        db = Investigation(case)
        edge = ghostrecon.pivot(db, "domain", "www.example.test", "probe", "active")
        observed = ghostrecon.observe(db, edge, "fixture", {"host": "www.example.test"}, "e" * 64)["artifact"]
        ghostrecon.record_references(db, edge, urls, observed)
        db.save()


def outcomes(case):
    db = Investigation(case)
    found = {}
    for row in db.findings["findings"].values():
        url = db.planner["artifacts"][row["artifact"]]["facts"]["url_reference"]
        found[url] = (row["status"], row.get("check", {}).get("outcome"))
    return found


# Settled in code ----------------------------------------------------------------------------------

def test_recorded_responses_rule_out_challenge_auth_catch_all_and_missing_pages(case):
    base = "https://app.example.test"
    response(case, f"{base}/phpinfo.php", http_status=403, title="Just a moment...", content_type="text/html")
    response(case, f"{base}/api/Account/GetUserOrganizations", http_status=401, www_authenticate="Bearer")
    response(case, f"{base}/api/BinaryRequest/AddAttachments", **SHELL)
    response(case, f"{base}/api/Account/Login", **SHELL)  # the same page for a second path: the app shell
    response(case, f"{base}/old/", http_status=404)
    response(case, f"{base}/admin/", http_status=302, redirect_location="/login")
    response(case, f"{base}/backup/", http_status=200, title="Index of /backup", content_type="text/html",
             content_length=1880)
    urls = [f"{base}{path}" for path in ("/phpinfo.php", "/api/Account/GetUserOrganizations",
                                         "/api/BinaryRequest/AddAttachments", "/api/Account/Login", "/old/",
                                         "/admin/", "/backup/", "/never-requested/")]
    references(case, urls)
    with lock(case):
        db = Investigation(case)
        assert checks.settle(db) == 7
        db.save()
    assert outcomes(case) == {
        urls[0]: ("false_positive", "cdn_challenge"), urls[1]: ("false_positive", "auth_required"),
        urls[2]: ("false_positive", "app_shell"), urls[3]: ("false_positive", "app_shell"),
        urls[4]: ("false_positive", "not_served"), urls[5]: ("false_positive", "redirect"),
        # Served content stays a lead, now with the evidence attached; an unrequested URL is untouched.
        urls[6]: ("unverified", "content"), urls[7]: ("unverified", None)}
    db = Investigation(case)
    closed = [row for row in db.findings["findings"].values() if row["status"] == "false_positive"]
    assert all(row["history"][-1]["by"] == "ghostrecon check" and row["history"][-1]["reason"] for row in closed)
    assert checks.tally(db) == {"confirmed": 0, "refuted": 6, "open": 1, "needs_scope": 0, "inconclusive": 0,
                                "pending": 0}


def test_the_exposures_catch_all_page_rules_out_the_same_page_elsewhere(case):
    record(case, "exposures", "share.example.test", {
        "host": "share.example.test", "baseline_status": 200, "catch_all": True,
        "baseline": {"status": 200, "content_type": "text/html", "length": 4096, "title": "Share"}, "checked": []})
    url = "https://share.example.test/.git/HEAD"
    response(case, url, http_status=200, title="Share", content_type="text/html", content_length=4096)
    references(case, [url])
    with lock(case):
        db = Investigation(case)
        checks.settle(db)
        db.save()
    assert outcomes(case) == {url: ("false_positive", "app_shell")}


def test_an_operators_own_triage_is_never_overridden(case):
    url = "https://app.example.test/old/"
    response(case, url, http_status=404)
    references(case, [url])
    with lock(case):
        db = Investigation(case)
        (fid, row), = db.findings["findings"].items()
        row["status"] = "confirmed_exposure"
        checks.settle(db)
        assert row["status"] == "confirmed_exposure" and "check" not in row


# Tested in the sweep ------------------------------------------------------------------------------

def analyst_once(exposures):
    state = {"done": False}

    def analysis(payload):
        if state["done"]:
            return {"observations": [], "exposures": []}
        state["done"] = True
        assert {tool["name"] for tool in payload["tools"]} >= {"takeover", "dnsx"}
        cited = payload["artifacts"][0]["artifact"]
        return {"observations": [], "exposures": [{"artifact": cited, **item} for item in exposures]}

    return analysis


def test_a_hypothesis_is_tested_with_its_check_and_ruled_out_by_the_reviewer(case):
    tools = Tools(case, {("ct", "example.test"): ["legacy.example.test"],
                         ("takeover", "legacy.example.test"): {"host": "legacy.example.test",
                                                               "classification": "claimed",
                                                               "cname_target": "legacy.azurewebsites.net"}})
    analysis = analyst_once([
        {"category": "dangling_dns", "note": "legacy may point at a deleted app",
         "check": {"tool": "takeover", "target": "legacy.example.test"}},
        # Untestable maybes are kept as notes, not leads.
        {"category": "shadow_it", "note": "who owns legacy?"}])
    judged = []

    def review(payload):
        judged.append(payload)
        (item,) = payload["hypotheses"]
        assert item["check"] == "takeover on legacy.example.test" and item["evidence"]
        return {"judgements": [{"id": item["id"], "verdict": "refuted", "impact": "none", "preconditions": [],
                                "reason": "the CNAME target is claimed and resolving"}]}

    def second_turn(payload):
        leads = [lead for lead in payload["leads"] if lead["type"] == "hypothesis_check"]
        assert [(lead["tool"], lead["target"]) for lead in leads] == [("takeover", "legacy.example.test")]
        return json.dumps([{"tool": "takeover", "target": "legacy.example.test", "lead_id": leads[0]["lead_id"]}])

    planner = Planner([[{"tool": "ct", "target": "example.test"}]], analysis=analysis, review=review)
    replies = iter([None, second_turn])

    def engine(name, payload):
        if payload["instructions"].startswith("You are the RECON PLANNER"):
            turn = next(replies, None)
            if callable(turn):
                planner.payloads.append(payload)
                return turn(payload)
        return planner(name, payload)

    sweep_engine.run_sweep(config(case, analyze=True), execute=tools, describe=ghostrecon.describe_error,
                           invoke=engine)
    assert ("takeover", "legacy.example.test") in tools.calls and len(judged) == 1
    db = Investigation(case)
    (row,) = db.findings["findings"].values()
    assert row["category"] == "dangling_dns" and row["status"] == "false_positive"
    assert row["check"]["state"] == "refuted" and row["history"][-1]["by"] == "reviewer, from the check's evidence"
    assert any(isinstance(item.get("facts"), dict) and item["facts"].get("untestable")
               for item in db.planner["artifacts"].values())
    assert any(entry["summary"] == "Hypotheses: 0 confirmed, 1 ruled out, 0 left open" for entry in activity(case))


def test_a_check_confirms_only_with_an_excerpt_from_its_own_evidence(case):
    record(case, "ct", "example.test", ["files.example.test"])
    real = "https://files.example.test/backup/"
    other = "https://files.example.test/export/"
    tools = Tools(case, {
        ("probe", "files.example.test"): {"host": "files.example.test", "url_references": [real, other]},
        ("verify", real): {"url": real, "host": "files.example.test", "http_status": 200, "title": "Index of /backup",
                           "content_type": "text/html", "content_length": 1880,
                           "body_snippet": "db-2026-12-01.sql.gz 4.1G"},
        ("verify", other): {"url": other, "host": "files.example.test", "http_status": 200,
                            "title": "Exports", "content_type": "text/html", "content_length": 912}})
    analysis = analyst_once([
        {"category": "exposed_storage", "note": "the backup folder may list dumps",
         "check": {"tool": "verify", "target": real}},
        {"category": "exposed_storage", "note": "the export folder may list data",
         "check": {"tool": "verify", "target": other}}])

    def review(payload):
        rows = {item["check"]: item for item in payload["hypotheses"]}
        listing = rows[f"verify on {real}"]
        sha = listing["evidence"][0]["artifact_sha256"]
        return {"judgements": [
            {"id": listing["id"], "verdict": "confirmed", "artifact_sha256": sha,
             "quoted_excerpt": "db-2026-12-01.sql.gz", "impact": "data", "preconditions": [],
             "reason": "a database dump is listed for anyone"},
            {"id": rows[f"verify on {other}"]["id"], "verdict": "confirmed", "artifact_sha256": sha,
             "quoted_excerpt": "customers.csv", "impact": "data", "preconditions": [], "reason": "made up"}]}

    planner = Planner([[{"tool": "probe", "target": "files.example.test"}],
                       [{"tool": "verify", "target": real}, {"tool": "verify", "target": other}]],
                      analysis=analysis, review=review)
    sweep(case, planner, tools, analyze=True, mode="active")
    db = Investigation(case)
    rows = {db.planner["artifacts"][row["artifact"]]["facts"]["check"]["target"]: row
            for row in db.findings["findings"].values()}
    assert rows[real]["status"] == "confirmed_exposure" and rows[real]["severity"] == "critical"
    assert rows[real]["check"]["state"] == "confirmed"
    assert rows[other]["status"] == "unverified" and rows[other]["check"]["state"] == "inconclusive"
    assert "excerpt is not in the check's served evidence" in rows[other]["check"]["reason"]


def test_a_check_outside_the_scope_stays_open_with_the_command_it_needs(case):
    record(case, "ct", "example.test", ["vpn.example.test"])
    tools = Tools(case, {("probe", "vpn.example.test"): {"host": "vpn.example.test", "address": "93.184.215.9",
                                                         "http_status": 403}})
    analysis = analyst_once([{"category": "exposed_service", "note": "the gateway's address may expose more",
                              "check": {"tool": "probe", "target": "93.184.215.9"}}])
    planner = Planner([[{"tool": "probe", "target": "vpn.example.test"}]], analysis=analysis)
    sweep(case, planner, tools, analyze=True, mode="active")
    db = Investigation(case)
    (row,) = db.findings["findings"].values()
    assert row["check"]["state"] == "needs_scope" and "scope add 93.184.215.9" in row["check"]["reason"]
    assert any("1 need scope approval" in entry["summary"] for entry in activity(case))


def test_verify_never_requests_an_action_route_or_a_url_already_on_record(case):
    known = "https://app.example.test/api/v2/orders"
    response(case, known, http_status=401)
    engine = sweep_engine.Sweep(config(case, mode="active"), execute=None, describe=str, invoke=None)
    db = Investigation(case)
    engine.situation(db, set(), {})
    assets = {"url": [known, "https://app.example.test/api/BinaryRequest/RemoveImageRequest"], "domain": []}
    for url, reason in ((assets["url"][1], "named like an action"), (known, "already requested")):
        with pytest.raises(sweep_engine.Rejected, match=reason):
            engine.validate({"tool": "verify", "target": url}, assets, set(), set())
