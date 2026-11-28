import sys
from pathlib import Path
from uuid import uuid4
from playwright.sync_api import sync_playwright, expect

base, exploration = sys.argv[1:]
with sync_playwright() as playwright:
    browser = playwright.chromium.launch(channel="msedge")
    page = browser.new_page()
    page.goto(f"{base}/?exp={exploration}#overview")
    assert page.locator(".rail nav a").evaluate_all(
        "(links) => links.map(link => link.hash)") == ["#overview", "#scope", "#tasks-index", "#intake", "#calibration"]
    rows = page.locator(".finding-row")
    expect(rows).to_have_count(3)
    state_filter = page.get_by_label("Filter finding state")
    legacy = rows.filter(has_text="legacy_confirmed example")
    pending = rows.filter(has_text="pending_review example")
    expect(legacy).to_contain_text("Legacy · review required")
    warning = "Duplicates unchecked · program unverified"
    expect(page.locator("#identity-warning")).to_be_visible()
    expect(legacy).to_contain_text(warning)
    expect(pending).to_contain_text("Not submission ready")
    expect(page.locator("#metric-findings")).to_have_text("0")
    page.locator("#attention-review").click()
    expect(page.locator("#findings.attention-target")).to_be_in_viewport()
    # Phase 3: the unverified-program item opens the Program scope link flow.
    page.locator("#attention-program").focus()
    page.keyboard.press("Enter")
    expect(page.locator("#link-form.attention-target")).to_be_in_viewport()
    expect(page.locator("#findings.attention-target")).to_have_count(0)
    expect(page.locator("#link-form.attention-target")).to_have_count(0, timeout=3000)
    assert page.url.endswith("#scope")
    expect(page.locator("#page-title")).to_have_text("Program scope")
    page.get_by_role("button", name="Cancel").click()
    page.locator('nav a[href="#overview"]').click()
    expect(page.locator("#page-title")).to_have_text("Mission control")
    for row in [pending, legacy]:
        row.get_by_role("button", name="Review finding").click()
        form = page.locator("#finding-form")
        expect(form).to_be_visible()
        expect(form).to_contain_text(warning)
        expect(form).to_contain_text("https://example.com/fixture")
        expect(form).to_contain_text("fixture excerpt")
        evidence = page.request.get(base + form.locator("a").get_attribute("href"))
        assert evidence.ok and evidence.json()["fields"]["receipt"] == "fixture receipt"
        expect(form.get_by_label("Reviewer name")).to_have_value("")
        expect(form.get_by_role("checkbox")).not_to_be_checked()
        if row is pending:
            form.get_by_role("button", name="Cancel").click()
            continue
        form.get_by_label("Reviewer name").fill("Browser fixture")
        form.get_by_label("Review note").fill("Reviewed fixture evidence")
        form.get_by_role("checkbox").check()
        form.get_by_role("button", name="Accept finding").click()
    expect(legacy).to_contain_text("Accepted")
    expect(legacy).to_contain_text("Browser fixture")
    expect(legacy).to_contain_text(warning)
    expect(page.locator("#metric-findings")).to_have_text("1")
    snapshot = page.request.get(f"{base}/api/state?exp={exploration}").json()
    for finding in snapshot["findings"]:
        row = rows.filter(has_text=finding["summary"])
        expect(row.locator("small").first).to_have_text(
            "Submission ready" if finding["submission_ready"] else "Not submission ready")
        if finding["submission_ready"]:
            assert finding["accepted_at"]
    with page.expect_download() as download:
        page.locator("#download").click()
    summary = Path(download.value.path()).read_text(encoding="utf-8")
    assert "[Needs review · Not submission ready] pending_review example" in summary
    state_filter.select_option("confirmed")
    expect(rows).to_have_count(1)
    with page.expect_download() as download:
        page.locator("#download").click()
    summary = Path(download.value.path()).read_text(encoding="utf-8")
    assert "[Accepted · Submission ready]" in summary and "pending_review example" not in summary
    expect(page.locator("#activity")).to_contain_text("Browser fixture accepted finding")
    follow = page.locator("#follow")
    follow.uncheck()
    expect(page.locator("#follow-label")).to_contain_text("Paused")
    follow.check()
    expect(page.locator("#follow-label")).to_contain_text("Following latest")
    page.locator('nav a[href="#scope"]').click()
    page.get_by_role("button", name="Link verified program").click()
    link = page.locator("#link-form")
    link.get_by_label("Verified registry program").select_option("new")
    link.get_by_label("Registry name").fill("Browser fixture")
    link.get_by_label("Registry platform").fill("private")
    ref = "fixture/" + uuid4().hex
    link.get_by_label("Verified listing or private authorization reference").fill(ref)
    link.get_by_label("Verified by").fill("Fixture operator")
    link.get_by_role("button", name="Confirm program link").click()
    expect(page.locator("#identity-warning")).to_be_hidden()
    expect(page.locator("#registry-record")).to_contain_text(ref)
    expect(page.locator("#attention-program")).to_be_hidden()
    page.locator('nav a[href="#overview"]').click()
    state_filter.select_option("")
    expect(legacy).not_to_contain_text(warning)
    expect(legacy).to_contain_text("Duplicates unchecked")
    pending.get_by_role("button", name="Review finding").click()
    expect(page.locator("#review-identity")).to_have_text("Duplicates unchecked")
    page.get_by_role("button", name="Cancel").click()
    page.locator("#newbtn").click()
    picker = page.locator("#intake-choice").get_by_label("Verified registry program")
    expect(picker.locator("option").filter(has_text=ref)).to_have_count(1)
    browser.close()
