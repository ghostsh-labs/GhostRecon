"""Calibration labeling fixture (driven by TestCalibrationBrowser). Args: base file"""
import json
import sys
from playwright.sync_api import sync_playwright, expect

base, path = sys.argv[1:]
step = lambda s: print("ok  " + s, flush=True)

with sync_playwright() as p:
    browser = p.chromium.launch(channel="msedge")
    page = browser.new_page(viewport={"width": 1500, "height": 950})
    errors = []
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(f"{base}/#calibration")
    expect(page.locator("#page-title")).to_have_text("Dedup calibration")
    expect(page.locator(".rail a[href='#calibration']")).to_have_attribute("aria-current", "page")
    cards = page.locator("#cal-list .cal-pair")
    expect(cards).to_have_count(30)
    expect(page.locator("#cal-progress")).to_have_text("0 of 30 pairs labelled")
    first = cards.nth(0)
    expect(first).to_contain_text("Finding A")
    expect(first).to_contain_text("Suggested (Claude, not counted)")
    step("30 pairs listed, 0 labelled, suggestion marked as not counted")

    first.locator(".cal-note").fill("same object, reworded")
    first.get_by_role("button", name="duplicate", exact=True).click()
    expect(page.locator("#cal-progress")).to_have_text("1 of 30 pairs labelled")
    first = page.locator("#cal-list .cal-pair").nth(0)
    expect(first.locator(".cal-state")).to_have_text("Your label: duplicate")
    expect(first.get_by_role("button", name="duplicate", exact=True)).to_have_attribute("aria-pressed", "true")
    saved = json.load(open(path, encoding="utf-8"))["pairs"][0]
    assert saved["operator_label"] == "duplicate" and saved["operator_note"] == "same object, reworded" and saved["reviewed_at"], saved
    step("label + note saved to the file on disk")

    second = page.locator("#cal-list .cal-pair").nth(1)
    second.get_by_role("button", name="borderline").click()
    expect(page.locator("#cal-progress")).to_have_text("2 of 30 pairs labelled")
    page.locator("#cal-filter").select_option("todo")
    expect(page.locator("#cal-list .cal-pair")).to_have_count(28)
    page.locator("#cal-filter").select_option("done")
    expect(page.locator("#cal-list .cal-pair")).to_have_count(2)
    page.reload()
    expect(page.locator("#cal-progress")).to_have_text("2 of 30 pairs labelled")
    step("filters work; labels persist across reload")

    page.locator("#cal-filter").select_option("all")
    page.locator("#cal-list .cal-pair").nth(0).get_by_role("button", name="Clear").click()
    expect(page.locator("#cal-progress")).to_have_text("1 of 30 pairs labelled")
    with page.expect_download() as dl:
        page.locator("#cal-export").click()
    data = json.load(open(dl.value.path(), encoding="utf-8"))
    assert [x["id"] for x in data["pairs"] if x["operator_label"]] == ["cal-02"], data["pairs"][:2]
    step("clear works; Export JSON downloads the labelled file")
    assert not errors, errors
    browser.close()
print("CALIBRATION FIXTURE PASSED")
