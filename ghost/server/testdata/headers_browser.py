"""Program headers UI fixture (driven by TestProgramHeadersBrowser). Args: base exp"""
import sys
from playwright.sync_api import sync_playwright, expect

base, exp = sys.argv[1:]
with sync_playwright() as p:
    browser = p.chromium.launch(channel="msedge")
    page = browser.new_page(viewport={"width": 1500, "height": 1000})
    errors = []
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(f"{base}/?exp={exp}#scope")
    box = page.locator("#scope-headers")
    expect(box).to_contain_text("No researcher headers configured")
    page.locator("#headers-edit").click()
    page.locator("#headers-input").fill("Authorization: Bearer x")
    page.get_by_role("button", name="Save headers").click()
    expect(page.locator("#headers-status")).to_contain_text("Not saved:")
    expect(box).to_contain_text("No researcher headers configured")
    page.locator("#headers-input").fill("X-HackerOne-Researcher: fixture-handle\nUser-Agent: fixture-ua")
    page.get_by_role("button", name="Save headers").click()
    expect(box.locator("li")).to_have_count(2)
    expect(box.locator("li").first).to_have_text("X-HackerOne-Researcher: fixture-handle")
    expect(page.locator("#headers-form")).to_be_hidden()
    page.wait_for_timeout(3500)  # survives a state refresh
    expect(box.locator("li")).to_have_count(2)
    page.locator("#headers-edit").click()
    expect(page.locator("#headers-input")).to_have_value("X-HackerOne-Researcher: fixture-handle\nUser-Agent: fixture-ua")
    # The only expected console error is the browser logging the deliberately refused (400) save.
    assert sum("status of 400" in e for e in errors) == 1, errors
    assert not [e for e in errors if "status of 400" not in e], errors
    browser.close()
print("HEADERS FIXTURE PASSED")
