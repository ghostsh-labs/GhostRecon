"""Page-level fixture: the real embedded dashboard against a test server whose engine
iteration is a stub (first call 6 s, later calls 300 ms). Asserts Run 1 re-entry is
gone past the old 4-second window, Run N=3 fires exactly 3, and Run until Stop halts.
Usage: python testdata/run_page_fixture.py <base-url> <exploration-id>
Prints POSTS=<n> last so the Go test can compare against the stub's call count.
"""
import json
import sys
from playwright.sync_api import sync_playwright, expect

base, exploration = sys.argv[1:]


def run_mode(r):
    try:
        return json.loads(r.post_data or "{}").get("mode", "step")
    except Exception:
        return "step"


with sync_playwright() as p:
    browser = p.chromium.launch(channel="msedge")
    page = browser.new_page()
    console_errors, posts = [], []  # posts holds the mode of each /run POST
    page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: console_errors.append(str(e)))
    page.on("request", lambda r: posts.append(run_mode(r)) if r.method == "POST" and r.url.endswith("/run") else None)
    page.goto(f"{base}/?exp={exploration}#overview")
    expect(page.locator("#run-mode")).to_have_text("Mode: reasoning-only")
    run1, runn, forever, stop = (page.locator(s) for s in ("#runbtn", "#run-n-btn", "#run-forever", "#run-stop"))
    expect(run1).to_be_enabled()
    expect(run1).to_have_text("Run 1")
    expect(page.locator("#run-n")).to_have_value("10")
    expect(page.locator("#run-note")).to_be_hidden()

    # Run 1: the first stub iteration takes 6 s. The old code re-enabled after 4 s.
    run1.click()
    expect(run1).to_be_disabled()
    expect(run1).to_have_text("Working…")
    page.wait_for_timeout(4500)
    assert len(posts) == 1, posts
    expect(run1).to_be_disabled()             # still in flight past the old 4 s timer
    run1.click(force=True)                    # a click on the disabled button does nothing
    page.wait_for_timeout(200)
    assert len(posts) == 1, f"re-entry: {len(posts)} POSTs"
    expect(page.locator("#run-progress")).to_contain_text("complete", timeout=15000)
    expect(run1).to_be_enabled()
    assert len(posts) == 1

    # Run N = 3
    page.locator("#run-n").fill("3")
    runn.click()
    expect(page.locator("#run-progress")).to_contain_text("Run complete · 3 iteration(s).", timeout=20000)
    assert len(posts) == 4, f"Run N=3 fired {len(posts) - 1}"

    # Run until Stop
    forever.click()
    expect(stop).to_be_visible()
    page.wait_for_function("document.querySelector('#run-progress').textContent.includes('2 done')", timeout=20000)
    stop.click()
    expect(stop).to_contain_text("Stopping — waiting for current iteration")
    expect(page.locator("#run-progress")).to_contain_text("Stopped after", timeout=20000)
    expect(stop).to_be_hidden()
    settled = len(posts)
    page.wait_for_timeout(2000)
    assert len(posts) == settled, "POST after Stop"
    assert settled >= 7, settled
    expect(run1).to_be_enabled()
    step_posts = len(posts)  # everything so far is single-step; recon posts are counted apart

    # ---- Recon sweep selector: toggles the controls and posts mode=recon ----
    page.select_option("#run-type", "recon")
    expect(run1).to_have_text("Run recon sweep")
    expect(page.locator(".run-auto")).to_be_hidden()        # auto-iterate is single-step only
    expect(page.locator("#recon-cost")).to_be_visible()      # the token-cost warning
    expect(page.locator("#recon-cost")).to_contain_text("Monitor your token usage")
    expect(page.locator("#run-llmnote")).to_be_hidden()
    run1.click()
    expect(run1).to_have_text("Sweeping…")
    expect(page.locator("#run-progress")).to_contain_text("Recon sweep", timeout=20000)
    recon_posts = [m for m in posts if m == "recon"]
    assert recon_posts == ["recon"], ("recon click should post exactly one mode=recon run", posts)
    expect(run1).to_be_enabled(timeout=20000)

    # ---- Back to Single step: controls return ----
    page.select_option("#run-type", "step")
    expect(run1).to_have_text("Run 1")
    expect(page.locator(".run-auto")).to_be_visible()
    expect(page.locator("#recon-cost")).to_be_hidden()
    expect(page.locator("#run-llmnote")).to_be_visible()

    assert not console_errors, console_errors
    browser.close()
# The Go test compares this to the single-step stub's call count; recon runs hit a
# separate stub and are asserted inside the fixture.
print(f"POSTS={step_posts}")
