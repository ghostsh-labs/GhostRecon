"""Phase 4 browser fixture (driven by TestPhase4Browser).
Args: base exp intent fact confirmedFact
"""
import re
import sys
from playwright.sync_api import sync_playwright, expect

base, exp, intent, fact, confirmed = sys.argv[1:]
SUBTITLE = ("Searches this task’s saved snapshot and up to 500 loaded activity events. "
            "Your question stays in this tab and does not reach a worker.")
step = lambda s: print("ok  " + s, flush=True)

with sync_playwright() as p:
    browser = p.chromium.launch(channel="msedge")
    page = browser.new_page(viewport={"width": 1500, "height": 1000})
    errors = []
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: errors.append(str(e)))
    # These checks read the conversation thread, so start from an explicit 240px pane
    # (a saved operator choice) rather than the compact default (covered by ui3a).
    page.add_init_script("try{localStorage.setItem('ghost.convo.v2',JSON.stringify({h:240,mode:'default'}))}catch(_){}")
    page.goto(f"{base}/?exp={exp}#overview")

    convo, thread = page.locator("#convo"), page.locator("#record-body")
    form, query = page.locator("#record-search"), page.locator("#record-query")
    note = page.locator("#convo .inspector-note")
    exchanges, live = thread.locator(".exchange"), thread.locator(".record-link")

    def subtitle_visible(when):
        expect(note).to_be_visible()
        expect(note).to_have_text(SUBTITLE)
        box, cbox = note.bounding_box(), convo.bounding_box()
        assert box["y"] < thread.bounding_box()["y"], when + ": subtitle not above the thread"
        assert cbox["y"] <= box["y"] <= cbox["y"] + 60, when + ": subtitle not directly under the header"

    def composer_pinned(when):
        fb, tb, cb = form.bounding_box(), thread.bounding_box(), convo.bounding_box()
        assert fb["y"] >= tb["y"] + tb["height"] - 1, when + ": composer not below the thread"
        assert abs((fb["y"] + fb["height"]) - (cb["y"] + cb["height"])) <= 2, when + ": composer not pinned to the bottom"

    # ---- initial load: one exchange, request line + reply ----
    expect(exchanges).to_have_count(1)
    first = exchanges.nth(0)
    expect(first.locator(".ask-label")).to_have_text("Search")
    expect(first.locator(".ask-text")).to_have_text("Task records · latest records")
    expect(first.locator(".reply-label")).to_have_text("Search results")
    expect(first.locator(".reply-line")).to_have_text(re.compile(r"^Found \d+ saved records · newest first$"))
    expect(live.filter(has_text=f"#{fact} · fact").locator(".fact-state")).to_have_text("inferred")
    expect(live.filter(has_text=f"#{confirmed} · fact").locator(".fact-state")).to_have_text("confirmed")
    subtitle_visible("initial"); composer_pinned("initial")
    step("initial exchange: Search → Search results, Found N, fact-state tags; subtitle + pinned composer")

    # ---- intent -> parsed result via stored links ----
    query.fill(f"#{intent}")
    form.get_by_role("button", name="Search snapshot").click()
    expect(exchanges).to_have_count(2)
    expect(exchanges.nth(1).locator(".ask-text")).to_have_text(f"Task records · “#{intent}”")
    expect(live).to_have_count(1)
    expect(first.locator(".record-link")).to_have_count(0)           # earlier reply frozen
    expect(first.locator(".thread-link").first).to_be_visible()
    live.click()
    expect(exchanges).to_have_count(3)
    lookup = exchanges.nth(2)
    expect(lookup.locator(".ask-label")).to_have_text("Record lookup")
    expect(lookup.locator(".reply-label")).to_have_text("Record lookup")
    expect(lookup.locator(".reply-meta")).to_have_text(f"Recorded intent #{intent}")
    expect(lookup).to_contain_text("Task #")                         # provenance
    expect(lookup).to_contain_text("Reporting role")
    subtitle_visible("drill-down")
    live.filter(has_text=f"yields → · fact #{fact}").click()
    expect(exchanges).to_have_count(4)
    result = exchanges.nth(3)
    expect(result.locator(".reply-meta")).to_have_text(f"Parsed fact #{fact}")
    expect(result.locator(".reply-head .fact-state")).to_have_text("inferred")
    expect(page.locator("#record-status .fact-state")).to_have_text("inferred")
    expect(result).to_contain_text("Exact model input and raw reply")
    expect(result).to_contain_text("Not recorded for this step.")
    step("intent → yields → fact via stored links; provenance, fact tag, 'Not recorded for this step.'")

    # ---- Back to results, frozen bubbles still usable ----
    page.locator("#record-back").click()
    expect(exchanges).to_have_count(5)
    expect(exchanges.nth(4).locator(".ask-label")).to_have_text("Back to results")
    first.locator(".thread-link", has_text=f"#{confirmed} · fact").click()
    expect(exchanges).to_have_count(6)
    expect(exchanges.nth(5).locator(".reply-head .fact-state")).to_have_text("confirmed")
    step("back to results; earlier bubbles stay clickable")

    # ---- source toggle ----
    query.fill("")
    page.locator("#record-source").select_option("events")
    expect(exchanges).to_have_count(7)
    ev = exchanges.nth(6)
    expect(ev.locator(".ask-text")).to_have_text("Activity events · latest records")
    expect(ev.locator(".reply-meta")).to_have_text("Activity events · latest")
    expect(ev).to_contain_text("phase4 activity 2")
    expect(ev.locator(".fact-state")).to_have_count(0)
    page.locator("#record-source").select_option("nodes")
    expect(exchanges).to_have_count(8)
    step("source toggle: activity events ↔ task records")

    # ---- empty and error states ----
    query.fill("no-such-record-zz")
    form.get_by_role("button", name="Search snapshot").click()
    expect(exchanges.last.locator(".reply-line")).to_have_text("No saved records match this selection.")
    page.route(re.compile(r".*/records/nodes\?.*"), lambda route: route.fulfill(status=500, body="{}"))
    query.fill("boom")
    form.get_by_role("button", name="Search snapshot").click()
    err = exchanges.last
    expect(err.locator(".reply-label")).to_have_text("Lookup failed")
    expect(err.locator(".reply")).to_have_class(re.compile(r"\berror\b"))
    expect(err).to_contain_text("Record lookup failed (HTTP 500). Search again to retry.")
    page.unroute(re.compile(r".*/records/nodes\?.*"))
    subtitle_visible("error"); composer_pinned("error")
    step("empty and error replies; subtitle and composer unchanged")

    # ---- abort-safe: a superseded search leaves no bubble ----
    before = exchanges.count()
    page.route(re.compile(r".*q=slow.*"), lambda route: (page.wait_for_timeout(800), route.continue_()))
    query.fill("slow"); form.get_by_role("button", name="Search snapshot").click()
    query.fill(""); form.get_by_role("button", name="Search snapshot").click()
    page.wait_for_timeout(1500)
    asks = thread.locator(".ask-text").all_inner_texts()[before:]
    assert asks == ["Task records · latest records"], asks
    step("superseded request leaves no orphan bubble")

    # ---- many exchanges: thread scrolls, composer stays pinned ----
    for i in range(6):
        query.fill(f"#{intent}"); form.get_by_role("button", name="Search snapshot").click()
        expect(exchanges.last.locator(".ask-text")).to_have_text(f"Task records · “#{intent}”")
    composer_pinned("after many exchanges"); subtitle_visible("after many exchanges")
    # The newest exchange starts in view (its request line is visible at the top of the thread).
    live.first.click()
    expect(exchanges.last.locator(".ask-label")).to_have_text("Record lookup")
    page.wait_for_timeout(100)
    tb, ab = thread.bounding_box(), exchanges.last.locator(".ask").bounding_box()
    assert tb["y"] <= ab["y"] <= tb["y"] + 40, ("newest exchange not scrolled into view", tb, ab)
    assert thread.evaluate("el => el.scrollHeight > el.clientHeight"), "thread did not overflow"
    step("thread scrolls; composer pinned; subtitle visible")

    # ---- no agent persona / typing / first person ----
    text = convo.inner_text().lower()
    for banned in ["typing", "i found", "ghost says", "assistant", "agent:", "send to agent", "queue for worker"]:
        assert banned not in text, banned
    assert convo.locator("img, .avatar").count() == 0
    assert "found " in text
    step("no typing indicator, persona, avatar or first-person text; 'Found' used")

    # ---- Task 2: caption ----
    # Phase 5: this task has a lineage edge, so the tile shows the graph; its legend says "Facts N · M confirmed" (UI 3c).
    # The tier caption "facts" is asserted on an edge-less task in phase5_browser.py.
    expect(page.locator("#tree .graph-legend .lg.fact").first).to_have_text(re.compile(r"^Facts \d+ · \d+ confirmed$"))
    assert "observation" not in page.content().lower()
    step("Exploration caption 'facts'; no 'observation' in the page")

    # The only expected console error is the browser logging the deliberately injected 500.
    unexpected = [e for e in errors if "status of 500" not in e]
    assert sum("status of 500" in e for e in errors) <= 1, errors
    assert not unexpected, unexpected
    browser.close()
print("PHASE4 FIXTURE PASSED")
