"""UI polish 3a/3c fixture (driven by TestUIPolishBrowser). Args: base exp"""
import sys
from playwright.sync_api import sync_playwright, expect

base, exp = sys.argv[1:]
step = lambda s: print("ok  " + s, flush=True)
SUBTITLE = "does not reach a worker"

with sync_playwright() as p:
    browser = p.chromium.launch(channel="msedge")
    page = browser.new_page(viewport={"width": 1500, "height": 950})
    errors = []
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(f"{base}/?exp={exp}#overview")
    page.evaluate("localStorage.clear()")
    page.reload()
    convo, note = page.locator("#convo"), page.locator("#convo .inspector-note")
    expect(page.locator("#record-body .exchange")).to_have_count(1)

    # flat surfaces: neutral tokens, hairline cards, no header rule, no focus frame on <main>
    css = page.evaluate("""() => { const cs = e => getComputedStyle(document.querySelector(e));
      const card = document.querySelector('#run-card'), h2 = document.querySelector('.card.brief > h2');
      document.querySelector('main').focus();
      return {body: cs('body').backgroundColor, card: getComputedStyle(card).backgroundColor,
        border: getComputedStyle(card).borderTopColor + ' ' + getComputedStyle(card).borderTopWidth,
        h2rule: getComputedStyle(h2).borderBottomStyle, h2case: getComputedStyle(h2).textTransform,
        mainOutline: getComputedStyle(document.querySelector('main')).outlineStyle} }""")
    assert css["body"] == "rgb(30, 30, 30)" and css["card"] == "rgb(37, 37, 37)", css
    assert css["border"] == "rgb(51, 51, 51) 1px", css
    assert css["h2rule"] == "none" and css["h2case"] == "none" and css["mainOutline"] == "none", css
    step("surfaces #1e1e1e / #252525, 1px #333, no header rule or uppercase, no focus frame on main")

    # run toolbar: one row, mode box at the right edge
    rb, mb, cb = page.locator("#runbtn").bounding_box(), page.locator(".run-mode-box").bounding_box(), page.locator("#run-card").bounding_box()
    assert abs((rb["y"] + rb["height"] / 2) - (mb["y"] + mb["height"] / 2)) < 12, (rb, mb)
    assert cb["x"] + cb["width"] - (mb["x"] + mb["width"]) < 24, (cb, mb)
    expect(page.locator("#run-mode")).to_have_text("Mode: reasoning-only")
    step("run toolbar: controls left, mode + LLM-call note right, same row")

    # agents now: one row per role with its latest event
    rows = page.locator("#workers .agent-row")
    expect(rows).to_have_count(2)
    expect(rows.filter(has_text="planner").locator(".agent-last")).to_contain_text("ui3a planner event")
    expect(rows.filter(has_text="worker").locator(".agent-last")).to_contain_text("ui3a worker event 2")
    tw, ew = page.locator("#tree").bounding_box()["width"], page.locator("#workers").bounding_box()["width"]
    assert tw > ew * 1.5, ("exploration should get ~2/3 of the row", tw, ew)
    step("agents now: per-role rows with latest event; exploration ~2/3 width")

    # activity fills the centre column; rows carry their kind for the accent bar
    expect(page.locator("#activity .act").first).to_be_visible()
    assert page.locator("#activity .act").first.evaluate("r => /(^| )k-[a-z_]+/.test(r.className)"), "activity row has no kind class"
    geo = page.evaluate("""() => { const w = document.querySelector('#center-wrap').getBoundingClientRect(),
        c = document.querySelector('.activity-card').getBoundingClientRect(), a = document.querySelector('#activity').getBoundingClientRect(),
        el = document.querySelector('#center-wrap');
        return {wrapBottom: w.bottom, cardBottom: c.bottom, act: a.height, overflow: el.scrollHeight > el.clientHeight + 1}; }""")
    assert geo["act"] >= 180, ("activity card below its 280px floor", geo)
    tall = browser.new_page(viewport={"width": 1500, "height": 1400})
    tall.goto(f"{base}/?exp={exp}#overview")
    expect(tall.locator("#activity .act").first).to_be_visible()
    g2 = tall.evaluate("""() => { const el = document.querySelector('#center-wrap'), w = el.getBoundingClientRect(),
        c = document.querySelector('.activity-card').getBoundingClientRect(), a = document.querySelector('#activity').getBoundingClientRect();
        return {wrapBottom: w.bottom, cardBottom: c.bottom, act: a.height, overflow: el.scrollHeight > el.clientHeight + 1}; }""")
    assert not g2["overflow"] and g2["wrapBottom"] - g2["cardBottom"] <= 32, ("activity card should reach the bottom of the column", g2)
    assert g2["act"] > geo["act"] + 300, ("activity should take the extra height", geo, g2)
    tall.close()
    step(f"activity: 280px card floor (feed {round(geo['act'])}px at 950px), fills the column when there is room (feed {round(g2['act'])}px at 1400px); rows tagged by kind")

    # conversation pane: compact by default (header, subtitle, composer; no results area)
    h = lambda: round(convo.bounding_box()["height"])
    expect(note).to_be_visible(); expect(note).to_contain_text(SUBTITLE)
    expect(page.locator("#record-body")).to_be_hidden()
    expect(page.locator("#record-query")).to_be_visible()
    compact = h()
    assert compact <= 170, compact
    step(f"conversation compact by default ({compact}px): subtitle and composer visible, results hidden")

    # opening a record or searching reveals the results at 240 without saving anything
    page.locator("#activity .inspect-event").first.click()
    expect(page.locator("#record-body")).to_be_visible()
    assert 236 <= h() <= 244, h()
    page.reload()
    expect(page.locator("#record-body")).to_be_hidden()
    page.locator("#record-query").fill("ui3a")
    page.locator("#record-submit").click()
    expect(page.locator("#record-body")).to_be_visible()
    assert 236 <= h() <= 244, h()
    step("Inspect event / search reveal results at 240px; not persisted (reload is compact again)")

    # explicit choices override compact and persist: expand, restore, collapse, resize
    page.reload()
    page.locator("#convo-expand").click()
    assert h() >= 500, h()
    expect(page.locator("#convo-expand")).to_have_text("Restore")
    page.locator("#convo-expand").click()
    assert 236 <= h() <= 244, h()
    page.reload()
    expect(page.locator("#record-body")).to_be_visible()             # chosen size beats compact
    assert 236 <= h() <= 244, h()
    page.locator("#convo-collapse").click()
    expect(note).to_be_visible(); expect(note).to_contain_text(SUBTITLE)
    expect(page.locator("#record-body")).to_be_hidden()
    assert h() < 110, h()
    expect(page.locator("#convo-collapse")).to_have_text("Show")
    page.locator("#activity .inspect-event").first.click()            # a lookup does not undo Collapse
    expect(page.locator("#record-body")).to_be_hidden()
    page.reload()
    expect(page.locator("#convo-collapse")).to_have_text("Show")      # persisted per viewer
    expect(note).to_be_visible()
    page.locator("#convo-collapse").click()
    expect(page.locator("#record-body")).to_be_visible()
    page.locator("#convo-resize").focus()
    for _ in range(3):
        page.keyboard.press("ArrowUp")
    assert 305 <= h() <= 316, h()
    page.reload()
    assert 305 <= h() <= 316, ("resized height not kept", h())
    step("explicit Expand/Restore, Collapse (keeps subtitle), keyboard resize: override compact and persist")

    # storage unavailable: still renders, compact
    ctx = browser.new_context(viewport={"width": 1500, "height": 950})
    p2 = ctx.new_page()
    p2.add_init_script("Object.defineProperty(window,'localStorage',{get(){throw new Error('blocked')}})")
    p2.goto(f"{base}/?exp={exp}#overview")
    expect(p2.locator("#convo .inspector-note")).to_be_visible()
    expect(p2.locator("#record-body")).to_be_hidden()
    assert round(p2.locator("#convo").bounding_box()["height"]) <= 170
    ctx.close()
    step("works with storage blocked (compact)")

    assert not errors, errors
    browser.close()
print("UI3A FIXTURE PASSED")
