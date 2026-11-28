"""Phase 6 browser fixture (driven by TestPhase6Browser).
Args: base exp recordedFact historicalFact iteration
"""
import re
import sys
from playwright.sync_api import sync_playwright, expect

base, exp, fact, historical, iteration = sys.argv[1:]
SEARCH_NOTE = ("Searches this task’s saved snapshot and up to 500 loaded activity events. "
               "Your question stays in this tab and does not reach a worker.")
ASK_NOTE = "The agent answers from its recorded transcripts. It cannot take new actions from this conversation."
step = lambda s: print("ok  " + s, flush=True)

with sync_playwright() as p:
    browser = p.chromium.launch(channel="msedge")
    page = browser.new_page(viewport={"width": 1500, "height": 1000})
    errors = []
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(f"{base}/?exp={exp}#overview")

    convo = page.locator("#convo")
    thread, ask_thread = page.locator("#record-body"), page.locator("#ask-body")
    query, search_form = page.locator("#record-query"), page.locator("#record-search")
    search_note, ask_note = page.locator("#convo .inspector-note"), page.locator("#ask-note")
    exchanges = thread.locator(".exchange")
    expect(exchanges).to_have_count(1)

    # ---- transcript for a record written by a recorded iteration ----
    query.fill(f"#{fact}")
    search_form.get_by_role("button", name="Search snapshot").click()
    thread.locator(".record-link", has_text=f"#{fact} · fact").click()
    detail = exchanges.last
    expect(detail.locator(".reply-meta")).to_have_text(f"Parsed fact #{fact}")
    expect(detail).to_contain_text(f"Recorded · iteration {iteration} · see Transcript below")
    section = detail.locator(".transcript")
    expect(section.locator("strong")).to_have_text("Transcript")
    expect(section.locator(".transcript-head")).to_contain_text(f"Iteration {iteration}")
    calls = section.locator(".transcript-call")
    expect(calls).to_have_count(2)
    expect(calls.nth(0).locator("summary").first).to_contain_text("planner · claude-fixture-1")
    calls.nth(0).locator("summary").first.click()
    expect(calls.nth(0).locator("pre.prompt")).to_have_text(f"[stdin]\nprompt planner of iteration {iteration}")
    expect(calls.nth(0).locator("pre.response")).to_have_text(f"reply planner of iteration {iteration}")
    expect(calls.nth(0).locator(".raw-output summary")).to_have_text("Raw CLI output")
    expect(detail).not_to_contain_text("Not recorded for this step")
    step("recorded fact: Transcript section with exact input, model reply and raw CLI output")

    # ---- historical record: dated fallback ----
    query.fill(f"#{historical}")
    search_form.get_by_role("button", name="Search snapshot").click()
    thread.locator(".record-link", has_text=f"#{historical} · fact").click()
    old = exchanges.last
    expect(old.locator(".reply-meta")).to_have_text(f"Parsed fact #{historical}")
    expect(old).to_contain_text(re.compile(r"Not recorded for this step \(recorded from iteration \d{4}-\d{2}-\d{2}\)"))
    expect(old.locator(".transcript")).to_have_count(0)
    step("historical fact: 'Not recorded for this step (recorded from iteration YYYY-MM-DD)'")

    # ---- mode toggle ----
    expect(search_note).to_be_visible(); expect(search_note).to_have_text(SEARCH_NOTE)
    expect(ask_note).to_be_hidden()
    page.get_by_role("tab", name="Ask about reasoning").click()
    expect(page.get_by_role("tab", name="Ask about reasoning")).to_have_attribute("aria-selected", "true")
    expect(ask_note).to_be_visible(); expect(ask_note).to_have_text(ASK_NOTE)
    expect(search_note).to_be_hidden()
    expect(thread).to_be_hidden(); expect(search_form).to_be_hidden()
    expect(ask_thread).to_be_visible()
    cost = page.locator("#ask-composer .ask-cost")
    expect(cost).to_be_visible(); expect(cost).to_have_text("Each question is one LLM call.")
    ask_btn = page.locator("#ask-form").get_by_role("button", name="Ask")
    expect(ask_btn).to_be_enabled()
    nb, cb, fb = ask_note.bounding_box(), convo.bounding_box(), page.locator("#ask-form").bounding_box()
    assert cb["y"] <= nb["y"] <= cb["y"] + 80, "ask subtitle not under the header"
    assert fb["y"] >= ask_thread.bounding_box()["y"], "ask composer not below the thread"
    step("toggle → ask mode: subtitle, question box, Ask button, cost note; search hidden")

    # ---- ask: bubble with cited iterations; no typing indicator ----
    seen_typing = []
    page.route(re.compile(r".*/ask$"), lambda route: (page.wait_for_timeout(600), route.continue_()))
    page.locator("#ask-question").fill("Why did the planner pick the login check?")
    ask_btn.click()
    page.wait_for_timeout(250)
    seen_typing.append(convo.inner_text())
    expect(ask_thread.locator(".exchange")).to_have_count(0)     # nothing appended until the answer arrives
    bubble = ask_thread.locator(".exchange").first
    expect(bubble.locator(".ask-label")).to_have_text("Question")
    expect(bubble.locator(".ask-text")).to_have_text("Why did the planner pick the login check?")
    expect(bubble.locator(".reply-label")).to_have_text("Agent explanation (from transcripts)")
    expect(bubble.locator(".explanation-text")).to_have_text(f"The planner chose the login check in iteration {iteration}.")
    expect(bubble.locator(".cited").first).to_have_text(f"Cited iterations: {iteration}")
    expect(ask_note).to_be_visible(); expect(ask_note).to_have_text(ASK_NOTE)
    page.unroute(re.compile(r".*/ask$"))
    for text in seen_typing + [convo.inner_text()]:
        assert not re.search(r"typing|…\s*$|is thinking", text, re.I), "typing indicator shown: " + text
    step("ask → 'Agent explanation (from transcripts)' bubble, cited iterations; subtitle stays; no typing indicator")

    # ---- no transcripts and CLI error replies (routed) ----
    page.route(re.compile(r".*/ask$"), lambda route: route.fulfill(status=409, content_type="application/json",
               body='{"error":"No transcripts recorded yet. Run an iteration first.","no_transcripts":true}'))
    page.locator("#ask-question").fill("anything?")
    ask_btn.click()
    last = ask_thread.locator(".exchange").last
    expect(last.locator(".reply-label")).to_have_text("No transcripts")
    expect(last).to_contain_text("No transcripts recorded yet. Run an iteration first.")
    page.unroute(re.compile(r".*/ask$"))
    page.route(re.compile(r".*/ask$"), lambda route: route.fulfill(status=502, content_type="application/json",
               body='{"error":"Claude CLI error: claude timed out"}'))
    page.locator("#ask-question").fill("again?")
    ask_btn.click()
    last = ask_thread.locator(".exchange").last
    expect(last.locator(".reply-label")).to_have_text("Ask failed")
    expect(last).to_contain_text("Claude CLI error: claude timed out")
    page.unroute(re.compile(r".*/ask$"))
    expect(ask_note).to_be_visible()
    step("no-transcripts and CLI-error replies are shown, never an empty answer")

    # ---- back to search: thread kept, subtitle back ----
    page.get_by_role("tab", name="Search saved records").click()
    expect(search_note).to_be_visible(); expect(ask_note).to_be_hidden()
    expect(thread).to_be_visible(); expect(search_form).to_be_visible()
    expect(exchanges.last.locator(".reply-meta")).to_have_text(f"Parsed fact #{historical}")
    fb, cb = search_form.bounding_box(), convo.bounding_box()
    assert abs((fb["y"] + fb["height"]) - (cb["y"] + cb["height"])) <= 2, "search composer not pinned after toggling back"
    page.get_by_role("tab", name="Ask about reasoning").click()
    expect(ask_thread.locator(".exchange")).to_have_count(3)
    step("toggle back: search thread and composer intact; ask thread kept")

    # The two routed refusals log one resource error each; anything else is a failure.
    expected = [e for e in errors if "status of 409" in e or "status of 502" in e]
    unexpected = [e for e in errors if e not in expected]
    assert len(expected) == 2 and not unexpected, errors
    step("no console errors beyond the two routed refusals")
    browser.close()
