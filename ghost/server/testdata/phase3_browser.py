"""Phase 3 browser fixture (driven by TestPhase3Browser).
Args: base exp inferredFact confirmedFact intent pendingFinding legacyFinding runningIteration
"""
import re
import sys
from playwright.sync_api import sync_playwright, expect

base, exp, inferred, confirmed, intent, pending_id, legacy_id, running = sys.argv[1:]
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

    # ---- Task 1: inspector fact state tags (list and detail) ----
    body = page.locator("#record-body")
    inferred_row = body.locator(".record-link", has_text=f"#{inferred} · fact")
    confirmed_row = body.locator(".record-link", has_text=f"#{confirmed} · fact")
    expect(inferred_row.locator(".fact-state")).to_have_text("inferred")
    expect(confirmed_row.locator(".fact-state")).to_have_text("confirmed")
    intent_row = body.locator(".record-link", has_text=f"#{intent} · intent")
    expect(intent_row.locator(".fact-state")).to_have_count(0)
    step("inspector list tags: inferred / confirmed, none on intents")
    inferred_row.click()
    expect(page.locator("#record-status .fact-state")).to_have_text("inferred")
    expect(body).to_contain_text("Not recorded for this step.")
    page.locator("#record-back").click()
    confirmed_row.click()
    expect(page.locator("#record-status .fact-state")).to_have_text("confirmed")
    page.locator("#record-back").click()
    step("inspector detail tag for both states")

    # ---- Task 2: findings kill chain ----
    rows = page.locator(".finding-row")
    expect(rows).to_have_count(2)
    prow = rows.filter(has_text="phase3 pending finding")
    lrow = rows.filter(has_text="phase3 legacy finding")
    expect(prow.locator(".state-badge")).to_have_text("Needs review")
    expect(prow.locator(".severity")).to_have_text("severity · high")
    expect(prow.locator("code.endpoint")).to_have_text("https://example.com/fixture")
    expect(prow.locator("small").first).to_have_text("Not submission ready")
    expect(prow.locator(".dup")).to_have_text("Duplicates unchecked · program unverified")
    expect(lrow.locator(".state-badge")).to_have_text("Legacy · review required")
    expect(lrow.locator(".severity")).to_have_text("severity · not recorded")
    expect(lrow.locator("code.endpoint")).to_have_text("Endpoint not recorded")
    expect(lrow.get_by_role("button", name="Review finding")).to_be_visible()
    step("row heads: state, severity, endpoint, readiness, duplicate badge")

    prow.locator(".chain-toggle").click()
    chain = prow.locator(".chain")
    expect(chain.locator(".chain-title")).to_have_text(["Entry point", "Preconditions", "Exploitation steps", "Evidence packet"])
    steps = chain.locator(".chain-step")
    expect(steps.nth(0)).to_contain_text("https://example.com/fixture")
    expect(steps.nth(1)).to_contain_text("Not recorded — GHOST does not save preconditions for findings.")
    expect(steps.nth(2)).to_contain_text(f"Intent #{intent} · phase3 probe the debug endpoint")
    expect(steps.nth(2)).to_contain_text("GET https://example.com/fixture → 200")
    expect(steps.nth(3)).to_contain_text("fixture excerpt")
    expect(steps.nth(3)).to_contain_text("endpoint + excerpt confirmed against the stored response")
    expect(steps.nth(3).locator("pre")).to_have_text("fixture receipt body")
    step("pending chain: entry → preconditions (not recorded) → intent + HTTP request → evidence packet")

    lrow.locator(".chain-toggle").click()
    lchain = lrow.locator(".chain")
    expect(lchain.locator(".chain-step").nth(0)).to_contain_text("Not recorded — no endpoint saved")
    expect(lchain.locator(".chain-step").nth(2)).to_contain_text("Not recorded — no intent → finding lineage saved")
    expect(lchain.locator(".chain-step").nth(3)).to_contain_text("Not recorded — no excerpt, evidence or receipt saved.")
    lform = lchain.locator("form.inline-review")
    expect(lform).to_contain_text("Legacy · review required")
    expect(lform).to_contain_text("Duplicates unchecked · program unverified")
    step("legacy chain shows 'Not recorded' and an in-pane review form")

    # Poll stability: open chains and a half-typed review survive the 3 s state poll.
    pform = chain.locator("form.inline-review")
    pform.get_by_label("Reviewer name").fill("Inline fixture")
    page.wait_for_timeout(3600)
    expect(chain).to_be_visible()
    expect(pform.get_by_label("Reviewer name")).to_have_value("Inline fixture")
    step("chain and typed review survive the state poll")

    # Required attestation is enforced exactly as in the dialog.
    pform.get_by_role("button", name="Accept finding").click()
    page.wait_for_timeout(300)
    state = page.request.get(f"{base}/api/state?exp={exp}").json()
    assert next(f for f in state["findings"] if f["id"] == int(pending_id))["state"] == "pending_review"
    pform.get_by_label("Review note").fill("Accepted from the findings pane")
    pform.get_by_role("checkbox").check()
    pform.get_by_role("button", name="Accept finding").click()
    expect(prow.locator(".state-badge")).to_have_text("Accepted")
    expect(prow.locator("small").first).to_have_text("Submission ready")
    expect(prow).to_contain_text("Inline fixture")
    expect(prow.locator("form.inline-review")).to_have_count(0)
    expect(prow.get_by_role("button", name="Review finding")).to_have_count(0)
    state = page.request.get(f"{base}/api/state?exp={exp}").json()
    accepted = next(f for f in state["findings"] if f["id"] == int(pending_id))
    assert accepted["state"] == "confirmed" and accepted["submission_ready"] and accepted["reviewer"] == "Inline fixture", accepted
    expect(page.locator("#activity")).to_contain_text("Inline fixture accepted finding")
    step("in-pane accept: same route, row now Accepted · Submission ready (from finding_reviews)")

    expect(lrow.locator(".state-badge")).to_have_text("Legacy · review required")
    expect(lrow.get_by_role("button", name="Review finding")).to_be_visible()
    expect(lrow.locator("form.inline-review")).to_be_visible()
    legacy_state = next(f for f in state["findings"] if f["id"] == int(legacy_id))
    assert legacy_state["state"] == "legacy_confirmed" and not legacy_state["submission_ready"], legacy_state
    step("legacy row still actionable, not auto-promoted")

    # ---- Task 3: attention items ----
    attn = page.locator("#attention")
    expect(page.locator("#attention-review")).to_contain_text("1finding awaiting your acceptance")
    expect(page.locator("#attention-running-go")).to_have_text("Iteration running — …" + running[-4:])
    expect(page.locator("#attention-stop")).to_be_hidden()
    expect(page.locator("#attention-error")).to_have_text("Last iteration errored: fixture planner failure")
    expect(page.locator("#attention-program")).to_be_visible()
    expect(page.locator("#attention-empty")).to_be_hidden()
    step("attention: 1 pending (legacy), running iteration, last error, program unverified")

    def brief(selector):
        expect(page.locator(selector + ".attention-target")).to_have_count(1)
        expect(page.locator(selector + ".attention-target")).to_have_count(0, timeout=3000)

    page.locator("#attention-review").click()
    brief("#findings")
    page.locator("#attention-running-go").click()
    expect(page.locator("#run-card")).to_be_in_viewport()
    brief("#run-card")
    page.locator("#attention-error").click()
    expect(page.locator("#errors")).to_be_checked()
    expect(page.locator("#activity")).to_contain_text("step stopped: fixture planner failure")
    expect(page.locator("#activity .act:not(.err)")).to_have_count(0)
    brief("#activity")
    page.locator("#attention-program").click()
    assert page.url.endswith("#scope")
    expect(page.locator("#link-form")).to_be_visible()
    brief("#link-form")
    expect(page.locator("#page-title")).to_have_text("Program scope")
    page.locator("#link-cancel").click()
    page.locator("#attention-running-go").click()   # from a secondary view: returns to overview
    assert page.url.endswith("#overview")
    brief("#run-card")
    step("attention clicks scroll/open and highlight for 2 s only")

    assert not errors, errors
    browser.close()
print("PHASE3 FIXTURE PASSED")
