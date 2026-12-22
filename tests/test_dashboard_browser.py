
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest


def test_case_canvas_drag_reload_and_overlap_panel(tmp_path):
    playwright = pytest.importorskip("playwright.sync_api")
    go = shutil.which("go")
    if not go:
        pytest.skip("Go is required for the browser integration test")
    root = Path(__file__).resolve().parents[1]
    state = tmp_path / "state"
    cli = [sys.executable, str(root / "ghostrecon.py"), "--state-dir", str(state)]
    for slug, case_type in (("campaign", "cti-campaign"), ("client", "client-surface")):
        subprocess.run([*cli, "case", "create", slug, "--type", case_type], check=True, capture_output=True)
        subprocess.run([*cli, "ingest-intel", "--case", slug, "--kind", "domain", "--seed", "example.test",
                        "--platform", "licensed_feed", "--locator", "fixture", "--source", "infrastructure"],
                       input=b'{"indicators":[{"kind":"domain","value":"cdn.example.test"}]}',
                       check=True, capture_output=True)
    # One reviewed exposure on the client case's recorded observation, for the findings panel. The reviewer rated
    # it low (information only), which must win over the category's default of medium.
    from harness.state import Investigation, lock
    from harness.sweep_store import SweepStore

    with lock(state / "cases" / "client"):
        db = Investigation(state / "cases" / "client", named=True)
        observed = next(uid for uid, row in db.planner["artifacts"].items() if row["confidence"] == "confirmed")
        db.findings["findings"][db.finding(observed, "exposed_service")].update(
            status="confirmed_exposure", severity="low",
            review={"verdict": "confirmed", "impact": "information", "preconditions": ["knowing the hostname"],
                    "reason": "the banner is public", "severity": "low", "by": "reviewer"})
        db.save()
    # A finished sweep, written by the Python store, for the Go dashboard to read back.

    store = SweepStore(state / "cases" / "campaign")
    run_id = store.start_run(mode="passive", seed_kind="domain", seed_value="example.test", goal="", engine="claude",
                             max_rounds=10, max_tool_calls=50, pid=1)
    invocation = store.record_invocation(run_id=run_id, round_=1, role="planner", engine="claude",
                                         prompt='{"instructions": "You are the RECON PLANNER"}',
                                         response='[{"tool": "ct", "target": "example.test"}]', error="",
                                         started="2026-01-01T00:00:00+00:00", finished="2026-01-01T00:00:05+00:00")
    store.activity(run_id, "planner", "intent", "ct → example.test: start with certificate transparency",
                   round_=1, tool="ct", target="example.test", invocation=invocation)
    store.activity(run_id, "worker", "evidence", "ct example.test: 1 new artifact(s), 1 recorded", round_=1)
    store.finish_tool(store.start_tool(run_id, 1, "ct", "example.test"), "completed", 1)
    from harness.watch import save_watch_state, load_watch_state
    campaign = state / "cases" / "campaign"
    saved = load_watch_state(campaign)
    saved["health"] = {"storage": "saved", "webhook": "failed",
                       "checks": [{"check": "ct", "target": "example.test", "status": "failed"}]}
    save_watch_state(campaign, saved)
    store.finish_run(run_id, "completed", "Recon frontier exhausted after 2 round(s): no new valid step.",
                     rounds=2, tool_calls=1, new_artifacts=1, new_exposures=0)
    store.close()
    exe = tmp_path / ("dashboard.exe" if sys.platform == "win32" else "dashboard")
    subprocess.run([go, "build", "-o", exe, "./cmd/ghost"], cwd=root / "ghost", check=True)
    with subprocess.Popen([exe, "-root", root, "-state-dir", state, "-python", sys.executable, "-port", "0"],
                          stderr=subprocess.PIPE, text=True) as app:
        try:
            line = app.stderr.readline()
            assert (match := re.search(r"http://127\.0\.0\.1:\d+", line)), line
            host = match[0]
            with playwright.sync_playwright() as automation:
                if not Path(automation.chromium.executable_path).exists():
                    pytest.skip("Install Playwright Chromium for the browser integration test")
                browser = automation.chromium.launch()
                page = browser.new_page(viewport={"width": 1420, "height": 950})
                page.context.grant_permissions(["clipboard-read", "clipboard-write"], origin=host)
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.on("console", lambda msg: errors.append(msg.text) if msg.type == "error" else None)
                page.goto(host + "/?case=campaign")
                seed = page.locator('[data-kind="HOST"]')
                seed.wait_for()
                colors = page.evaluate("""() => ({
                    background: getComputedStyle(document.body).backgroundColor,
                    canvas: getComputedStyle(document.querySelector("#graph")).backgroundColor,
                    chrome: getComputedStyle(document.querySelector(".top")).backgroundColor,
                    card: getComputedStyle(document.querySelector('.graph-node[data-kind="CONFIRMED"]')).backgroundColor,
                    accent: getComputedStyle(document.querySelector(".brand-symbol")).color,
                    legacy: Array.from(document.querySelectorAll("body *"), element =>
                        getComputedStyle(element).backgroundColor).filter(color =>
                        ["rgb(30, 30, 30)", "rgb(37, 37, 37)", "rgb(44, 44, 44)"].includes(color))
                })""")
                assert colors == {"background": "rgb(5, 8, 13)", "canvas": "rgb(5, 8, 13)",
                                  "chrome": "rgb(10, 15, 24)", "card": "rgb(14, 21, 34)",
                                  "accent": "rgb(0, 212, 255)", "legacy": []}
                assert page.locator("#case-type").inner_text() == "CTI CAMPAIGN"
                sweep_status = page.locator("#sweep-status")
                playwright.expect(sweep_status).to_have_text(re.compile(
                    r"Completed \| round 2/10 \| 1/50 tool calls .*Recon frontier exhausted"))
                playwright.expect(page.locator("#activity li")).to_have_count(2)
                playwright.expect(page.locator("#sweep-health")).to_contain_text("1 completed")
                playwright.expect(page.get_by_role("heading", name="Assessment health")).to_be_visible()
                playwright.expect(page.locator("#watch")).to_be_hidden()
                page.locator("#optional-watch > summary").click()
                playwright.expect(page.locator("#watch")).to_be_visible()
                playwright.expect(page.locator("#watch-health")).to_contain_text("1 failed")
                playwright.expect(page.locator("#delivery-health")).to_contain_text("Webhook failed")
                playwright.expect(page.locator("#evidence-health")).to_contain_text("Latest confirmed evidence")
                page.locator("#watch-checks summary").click()
                playwright.expect(page.locator("#watch-checks li")).to_contain_text("example.test")
                assert page.locator('#sweep input[name="seed"]').input_value() == "example.test"
                assert page.locator('#sweep input[name="goal"]').is_visible()
                assert page.locator("#brief-download").is_visible()
                playwright.expect(page.locator("#sweep-resume")).to_be_enabled()
                assert page.locator("#sweep-stop").is_disabled()
                # Wave 4 sidebar panels: Exposure Chains & Coverage Audit render cleanly.
                chains_panel = page.locator("#chains-panel")
                audit_panel = page.locator("#audit-panel")
                playwright.expect(chains_panel).to_be_visible()
                playwright.expect(audit_panel).to_be_visible()
                playwright.expect(page.locator("#audit-score")).to_have_text(re.compile(r"^\d+%$"))
                chains_panel.locator(":scope > summary").click()
                playwright.expect(page.locator("#chains-list")).to_be_visible()
                audit_panel.locator(":scope > summary").click()
                playwright.expect(page.locator("#audit-refresh")).to_be_visible()
                playwright.expect(page.locator("#audit-llm")).to_be_visible()
                playwright.expect(page.locator("#audit-body .audit-bar")).to_be_visible()
                chains_panel.locator(":scope > summary").click()
                audit_panel.locator(":scope > summary").click()
                page.locator("#transcripts .transcript-item").first.click()
                playwright.expect(page.locator("#inspector")).to_contain_text("Invocation 1 | planner")
                playwright.expect(page.locator("#inspector")).to_contain_text("RECON PLANNER")
                page.locator('#sweep select[name="mode"]').select_option("active")
                assert page.locator("#sweep-consent").is_visible()
                playwright.expect(page.locator("#scope-warning")).to_be_visible()
                page.get_by_role("button", name="Authorize root asset + subdomains").click()
                playwright.expect(page.locator("#scope-rules .scope-chip")).to_have_text(
                    ["example.test×", "*.example.test×"])
                playwright.expect(page.locator("#scope-warning")).to_be_hidden()
                page.get_by_role("button", name="Remove *.example.test").click()
                playwright.expect(page.locator("#scope-rules .scope-chip")).to_have_count(1)
                page.locator('#sweep select[name="mode"]').select_option("passive")
                page.locator('#run input[name="seed"]').fill("invalid")
                page.get_by_role("button", name="Run pivot").click()
                run_status = page.locator("#run-status")
                playwright.expect(run_status).to_have_text(re.compile("Failed.*valid seed"))
                page.reload()
                playwright.expect(run_status).to_have_text(re.compile("Failed.*valid seed"))
                seed.wait_for()
                # The asset box: the domain, opened (small graphs show their whole lineage), as the root.
                assert seed.locator(".node-kind").inner_text() == "DOMAIN"
                assert seed.locator(".node-title").inner_text() == "example.test"
                assert seed.get_attribute("data-root") == "true"
                assert page.locator("#findings-summary").inner_text() == "No exposures recorded across 1 asset"
                assert page.locator("#findings-copy").is_disabled()
                assert page.locator("#overlap-count").inner_text() == "1"
                # Overlap boxes are only built once shown, and edges carry no label pills.
                assert page.locator('[data-kind="OVERLAP"]').count() == 0
                assert page.locator(".flow-label").count() == 0
                assert page.locator(".flow-edge").evaluate_all("(edges) => edges.map(e => e.dataset.type)") == [
                    "spawns", "yields"]
                confirmed = page.locator('[data-kind="CONFIRMED"]')
                assert confirmed.locator(".node-new").inner_text() == "NEW"
                assert confirmed.locator(".node-header .node-kind").inner_text() == "CONFIRMED"
                assert confirmed.locator(".node-body .node-title").inner_text() == "cdn.example.test"
                assert confirmed.locator(".node-footer").inner_text().startswith("sha256:")
                assert confirmed.locator(".node-port").count() == 2
                intent = page.locator('[data-kind="INTENT"]')
                page.get_by_role("button", name="New", exact=True).click()
                # An asset stays lit when any of its evidence matches the filter; the pivot itself dims.
                assert not seed.evaluate("(box) => box.classList.contains('dimmed')")
                assert intent.evaluate("(box) => box.classList.contains('dimmed')")
                assert not confirmed.evaluate("(box) => box.classList.contains('dimmed')")
                # Overlaps are hidden by default, so the overlaps_with edge starts collapsed (2 of 3 shown).
                assert not page.locator('[data-kind="OVERLAP"]').first.is_visible()
                assert page.locator(".flow-edge:not(.collapsed-edge)").count() == 2
                # The Overlaps filter brings the red cross-case node (and its edge) back onto the canvas.
                page.get_by_role("button", name="Overlaps", exact=True).click()
                assert page.locator('[data-kind="OVERLAP"]').first.is_visible()
                assert page.locator(".flow-edge:not(.collapsed-edge)").count() == 3
                page.get_by_role("button", name="All", exact=True).click()
                assert not page.locator('[data-kind="OVERLAP"]').first.is_visible()
                page.locator("#graph-search").fill("absent-fixture")
                assert page.locator(".graph-node:not([hidden]).dimmed").count() == 3
                page.locator("#graph-search").fill("cdn.example")  # matches evidence inside the asset
                assert not seed.evaluate("(box) => box.classList.contains('dimmed')")
                page.locator("#graph-search").fill("")
                intent.get_by_role("button", name="Collapse children").click()
                assert not confirmed.is_visible()
                assert intent.locator(".node-count").inner_text() == "+1 hidden"
                intent.get_by_role("button", name="Expand children").click()
                assert confirmed.is_visible()
                seed.get_by_role("button", name="Hide evidence").click()
                assert not intent.is_visible() and not confirmed.is_visible()
                assert seed.locator(".node-footer").inner_text() == "1 record"
                seed.get_by_role("button", name="Show evidence").click()
                assert confirmed.is_visible()

                line = page.locator(".flow-line").first
                old_curve = line.get_attribute("d")
                assert re.fullmatch(r"M [\d.]+ [\d.]+ C (?:[\d.]+ ){5}[\d.]+", old_curve)
                seed.hover()
                assert intent.evaluate("(box) => box.classList.contains('is-linked')")
                assert line.evaluate("(edge) => getComputedStyle(edge).stroke") == "rgb(0, 212, 255)"
                page.screenshot(path=tmp_path / "obsidian-dashboard.png")
                original = seed.evaluate("(node) => [node.style.left, node.style.top]")
                rect = seed.bounding_box()
                page.mouse.move(rect["x"] + 20, rect["y"] + 22)
                page.mouse.down()
                page.mouse.move(rect["x"] + 92, rect["y"] + 70, steps=8)
                playwright.expect(line).not_to_have_attribute("d", old_curve)
                with page.expect_response(lambda response: response.url.endswith("/api/tasks/campaign/layout")) as saved:
                    page.mouse.up()
                assert saved.value.ok
                assert seed.get_attribute("data-selected") == "false"
                moved = seed.evaluate("(node) => [node.style.left, node.style.top]")
                assert moved != original
                page.reload()
                seed.wait_for()
                assert seed.evaluate("(node) => [node.style.left, node.style.top]") == moved
                seed.click()
                assert "example.test" in page.locator("#inspector").inner_text()

                page.locator("#overlaps button").click()
                assert "left_evidence_sha256" in page.locator("#inspector").inner_text()
                page.get_by_role("button", name="Copy Obsidian Note").click()
                playwright.expect(page.get_by_text("Copied to clipboard.")).to_be_visible()
                clipboard = page.evaluate("navigator.clipboard.readText()")
                assert "cdn.example.test" in clipboard and "Overlap:" in clipboard
                page.locator("#case-select").select_option("client")
                playwright.expect(page.locator("#case-title")).to_have_text("client")
                playwright.expect(page.locator("#watch-checks")).to_be_hidden()
                playwright.expect(page.locator("#evidence-health")).to_contain_text("1 unresolved")
                assert page.locator("#overlap-count").inner_text() == "1"
                assert seed.evaluate("(node) => [node.style.left, node.style.top]") == original
                canvas = page.locator("#graph")
                area = canvas.bounding_box()
                transform = page.locator(".graph-world").evaluate("(node) => node.style.transform")
                page.mouse.move(area["x"] + 10, area["y"] + 10)
                page.mouse.down()
                page.mouse.move(area["x"] + 53, area["y"] + 31, steps=4)
                page.mouse.up()
                assert page.locator(".graph-world").evaluate("(node) => node.style.transform") != transform
                canvas.hover()
                before_zoom = page.locator("#graph-zoom").inner_text()
                grid = page.locator(".graph-grid")
                spacing = grid.evaluate("(grid) => grid.style.backgroundSize")
                page.mouse.wheel(0, -320)
                playwright.expect(page.locator("#graph-zoom")).not_to_have_text(before_zoom)
                assert grid.evaluate("(grid) => grid.style.backgroundSize") != spacing
                page.locator("#fit").click()
                playwright.expect(page.locator("#graph-zoom")).to_have_text(before_zoom)
                page.get_by_role("button", name="Zoom in").click()
                playwright.expect(page.locator("#graph-zoom")).not_to_have_text(before_zoom)
                page.get_by_role("button", name="Full Screen", exact=True).click()
                assert page.locator("#canvas-workspace").evaluate("(workspace) => workspace.classList.contains('is-expanded')")
                page.keyboard.press("Escape")
                assert not page.locator("#canvas-workspace").evaluate("(workspace) => workspace.classList.contains('is-expanded')")
                # The findings panel summarizes the case: ranked rows, a jump to the map, and triage in place.
                playwright.expect(page.locator("#findings-summary")).to_have_text("1 low across 1 asset")
                # The board: one box per set, lit only when something is in it; a lit box opens its section.
                tiles = page.locator("#severity .tile")
                assert tiles.evaluate_all("(boxes) => boxes.map(box => [box.dataset.level, box.dataset.lit, "
                                          "box.querySelector('.tile-count').textContent])") == [
                    ["critical", "false", "0"], ["high", "false", "0"], ["medium", "false", "0"],
                    ["low", "true", "1"], ["lead", "false", "0"], ["info", "false", "0"], ["closed", "false", "0"]]
                assert page.locator('#severity .tile[data-level="critical"]').is_disabled()
                low = page.locator('#findings-panel .finding-section[data-level="low"]')
                low.locator(":scope > summary").click()
                playwright.expect(low).not_to_have_attribute("open", "")
                page.locator('#severity .tile[data-level="low"]').click()
                playwright.expect(low).to_have_attribute("open", "")
                assert page.locator("#check-tally").is_hidden()
                # The graph box shows its whole name: the title line is never squeezed below its own height.
                title = seed.locator(".node-title")
                assert title.evaluate("(line) => line.scrollHeight <= line.clientHeight + 1")
                row = page.locator("#findings-panel .finding-row")
                assert row.count() == 1 and row.locator(".finding-head strong").inner_text() == "Exposed service"
                assert row.locator(".finding-meta").inner_text() == "example.test · confirmed exposure · evidence recorded"
                assert row.locator(".finding-review").inner_text() == (
                    "Reviewer confirmed: reveals information only, needs knowing the hostname. the banner is public")
                row.get_by_role("button", name="Show on map").click()
                playwright.expect(page.locator("#inspector")).to_contain_text("EXPOSURE · confirmed exposure")
                assert page.locator('[data-kind="EXPOSURE"]').is_visible()
                page.get_by_role("button", name="Copy summary").click()
                copied = page.evaluate("navigator.clipboard.readText()")
                assert "Exposed service" in copied and "Reviewer confirmed" in copied
                row.locator(".finding-triage summary").click()
                row.get_by_label("Exposure status").select_option("false_positive")
                row.get_by_role("button", name="Save triage").click()
                playwright.expect(page.locator("#findings-summary")).to_have_text(
                    "No exposures recorded across 1 asset")
                playwright.expect(page.locator('#findings-panel .finding-section[data-level="closed"] > summary')).to_contain_text("1")
                playwright.expect(page.locator('#severity .tile[data-level="closed"]')).to_have_attribute("data-lit", "true")
                playwright.expect(page.locator('#severity .tile[data-level="low"]')).to_have_attribute("data-lit", "false")
                page.locator("#case-select").select_option("campaign")
                playwright.expect(page.locator("#case-title")).to_have_text("campaign")
                with page.expect_response(lambda response: response.url.endswith("/api/tasks/campaign/layout")) as reset:
                    page.locator("#reset-layout").click()
                assert reset.value.ok
                assert seed.evaluate("(node) => [node.style.left, node.style.top]") == original
                page.set_viewport_size({"width": 390, "height": 844})
                assert page.get_by_role("button", name="Auto-Layout").is_visible()
                assert page.evaluate("document.documentElement.scrollWidth === window.innerWidth")
                assert not errors, errors
                browser.close()
        finally:
            app.terminate()
