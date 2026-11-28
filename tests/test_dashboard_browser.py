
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
                seed = page.locator('[data-kind="SEED"]')
                seed.wait_for()
                assert page.locator('[data-kind="OVERLAP"]').count() == 1
                assert page.locator("#overlap-count").inner_text() == "1"
                assert page.locator(".flow-label").all_text_contents() == ["spawns", "yields", "overlaps_with"]
                confirmed = page.locator('[data-kind="CONFIRMED"]')
                assert confirmed.locator(".node-new").inner_text() == "NEW"
                page.locator("#graph-kind").select_option("NEW")
                assert seed.evaluate("(box) => box.classList.contains('dimmed')")
                assert not confirmed.evaluate("(box) => box.classList.contains('dimmed')")
                assert page.locator(".flow-line:not(.collapsed-edge)").count() == 3
                page.locator("#graph-kind").select_option("")
                page.locator("#graph-search").fill("absent-fixture")
                assert page.locator(".graph-node.dimmed").count() == 4
                page.locator("#graph-search").fill("")
                intent = page.locator('[data-kind="INTENT"]')
                intent.get_by_role("button", name="Collapse children").click()
                assert not confirmed.is_visible()
                assert intent.locator(".node-count").inner_text() == "+1 children"
                intent.get_by_role("button", name="Expand children").click()
                assert confirmed.is_visible()

                line = page.locator(".flow-line").first
                old_curve = line.get_attribute("d")
                original = seed.evaluate("(node) => [node.style.left, node.style.top]")
                rect = seed.bounding_box()
                page.mouse.move(rect["x"] + 20, rect["y"] + 22)
                page.mouse.down()
                page.mouse.move(rect["x"] + 92, rect["y"] + 70, steps=8)
                assert line.get_attribute("d") != old_curve
                with page.expect_response(lambda response: response.url.endswith("/api/tasks/campaign/layout")) as saved:
                    page.mouse.up()
                assert saved.value.ok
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
                page.mouse.wheel(0, -320)
                playwright.expect(page.locator("#graph-zoom")).not_to_have_text(before_zoom)
                page.locator("#fit").click()
                playwright.expect(page.locator("#graph-zoom")).to_have_text(before_zoom)
                page.locator("#case-select").select_option("campaign")
                playwright.expect(page.locator("#case-title")).to_have_text("campaign")
                with page.expect_response(lambda response: response.url.endswith("/api/tasks/campaign/layout")) as reset:
                    page.locator("#reset-layout").click()
                assert reset.value.ok
                assert seed.evaluate("(node) => [node.style.left, node.style.top]") == original
                assert not errors, errors
                browser.close()
        finally:
            app.terminate()
