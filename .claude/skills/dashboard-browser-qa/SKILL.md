---
name: dashboard-browser-qa
description: Verify a GHOST dashboard workflow in a fresh local browser with a temporary database. Use for policy intake, review controls, program switching, or persistence regressions.
---

# Check a dashboard workflow in Chromium

Start with the repository's existing browser test. It opens the real front page on an ephemeral loopback port, uses a temporary SQLite database, and supplies a deterministic planner response.

```powershell
python -m pytest -q -rs tests/test_dashboard_front_page.py
```

For a particular UI regression, use the same fixture pattern with the smallest sequence that exposes it. Enter through the visible controls using their accessible names. After saving, assert the visible state and reload once to check persistence. For a cross-program issue, create two distinct synthetic program labels and verify that each retrieves its own data.

Record the page, control, expected outcome and observed outcome. Capture a screenshot or trace only when it helps explain the discrepancy. Report a skipped browser test as skipped. This fixture validates the UI and persistence; its deterministic planner cannot establish that Ollama is available.

Adapted from ARTEX `playwright-cli` for the Python Playwright runner used in this repository.
