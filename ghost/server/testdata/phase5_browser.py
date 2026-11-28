"""Exploration graph fixture (driven by TestPhase5Browser). Phase 5 + UI 3c radial-tree graph.
Args: base expGraph expEmpty expBig goal intent inferredFact finding
"""
import math
import re
import sys
from playwright.sync_api import sync_playwright, expect

base, exp_a, exp_b, exp_c, goal, intent, inferred, finding = sys.argv[1:]
step = lambda s: print("ok  " + s, flush=True)


def geometry(svg):
    """Node centres relative to the goal, angle clockwise from the top, distance."""
    pts = svg.locator(".gnode").evaluate_all("""gs => gs.map(g => {
        const c = g.querySelector('circle');
        return {id: +g.dataset.id, cls: g.getAttribute('class'), x: +c.getAttribute('cx'), y: +c.getAttribute('cy'), r: +c.getAttribute('r')};
    })""")
    goal = next(p for p in pts if " goal " in f" {p['cls']} ")
    for p in pts:
        dx, dy = p["x"] - goal["x"], p["y"] - goal["y"]
        p["theta"] = math.atan2(dx, -dy) % (2 * math.pi)
        p["dist"] = math.hypot(dx, dy)
    return goal, pts


def check_arc(svg, where):
    """Done intents first (ascending id), then open (ascending id), clockwise from the top;
    each fact outside the intent ring; no two nodes overlapping."""
    goal, pts = geometry(svg)
    intents = sorted((p for p in pts if " intent " in f" {p['cls']} "), key=lambda p: p["theta"])
    done = [p["id"] for p in intents if "st-done" in p["cls"]]
    open_ = [p["id"] for p in intents if "st-open" in p["cls"]]
    assert [p["id"] for p in intents] == sorted(done) + sorted(open_), (where, "intent arc order", [p["id"] for p in intents])
    for a in range(len(pts)):
        for b in range(a + 1, len(pts)):
            pa, pb = pts[a], pts[b]
            assert math.hypot(pa["x"] - pb["x"], pa["y"] - pb["y"]) >= pa["r"] + pb["r"], (where, "nodes overlap", pa, pb)
    by_id = {p["id"]: p for p in pts}
    yields = svg.locator(".gedge.yields").evaluate_all("ls => ls.map(l => [+l.dataset.s, +l.dataset.t])")
    assert yields, (where, "no yields edges")
    for s_, t_ in yields:
        assert by_id[t_]["dist"] > by_id[s_]["dist"] + 10, (where, "fact not outside its intent", by_id[s_], by_id[t_])
    return goal, pts, intents, len(done), len(open_)

with sync_playwright() as p:
    browser = p.chromium.launch(channel="msedge")
    page = browser.new_page(viewport={"width": 1500, "height": 1000})
    errors = []
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: errors.append(str(e)))
    tree, svg = page.locator("#tree"), page.locator("#tree svg.lineage")
    exchanges = page.locator("#record-body .exchange")

    # ---- task with edges: force graph drawn inline ----
    page.goto(f"{base}/?exp={exp_a}#overview")
    expect(svg).to_be_visible()
    expect(tree.locator(".tiers")).to_have_count(0)               # graph replaces the tier cards
    expect(svg.locator(".gnode")).to_have_count(6)
    expect(svg.locator(".gnode circle")).to_have_count(6)
    expect(svg.locator(".gedge")).to_have_count(6)
    for kind, n in {"spawns": 2, "yields": 2, "proves": 1, "derived_from": 1}.items():
        expect(svg.locator(f".gedge.{kind}")).to_have_count(n)
    expect(svg.locator(".gnode.goal")).to_have_count(1)
    expect(svg.locator(".gnode.fact.st-inferred")).to_have_count(1)
    expect(svg.locator(".gnode.finding")).to_have_count(1)
    assert svg.locator(".gnode.fact.st-inferred circle").evaluate("c => getComputedStyle(c).strokeDasharray") not in ("none", "")
    css = lambda sel, prop: svg.locator(sel).first.evaluate(f"c => getComputedStyle(c).{prop}")
    assert css(".gnode.fact.st-confirmed circle", "fill") == "rgb(69, 208, 138)", "confirmed fact should be solid green"
    assert css(".gnode.fact.st-inferred circle", "stroke") == "rgb(127, 156, 201)", "inferred fact should be steel blue"
    assert css(".gnode.intent circle", "stroke") == "rgb(167, 139, 250)", "intents should be violet"
    assert css(".gnode.goal circle", "stroke") == "rgb(212, 212, 212)", "goal should be neutral"
    assert css(".gnode.finding circle", "fill") == "rgb(255, 159, 67)", "findings should be orange-amber"
    legend = tree.locator(".graph-legend")
    for text in ["Facts 2 · 1 confirmed", "1 inferred", "Findings 1", "derived from"]:
        expect(legend).to_contain_text(text)
    sb, tb = svg.bounding_box(), tree.bounding_box()
    assert sb["height"] <= 222 and sb["width"] <= tb["width"] + 1, ("graph overflows the tile", sb, tb)
    for c in svg.locator(".gnode circle").all():
        cb = c.bounding_box()
        assert sb["x"] - 1 <= cb["x"] and cb["x"] + cb["width"] <= sb["x"] + sb["width"] + 1, ("node outside the tile", cb, sb)
        assert sb["y"] - 1 <= cb["y"] and cb["y"] + cb["height"] <= sb["y"] + sb["height"] + 1, ("node outside the tile", cb, sb)
    gr = float(svg.locator(f'.gnode[data-id="{goal}"] circle').get_attribute("r"))
    ir = float(svg.locator(f'.gnode[data-id="{intent}"] circle').get_attribute("r"))
    assert gr > ir, ("goal should be the largest node", gr, ir)
    step("inline radial graph: 6 nodes, 6 edges by kind, colours by kind/state, legend, fits tile, sized by kind/degree")

    # ---- node clicks open the existing record inspector; edges do nothing ----
    before = exchanges.count()
    svg.locator(f'.gnode[data-id="{inferred}"]').click()
    expect(exchanges).to_have_count(before + 1)
    expect(exchanges.last.locator(".reply-meta")).to_have_text(f"Parsed fact #{inferred}")
    expect(exchanges.last.locator(".reply-head .fact-state")).to_have_text("inferred")
    svg.locator(f'.gnode[data-id="{intent}"]').focus()
    page.keyboard.press("Enter")
    expect(exchanges).to_have_count(before + 2)
    expect(exchanges.last.locator(".reply-meta")).to_have_text(f"Recorded intent #{intent}")
    svg.locator(f'.gnode[data-id="{finding}"]').click()
    expect(exchanges).to_have_count(before + 3)
    expect(exchanges.last.locator(".ask-text")).to_contain_text(f"#{finding}")
    edge = svg.locator(".gedge.spawns").first
    assert edge.evaluate("e => getComputedStyle(e).pointerEvents") == "none"
    step("node click / Enter opens inspector (fact, intent, finding); edges are not clickable")

    # ---- no needless redraw on the 3 s refresh ----
    page.evaluate("window.__svg = document.querySelector('#tree svg')")
    page.wait_for_timeout(3500)
    assert page.evaluate("window.__svg === document.querySelector('#tree svg')"), "graph redrawn without changes"
    step("graph kept across a state refresh with no node changes")

    # ---- task without edges: tiered fallback ----
    page.goto(f"{base}/?exp={exp_b}#overview")
    expect(tree.locator(".graph-empty")).to_have_text("No lineage edges recorded yet")
    expect(tree.locator(".tiers")).to_be_visible()
    expect(page.locator(".tier.fact .sub")).to_have_text("facts")
    expect(svg).to_have_count(0)
    step("no edges: tier counts + 'No lineage edges recorded yet'")

    # ---- 76 nodes (goal, 19 done + 37 open intents, 19 facts): radial tree inline ----
    page.goto(f"{base}/?exp={exp_c}#overview")
    expect(svg.locator(".gnode")).to_have_count(76)
    goal_pt, pts, intents, nd, no = check_arc(svg, "inline")
    assert (nd, no) == (19, 37), (nd, no)
    xs = [p["x"] for p in pts]
    vb = [float(v) for v in svg.get_attribute("viewBox").split()]
    assert (max(xs) - min(xs)) / vb[2] > 0.8, ("inline rings should use the tile width", max(xs) - min(xs), vb)
    ys = [p["y"] for p in pts]
    sb = svg.bounding_box()
    shape, tile = (max(xs) - min(xs)) / (max(ys) - min(ys)), sb["width"] / sb["height"]
    assert abs(shape - tile) / tile < 0.25, ("outer ring should match the tile's shape", shape, tile)
    by_id = {p["id"]: p for p in pts}
    step("inline: done arc (19, ascending id) then open arc (37), no overlaps, rings fill the tile width")
    expect(tree.locator(".tiers")).to_have_count(0)
    expect(tree.get_by_role("button", name="Show graph")).to_have_count(0)
    tree.get_by_role("button", name="Open graph").click()
    dlg = page.locator("dialog.graph-full")
    expect(dlg).to_be_visible()
    expect(dlg.locator("h2")).to_have_text("Exploration graph · 76 nodes · 75 edges")
    full = dlg.locator("svg.lineage-full")
    expect(full.locator(".gnode")).to_have_count(76)
    vp = full.locator(".viewport")
    t0 = vp.get_attribute("transform")
    _, _, fi, _, _ = check_arc(full, "full")
    d = [p["dist"] for p in fi]
    assert max(d) - min(d) < 0.5, ("full view: intents should share one circle", min(d), max(d))
    step("full view: all 76 nodes on true circles, same arc order, facts outside, no overlaps")

    # hover: tooltip with the node's details, neighbours highlighted, others dimmed
    node = full.locator(".gnode.intent.st-open").first
    node.hover()
    tip = dlg.locator(".graph-tip")
    expect(tip).to_be_visible()
    expect(tip).to_contain_text("Intent #")
    expect(tip).to_contain_text("phase5 bulk intent")
    assert "focus-mode" in (full.get_attribute("class") or "")
    expect(full.locator(".gnode.hl")).to_have_count(2)            # the intent and its goal
    page.mouse.move(5, 5)
    step("hover: tooltip with summary, neighbours highlighted")

    # zoom with the wheel, pan by dragging the background
    sbox = full.bounding_box()
    page.mouse.move(sbox["x"] + 30, sbox["y"] + 30)
    page.mouse.wheel(0, -400)
    page.wait_for_timeout(100)
    t1 = vp.get_attribute("transform")
    assert t1 != t0, "wheel did not zoom"
    k = lambda t: float(re.search(r"scale\(([\d.]+)\)", t).group(1))
    assert k(t1) > k(t0), (t0, t1)
    page.mouse.move(sbox["x"] + 30, sbox["y"] + 30)
    page.mouse.down(); page.mouse.move(sbox["x"] + 130, sbox["y"] + 90, steps=5); page.mouse.up()
    t2 = vp.get_attribute("transform")
    assert t2 != t1 and k(t2) == k(t1), ("background drag should pan", t1, t2)
    dlg.get_by_role("button", name="Fit").click()
    step("wheel zooms, background drag pans, Fit resets")

    # drag a node: it moves, physics settles, and no record opens
    count = exchanges.count()
    leaf = full.locator(".gnode.intent").nth(3)
    c0 = leaf.locator("circle")
    x0 = float(c0.get_attribute("cx"))
    lb = leaf.bounding_box()
    page.mouse.move(lb["x"] + lb["width"] / 2, lb["y"] + lb["height"] / 2)
    page.mouse.down(); page.mouse.move(lb["x"] + 120, lb["y"] + 60, steps=8)
    page.wait_for_timeout(300)
    moved = abs(float(c0.get_attribute("cx")) - x0)
    page.mouse.up()
    assert moved > 5, ("dragged node did not follow the pointer", moved)
    page.wait_for_timeout(600)  # released: it relaxes back toward its ring, like Obsidian
    expect(dlg).to_be_visible()
    assert exchanges.count() == count, "a drag opened a record"
    step("node drag moves it with physics; no record opened")

    # double-click centres; single click opens the record and closes the view
    target = full.locator(".gnode.intent").nth(5)
    target.dblclick()
    page.wait_for_timeout(400)
    expect(dlg).to_be_visible()
    assert k(vp.get_attribute("transform")) >= 2, "double-click did not zoom in"
    tid = target.get_attribute("data-id")
    target.click()
    expect(dlg).to_be_hidden()
    expect(exchanges).to_have_count(count + 1)
    expect(exchanges.last.locator(".reply-meta")).to_have_text(f"Recorded intent #{tid}")
    step("double-click centres/zooms; click opens the record and closes the view")

    # Esc closes; keyboard Enter on a node opens it
    tree.get_by_role("button", name="Open graph").click()
    expect(dlg).to_be_visible()
    page.keyboard.press("Escape")
    expect(dlg).to_be_hidden()
    tree.get_by_role("button", name="Open graph").click()
    goal_c = full.locator(".gnode.goal")
    gid = goal_c.get_attribute("data-id")
    goal_c.focus()
    page.keyboard.press("Enter")
    expect(dlg).to_be_hidden()
    expect(exchanges.last.locator(".reply-meta")).to_have_text(f"Task record #{gid}")
    step("Esc closes; Enter on a focused node opens its record")

    # ---- layout: deterministic; a new node re-divides the ring but keeps the order (option A) ----
    res = page.evaluate("""() => {
        const nodes = [{id: 1, kind: 'goal', state: 'open'}], edges = [];
        for (let i = 2; i <= 30; i++) { nodes.push({id: i, kind: 'intent', state: i % 4 ? 'open' : 'done'}); edges.push({from_node_id: 1, to_node_id: i}); }
        const r = new Map(nodes.map(n => [n.id, n.kind === 'goal' ? 13 : 5]));
        const ang = p => (Math.atan2(p.x, -p.y) + 2 * Math.PI) % (2 * Math.PI);
        const order = L => [...L.pos].filter(([id]) => id !== 1).sort((a, b) => ang(a[1]) - ang(b[1])).map(([id]) => id);
        const a = lineageLayout(nodes, edges, r, 3), b = lineageLayout(nodes, edges, r, 3);
        const same = [...a.pos].every(([id, p]) => p.x === b.pos.get(id).x && p.y === b.pos.get(id).y);
        const more = nodes.concat([{id: 31, kind: 'intent', state: 'open'}]);
        r.set(31, 5);
        const c = lineageLayout(more, edges.concat([{from_node_id: 1, to_node_id: 31}]), r, 3);
        let shift = 0;
        for (const [id, p] of a.pos) shift = Math.max(shift, Math.hypot(p.x - c.pos.get(id).x, p.y - c.pos.get(id).y));
        return {same, before: order(a), after: order(c), shift, ring: a.ring[1]};
    }""")
    assert res["same"], "layout is not deterministic"
    assert res["after"] == res["before"] + [31], ("new open intent should join the end of the open arc", res)
    assert 0 < res["shift"] < res["ring"], ("neighbours should shift, not jump", res)
    step("layout deterministic; a new node keeps the order and shifts neighbours slightly (option A)")

    # ---- back to the graph task: the edge fetch follows the task switch ----
    page.goto(f"{base}/?exp={exp_a}#overview")
    expect(svg.locator(".gnode")).to_have_count(6)
    assert not errors, errors
    browser.close()
print("PHASE5 FIXTURE PASSED")
