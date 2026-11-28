// Exploration tile: a radial-tree lineage graph (UI 3c). GHOST computes positions with a
// deterministic radial layout (lineageLayout below) and draws the SVG; d3-force (vendored,
// d3-force.bundle.js) is used only for drag physics in the full-screen view. Data comes
// from the read-only edges endpoint and the state snapshot; nothing here writes.
//
//   Layout: the goal sits at the centre; every other node sits on the ring for its
//   distance from the goal (intents ring 1, their facts ring 2, derived facts further
//   out). Siblings are ordered done/confirmed first, then running, then open/inferred,
//   then by id, so the done arc and the open arc read at a glance. Each branch gets a
//   slice of the ring sized by its number of leaves, spaced so no two nodes overlap.
//   The same nodes and edges always give the same positions, so a state refresh never
//   moves anything; a new node re-divides the ring and its neighbours shift slightly
//   (operator decision, option A).
//   Inline overview: the rings are ellipses stretched to the tile's width; every node is
//   drawn. Click or Enter on a node opens the existing record inspector.
//   Full-screen view ("Open graph"): true circles; scroll to zoom, drag the background
//   to pan, drag a node (physics runs only while dragging, then the node relaxes back to
//   its ring), hover for details with neighbours highlighted, double-click to centre,
//   click to open the record (closes the view). prefers-reduced-motion: dragging moves
//   the node only.
const GRAPH_KINDS = {goal: 0, intent: 1, fact: 2, finding: 3};
const EDGE_KINDS = ['spawns', 'yields', 'proves', 'derived_from', 'covers'];
const NODE_R = {goal: 9, intent: 4, fact: 3.5, finding: 5.5};
// Sibling order on a ring: finished work first, then in progress, then still open.
const STATE_RANK = {done: 0, confirmed: 0, legacy_confirmed: 0, running: 1, pending_review: 1, open: 2, inferred: 2};

// Arc-length table for an ellipse with semi-axes (a, 1), starting at the top (t = -pi/2)
// and running clockwise on screen. tAt(f) maps a fraction of the perimeter to t, so
// nodes are evenly spaced along the ellipse rather than bunched at its narrow ends.
function ellipseArc(a) {
  const N = 720, ts = new Float64Array(N + 1), cum = new Float64Array(N + 1);
  let px = 0, py = -1;
  for (let i = 1; i <= N; i++) {
    const t = -Math.PI / 2 + (2 * Math.PI * i) / N, x = a * Math.cos(t), y = Math.sin(t);
    ts[i] = t; cum[i] = cum[i - 1] + Math.hypot(x - px, y - py); px = x; py = y;
  }
  ts[0] = -Math.PI / 2;
  const total = cum[N];
  return {perimeter: total, tAt(f) {
    const target = (((f % 1) + 1) % 1) * total;
    let lo = 0, hi = N;
    while (hi - lo > 1) { const mid = (lo + hi) >> 1; if (cum[mid] < target) lo = mid; else hi = mid; }
    const span = cum[hi] - cum[lo] || 1;
    return ts[lo] + (ts[hi] - ts[lo]) * ((target - cum[lo]) / span);
  }};
}

// Deterministic radial-tree layout. nodes: [{id, kind, state}], edges: [{from_node_id,
// to_node_id}], r: Map(id -> radius), aspect: ring width / height (1 = circles).
// Returns {pos: Map(id -> {x, y}), depth: Map(id -> ring), ring: [radius per ring]}
// (ring radii are the vertical semi-axes; the horizontal ones are ring 1 stretched so the
// outermost ring has the requested aspect, plus the same gap per ring after it).
function lineageLayout(nodes, edges, r, aspect = 1) {
  const byId = new Map(nodes.map(n => [n.id, n]));
  const adj = new Map(nodes.map(n => [n.id, []]));
  for (const e of edges) {
    const a = e.from_node_id, b = e.to_node_id;
    if (a !== b && adj.has(a) && adj.has(b)) { adj.get(a).push(b); adj.get(b).push(a); }
  }
  for (const list of adj.values()) list.sort((x, y) => x - y);
  const order = (a, b) => (STATE_RANK[a.state] ?? 3) - (STATE_RANK[b.state] ?? 3) ||
    (GRAPH_KINDS[a.kind] ?? 9) - (GRAPH_KINDS[b.kind] ?? 9) || a.id - b.id;
  const byIdAsc = [...nodes].sort((a, b) => a.id - b.id);
  const root = (byIdAsc.find(n => n.kind === 'goal') || byIdAsc[0]);
  const pos = new Map(), depth = new Map(), kids = new Map(nodes.map(n => [n.id, []]));
  if (!root) return {pos, depth, ring: [0]};
  // Breadth-first from the goal: a node's ring is its distance from the goal, its parent
  // the first neighbour reached. Unreached parts (other goals, orphans) hang off the goal.
  const bfs = (start, d0) => {
    depth.set(start, d0);
    const queue = [start];
    for (let i = 0; i < queue.length; i++) {
      const u = queue[i];
      for (const v of adj.get(u)) if (!depth.has(v)) { depth.set(v, depth.get(u) + 1); kids.get(u).push(v); queue.push(v); }
    }
  };
  bfs(root.id, 0);
  for (;;) {
    const rest = byIdAsc.filter(n => !depth.has(n.id));
    if (!rest.length) break;
    const next = rest.find(n => n.kind === 'goal') || rest[0];
    kids.get(root.id).push(next.id);
    bfs(next.id, 1);
  }
  for (const list of kids.values()) list.sort((x, y) => order(byId.get(x), byId.get(y)));
  const leaves = new Map();
  const countLeaves = id => {
    const k = kids.get(id);
    const n = k.length ? k.reduce((sum, c) => sum + countLeaves(c), 0) : 1;
    leaves.set(id, n);
    return n;
  };
  const total = countLeaves(root.id);
  // Fraction of the ring at the centre of each node's slice.
  const frac = new Map();
  const assign = (id, f0, span) => {
    frac.set(id, f0 + span / 2);
    let f = f0;
    for (const c of kids.get(id)) { const s = span * leaves.get(c) / leaves.get(id); assign(c, f, s); f += s; }
  };
  assign(root.id, 0, 1);
  // Ring sizes: ring 1 is just long enough for one leaf per (2 * largest radius + 4).
  let rmax = 0, dmax = 0;
  for (const n of nodes) if (n.id !== root.id) { rmax = Math.max(rmax, r.get(n.id)); dmax = Math.max(dmax, depth.get(n.id)); }
  const unit = 2 * rmax + 4, gap = Math.max(40, 3 * unit), outerGap = Math.max(0, dmax - 1) * gap;
  // Stretch ring 1 (k) so the OUTERMOST ring has the requested width/height; ring 1's
  // length depends on k, so settle the pair in a few rounds (aspect 1 gives k = 1).
  let k = aspect, arc, r1;
  for (let i = 0; i < 6; i++) {
    arc = ellipseArc(k);
    r1 = Math.max(total * unit / arc.perimeter, r.get(root.id) + rmax + 24);
    k = Math.max(1, (aspect * (r1 + outerGap) - outerGap) / r1);
  }
  arc = ellipseArc(k);
  r1 = Math.max(total * unit / arc.perimeter, r.get(root.id) + rmax + 24);
  const ring = [0];
  for (let d = 1; d <= dmax; d++) ring.push(r1 + (d - 1) * gap);
  pos.set(root.id, {x: 0, y: 0});
  for (const n of nodes) {
    if (n.id === root.id) continue;
    const d = depth.get(n.id), t = arc.tAt(frac.get(n.id));
    const b = ring[d], a = k * r1 + (d - 1) * gap;
    pos.set(n.id, {x: a * Math.cos(t), y: b * Math.sin(t)});
  }
  return {pos, depth, ring};
}

function createLineageGraph(container, {fetchEdges, openNode}) {
  let exp = 0, task = 0, nodeKey = '', edges = null, edgeError = '', seq = 0, drawn = '';
  let current = [], lastAspect = 3;
  const TILE_H = 220; // #tree svg.lineage height in dashboard.css
  const cache = new Map(); // 'inline' | 'full' -> {key, layout}
  const esc = s => (s == null ? '' : String(s)).replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
  const label = k => k[0].toUpperCase() + k.slice(1);
  const reduced = () => !!window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
  const hasD3 = () => typeof window.d3?.forceSimulation === 'function';
  const nodeName = n => `${label(n.kind)} #${n.id} · ${n.state}${n.summary ? ' · ' + n.summary : ''}`;

  container.addEventListener('click', e => {
    if (e.target.closest('.graph-open')) { openFull(); return; }
    const node = e.target.closest('.gnode');
    if (node) openNode(+node.dataset.id);
  });
  container.addEventListener('keydown', e => {
    const node = e.target.closest('.gnode');
    if (node && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); openNode(+node.dataset.id); }
  });

  function update(snapshot, taskId, expId) {
    if (expId !== exp || taskId !== task) { exp = expId; task = taskId; nodeKey = ''; edges = null; edgeError = ''; drawn = ''; }
    current = (snapshot?.nodes || []).filter(n => n.kind in GRAPH_KINDS);
    // Edges are written alongside nodes, so refetch only when the node set changes.
    const key = current.map(n => n.id).join(',');
    if (key !== nodeKey && task) {
      nodeKey = key;
      const mine = ++seq;
      fetchEdges(task, exp).then(list => {
        if (mine !== seq) return;
        edges = list; edgeError = ''; drawn = ''; draw();
      }, err => {
        if (mine !== seq) return;
        edgeError = err.message || 'unavailable'; drawn = ''; draw();
      });
    }
    draw();
  }

  function reset() { seq++; exp = 0; task = 0; nodeKey = ''; edges = null; drawn = ''; current = []; }

  function counts(nodes) {
    const by = k => nodes.filter(n => n.kind === k);
    const intents = by('intent');
    const st = s => intents.filter(n => n.state === s).length;
    const tier = (cls, name, count, sub) => `<div class="tier ${cls}"><div class="tk"><span class="dot" aria-hidden="true"></span>${name}</div><div class="tn">${count}</div><div class="sub">${esc(sub)}</div></div>`;
    return '<div class="tiers">' +
      tier('goal', 'Goal', by('goal').length, 'objective') +
      tier('intent', 'Intents', intents.length, `${st('open')} open · ${st('running')} run · ${st('done')} done`) +
      tier('fact', 'Facts', by('fact').length, 'facts') +
      tier('finding', 'Findings', by('finding').length, 'evidence-backed') + '</div>';
  }

  function usableEdges(nodes) {
    const ids = new Set(nodes.map(n => n.id));
    return (edges || []).filter(e => ids.has(e.from_node_id) && ids.has(e.to_node_id));
  }

  function radii(nodes, list) {
    const deg = new Map();
    for (const e of list) for (const id of [e.from_node_id, e.to_node_id]) deg.set(id, (deg.get(id) || 0) + 1);
    return new Map(nodes.map(n => [n.id, NODE_R[n.kind] + Math.min(4, 0.9 * Math.sqrt(deg.get(n.id) || 0))]));
  }

  // Full-view drag physics: keep every node on its ring, push overlapping nodes apart,
  // and pull loosely toward the layout's edge lengths. Runs only while a node is dragged.
  function dragForces(sim, links) {
    return sim
      .force('radial', d3.forceRadial(d => d.ring, 0, 0).strength(0.8))
      .force('collide', d3.forceCollide(d => d.r + 2).strength(0.9).iterations(2))
      .force('link', d3.forceLink(links).id(d => d.id).distance(l => l.len).strength(0.1))
      .force('charge', d3.forceManyBody().strength(-6).distanceMax(30));
  }

  // The inline tile's rings are stretched to its width (quarter steps, 1..6), so a
  // small resize does not change the drawing.
  function tileAspect() {
    const w = container.clientWidth;
    if (!w) return lastAspect;
    lastAspect = Math.max(1, Math.min(6, Math.round((w / TILE_H) * 4) / 4));
    return lastAspect;
  }

  // Positions are a pure function of nodes, edges and aspect; cache the last result per
  // view so the 3 s refresh does no work.
  function positions(nodes, list, r, aspect, slot) {
    const key = [exp, aspect, nodes.map(n => n.id + ':' + n.state).join(','), list.map(e => e.from_node_id + '>' + e.to_node_id).join(',')].join('|');
    const hit = cache.get(slot);
    if (hit && hit.key === key) return hit.layout;
    const layout = lineageLayout(nodes, list, r, aspect);
    cache.set(slot, {key, layout});
    return layout;
  }

  function bounds(nodes, pos, r, pad) {
    let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
    for (const n of nodes) {
      const p = pos.get(n.id), rr = r.get(n.id);
      x0 = Math.min(x0, p.x - rr); y0 = Math.min(y0, p.y - rr); x1 = Math.max(x1, p.x + rr); y1 = Math.max(y1, p.y + rr);
    }
    return {x: x0 - pad, y: y0 - pad, w: x1 - x0 + 2 * pad, h: y1 - y0 + 2 * pad};
  }

  function edgeMarkup(list, pos) {
    return list.map(e => {
      const a = pos.get(e.from_node_id), b = pos.get(e.to_node_id);
      const kind = EDGE_KINDS.includes(e.kind) ? e.kind : 'other';
      return `<line class="gedge ${kind}" data-s="${e.from_node_id}" data-t="${e.to_node_id}" x1="${a.x.toFixed(1)}" y1="${a.y.toFixed(1)}" x2="${b.x.toFixed(1)}" y2="${b.y.toFixed(1)}"/>`;
    }).join('');
  }

  function nodeMarkup(nodes, pos, r) {
    return nodes.map(n => {
      const p = pos.get(n.id), name = nodeName(n);
      return `<g class="gnode ${n.kind} st-${esc(n.state)}" data-id="${n.id}" tabindex="0" role="button" aria-label="${esc(name)}">` +
        `<title>${esc(name)}</title><circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="${r.get(n.id).toFixed(1)}"/></g>`;
    }).join('');
  }

  function draw() {
    const nodes = current, list = usableEdges(nodes);
    const aspect = tileAspect();
    const sig = [exp, aspect, edgeError, edges ? list.length : -1, nodes.map(n => n.id + n.state).join(',')].join('|');
    if (sig === drawn) return;
    drawn = sig;
    let note;
    if (edgeError) note = `<div class="tier-flow">Lineage edges unavailable (${esc(edgeError)}).</div>`;
    else if (!edges) note = '<div class="tier-flow">Loading lineage edges…</div>';
    else if (!list.length) note = '<div class="tier-flow graph-empty">No lineage edges recorded yet</div>';
    if (note) { container.innerHTML = counts(nodes) + note; return; }
    const r = radii(nodes, list), pos = positions(nodes, list, r, aspect, 'inline').pos, b = bounds(nodes, pos, r, 8);
    container.innerHTML =
      `<svg class="lineage" viewBox="${b.x.toFixed(1)} ${b.y.toFixed(1)} ${b.w.toFixed(1)} ${b.h.toFixed(1)}" preserveAspectRatio="xMidYMid meet" role="group" aria-label="Exploration lineage: ${nodes.length} nodes, ${list.length} edges">` +
      edgeMarkup(list, pos) + nodeMarkup(nodes, pos, r) + '</svg>' + legend(nodes, list) +
      '<div class="graph-actions"><button type="button" class="graph-open">Open graph</button></div>';
  }

  function legend(nodes, list) {
    const by = k => nodes.filter(n => n.kind === k);
    const inferred = by('fact').filter(n => n.state === 'inferred').length;
    const open = by('intent').filter(n => n.state === 'open').length;
    const present = EDGE_KINDS.filter(k => list.some(e => e.kind === k));
    return '<div class="graph-legend">' +
      `<span class="lg goal"><i></i>Goal ${by('goal').length}</span>` +
      `<span class="lg intent"><i></i>Intents ${by('intent').length} (${open} open)</span>` +
      `<span class="lg fact confirmed"><i></i>Facts ${by('fact').length} · ${by('fact').filter(n => n.state === 'confirmed').length} confirmed</span>` +
      `<span class="lg fact inferred"><i></i>${inferred} inferred</span>` +
      `<span class="lg finding"><i></i>Findings ${by('finding').length}</span>` +
      present.map(k => `<span class="le ${k}"><b></b>${k.replace('_', ' ')}</span>`).join('') +
      '</div>';
  }

  // ---------------- full-screen view ----------------
  let full = null;
  function ensureFull() {
    if (full) return full;
    const dlg = document.createElement('dialog');
    dlg.className = 'graph-full';
    dlg.setAttribute('aria-labelledby', 'graph-full-title');
    dlg.innerHTML = '<div class="graph-full-head"><h2 id="graph-full-title">Exploration graph</h2>' +
      '<p class="graph-hint">Scroll to zoom · drag the background to pan · drag a node to move it · hover for details · double-click to centre · click to open its record</p>' +
      '<button type="button" class="graph-fit">Fit</button><button type="button" class="graph-close">Close</button></div>' +
      '<div class="graph-stage"><svg class="lineage-full" role="group"><g class="viewport"></g></svg><div class="graph-tip" role="tooltip" hidden></div></div>';
    document.body.append(dlg);
    full = {dlg, svg: dlg.querySelector('svg'), vp: dlg.querySelector('.viewport'), tip: dlg.querySelector('.graph-tip'),
      t: {k: 1, x: 0, y: 0}, sim: null, sn: null, nbr: null, pending: 0};
    wireFull(full);
    return full;
  }

  function openFull() {
    const nodes = current, list = usableEdges(nodes);
    if (!list.length) return;
    const f = ensureFull(), r = radii(nodes, list), layout = positions(nodes, list, r, 1, 'full');
    // Positions moved by dragging are kept for this view until the graph changes.
    const moved = f.movedKey === cache.get('full').key ? f.moved : (f.moved = new Map());
    f.movedKey = cache.get('full').key;
    const pos = new Map(nodes.map(n => [n.id, moved.get(n.id) || layout.pos.get(n.id)]));
    f.nodes = nodes;
    f.sn = new Map(nodes.map(n => {
      const p = pos.get(n.id), d = layout.depth.get(n.id);
      return [n.id, {id: n.id, r: r.get(n.id), ring: layout.ring[d], x: p.x, y: p.y, ...(d === 0 ? {fx: 0, fy: 0} : {})}];
    }));
    f.nbr = new Map(nodes.map(n => [n.id, new Set()]));
    for (const e of list) { f.nbr.get(e.from_node_id).add(e.to_node_id); f.nbr.get(e.to_node_id).add(e.from_node_id); }
    const links = list.map(e => {
      const a = layout.pos.get(e.from_node_id), b = layout.pos.get(e.to_node_id);
      return {source: e.from_node_id, target: e.to_node_id, kind: e.kind, len: Math.hypot(a.x - b.x, a.y - b.y)};
    });
    f.sim?.stop();
    f.sim = hasD3() ? dragForces(d3.forceSimulation([...f.sn.values()]), links).stop().on('tick', () => paint(f)) : null;
    f.vp.innerHTML = edgeMarkup(list, pos) + nodeMarkup(nodes, pos, r);
    f.svg.setAttribute('aria-label', `Exploration lineage: ${nodes.length} nodes, ${list.length} edges`);
    f.dlg.querySelector('#graph-full-title').textContent = `Exploration graph · ${nodes.length} nodes · ${list.length} edges`;
    f.dlg.showModal();
    fit(f);
  }

  function paint(f) {
    for (const g of f.vp.querySelectorAll('.gnode')) {
      const d = f.sn.get(+g.dataset.id), c = g.firstElementChild.nextElementSibling;
      c.setAttribute('cx', d.x.toFixed(1)); c.setAttribute('cy', d.y.toFixed(1));
    }
    for (const l of f.vp.querySelectorAll('.gedge')) {
      const a = f.sn.get(+l.dataset.s), b = f.sn.get(+l.dataset.t);
      l.setAttribute('x1', a.x.toFixed(1)); l.setAttribute('y1', a.y.toFixed(1));
      l.setAttribute('x2', b.x.toFixed(1)); l.setAttribute('y2', b.y.toFixed(1));
    }
  }

  function applyT(f) { f.vp.setAttribute('transform', `translate(${f.t.x.toFixed(1)},${f.t.y.toFixed(1)}) scale(${f.t.k.toFixed(4)})`); }

  function fit(f) {
    const box = f.svg.getBoundingClientRect(), ds = [...f.sn.values()];
    let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
    for (const d of ds) { x0 = Math.min(x0, d.x - d.r); y0 = Math.min(y0, d.y - d.r); x1 = Math.max(x1, d.x + d.r); y1 = Math.max(y1, d.y + d.r); }
    const k = Math.max(0.1, Math.min(8, 0.9 * Math.min(box.width / Math.max(1, x1 - x0), box.height / Math.max(1, y1 - y0))));
    f.t = {k, x: box.width / 2 - k * (x0 + x1) / 2, y: box.height / 2 - k * (y0 + y1) / 2};
    applyT(f);
  }

  // Keep positions moved in the full view for its next opening (the inline tile keeps
  // its own stretched layout).
  function closeFull(f) {
    f.sim?.stop();
    clearTimeout(f.pending);
    for (const d of f.sn.values()) f.moved.set(d.id, {x: d.x, y: d.y});
    hideTip(f);
  }

  function hideTip(f) {
    f.tip.hidden = true;
    f.svg.classList.remove('focus-mode');
    for (const el of f.vp.querySelectorAll('.hl')) el.classList.remove('hl');
  }

  function showTip(f, g, ev) {
    const id = +g.dataset.id, n = f.nodes.find(x => x.id === id), nb = f.nbr.get(id);
    const text = nodeName(n);
    f.tip.textContent = text.length > 200 ? text.slice(0, 200) + '…' : text;
    f.tip.hidden = false;
    const stage = f.svg.getBoundingClientRect();
    f.tip.style.left = Math.min(ev.clientX - stage.left + 14, stage.width - 320) + 'px';
    f.tip.style.top = (ev.clientY - stage.top + 14) + 'px';
    f.svg.classList.add('focus-mode');
    for (const el of f.vp.querySelectorAll('.gnode')) el.classList.toggle('hl', +el.dataset.id === id || nb.has(+el.dataset.id));
    for (const el of f.vp.querySelectorAll('.gedge')) el.classList.toggle('hl', +el.dataset.s === id || +el.dataset.t === id);
  }

  function openFromFull(f, id) {
    f.dlg.close(); // closeFull runs on the close event
    openNode(id);
  }

  function wireFull(f) {
    const toGraph = ev => {
      const b = f.svg.getBoundingClientRect();
      return {x: (ev.clientX - b.left - f.t.x) / f.t.k, y: (ev.clientY - b.top - f.t.y) / f.t.k};
    };
    f.dlg.addEventListener('close', () => closeFull(f));
    f.dlg.querySelector('.graph-close').addEventListener('click', () => f.dlg.close());
    f.dlg.querySelector('.graph-fit').addEventListener('click', () => fit(f));
    f.svg.addEventListener('wheel', ev => {
      ev.preventDefault();
      const b = f.svg.getBoundingClientRect(), mx = ev.clientX - b.left, my = ev.clientY - b.top;
      const k = Math.max(0.1, Math.min(8, f.t.k * Math.exp(-ev.deltaY * 0.0015)));
      f.t = {k, x: mx - (mx - f.t.x) * (k / f.t.k), y: my - (my - f.t.y) * (k / f.t.k)};
      applyT(f);
    }, {passive: false});
    let drag = null;
    f.svg.addEventListener('pointerdown', ev => {
      if (ev.button !== 0) return;
      const g = ev.target.closest('.gnode');
      drag = {g, id: g ? +g.dataset.id : 0, sx: ev.clientX, sy: ev.clientY, tx: f.t.x, ty: f.t.y, moved: false, heated: false};
      try { f.svg.setPointerCapture(ev.pointerId); } catch (_) {}
    });
    f.svg.addEventListener('pointermove', ev => {
      if (!drag) {
        const g = ev.target.closest('.gnode');
        if (g) showTip(f, g, ev); else hideTip(f);
        return;
      }
      if (Math.hypot(ev.clientX - drag.sx, ev.clientY - drag.sy) > 4) drag.moved = true;
      if (!drag.moved) return;
      if (!drag.g) {
        f.t = {k: f.t.k, x: drag.tx + ev.clientX - drag.sx, y: drag.ty + ev.clientY - drag.sy};
        applyT(f);
        return;
      }
      const d = f.sn.get(drag.id), p = toGraph(ev);
      if (reduced() || !f.sim) { d.x = p.x; d.y = p.y; paint(f); return; }
      d.fx = p.x; d.fy = p.y;
      if (!drag.heated) { drag.heated = true; f.sim.alphaTarget(0.3).restart(); }
    });
    f.svg.addEventListener('pointerup', () => {
      if (!drag) return;
      const {g, id, moved, heated} = drag;
      drag = null;
      if (g && moved) {
        const d = f.sn.get(id);
        if (heated && f.sim) { d.fx = null; d.fy = null; f.sim.alphaTarget(0); }
        return;
      }
      if (g && !moved) { // single click, unless a double-click follows
        clearTimeout(f.pending);
        f.lastClick = id;
        f.pending = setTimeout(() => { f.lastClick = 0; openFromFull(f, id); }, 260);
      }
    });
    // Pointer capture retargets dblclick to the <svg>, so use the node of the clicks.
    f.svg.addEventListener('dblclick', () => {
      if (!f.lastClick) return;
      clearTimeout(f.pending);
      const d = f.sn.get(f.lastClick), b = f.svg.getBoundingClientRect(), k = Math.max(f.t.k, 2);
      f.lastClick = 0;
      f.t = {k, x: b.width / 2 - k * d.x, y: b.height / 2 - k * d.y};
      applyT(f);
    });
    f.svg.addEventListener('pointerleave', () => { if (!drag) hideTip(f); });
    f.svg.addEventListener('keydown', ev => {
      const g = ev.target.closest('.gnode');
      if (g && (ev.key === 'Enter' || ev.key === ' ')) { ev.preventDefault(); openFromFull(f, +g.dataset.id); }
    });
    f.svg.addEventListener('focusin', ev => {
      const g = ev.target.closest('.gnode');
      if (!g) return;
      const b = g.getBoundingClientRect();
      showTip(f, g, {clientX: b.right, clientY: b.bottom});
    });
  }

  return {update, reset};
}
