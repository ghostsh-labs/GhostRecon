
const NS = "http://www.w3.org/2000/svg";
const WIDTH = 224;
const HEIGHT = 120;
const GRID_SIZE = 22;
const COLUMN = 314; // horizontal step between tree depths
const ROW = 148; // vertical step between leaves
const FOLD_ABOVE = 40; // larger graphs open with quiet host branches folded
const FOLD_BRANCH = 12; // a source branch this large (e.g. ct returning hundreds) opens folded

export function node(tag, text) {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = text;
  return element;
}

function svg(tag, attrs = {}) {
  const element = document.createElementNS(NS, tag);
  for (const [key, value] of Object.entries(attrs)) element.setAttribute(key, value);
  return element;
}

function graphData(state, overlaps, caseName) {
  const cards = new Map();
  const links = [];
  // Positions come from the tree layout in renderGraph; a saved (dragged) position pins a box.
  function add(id, kind, title, meta, detail, lane, digest) {
    const saved = state.layout?.[id];
    cards.set(id, {id, kind, title, meta, detail, digest, x: GRID_SIZE, y: GRID_SIZE, pinned: Boolean(saved), ...saved});
  }
  const planner = state.planner;
  for (const [id, item] of Object.entries(planner.seeds)) add(id, "SEED", item.value, item.kind, item, 0);
  for (const [id, item] of Object.entries(planner.pivots)) {
    const intent = planner.intent_updates?.[id] || item.intent;
    add(id, "INTENT", intent, item.source + " · " + item.mode.toUpperCase(), {...item, intent}, 1);
    links.push([item.seed, id, "spawns"]);
  }
  for (const [id, item] of Object.entries(planner.artifacts)) {
    const facts = item.facts || {};
    const title = item.masked_preview || facts.tenant_id || facts.indicators?.[0]?.value ||
      (facts.favicon_mmh3 !== undefined ? "Favicon " + facts.favicon_mmh3 : "") || facts.host || facts.ip || facts.url_reference ||
      facts.hostnames?.[0] || (Array.isArray(facts) && typeof facts[0] === "string" ? facts[0] : "") ||
      item.relationship || item.source_platform || "Analyst correlation";
    const detail = [item.source_platform || planner.pivots[item.pivot]?.source,
      facts.asn, Number.isInteger(facts.http_status) ? "HTTP " + facts.http_status : "",
      Array.isArray(facts.ports) && facts.ports.length ? facts.ports.length + " ports" : ""].filter(Boolean);
    add(id, item.confidence.toUpperCase(), title, detail.join(" · ") || "Analyst inference",
      item, 2, item.sha256_of_evidence);
    links.push([item.pivot, id, "yields"]);
    if (item.related) links.push([item.related, id, "resolves_to"]);
  }
  for (const [id, item] of Object.entries(state.findings)) {
    add(id, "EXPOSURE", item.category.replaceAll("_", " "), item.status.replaceAll("_", " "), item, 3,
      planner.artifacts[item.artifact]?.sha256_of_evidence);
    links.push([item.artifact, id, "yields"]);
  }
  for (const item of overlaps) {
    const left = item.left_case === state.case_slug;
    const other = left ? item.right_case : item.left_case;
    add(item.id, "OVERLAP", item.indicator_value, caseName(other), item, 3,
      left ? item.left_evidence_sha256 : item.right_evidence_sha256);
    links.push([left ? item.left_artifact : item.right_artifact, item.id, "overlaps_with"]);
  }
  return {cards, links};
}

export function renderGraph(container, state, overlaps, caseName, save, controls) {
  const {cards, links} = graphData(state, overlaps, caseName);
  const grid = node("div");
  grid.className = "graph-grid";
  const world = node("div");
  world.className = "graph-world";
  const edges = svg("svg", {"class": "graph-edges", "aria-hidden": "true", width: 1, height: 1});
  const defs = svg("defs");
  for (const [id, style] of [["flow-arrow", "flow-arrow"], ["flow-arrow-active", "flow-arrow-active"]]) {
    const arrow = svg("marker", {id, markerWidth: 9, markerHeight: 8, markerUnits: "userSpaceOnUse",
      refX: 9, refY: 4, orient: "auto"});
    arrow.append(svg("path", {d: "M0 0 L9 4 L0 8 Z", "class": style}));
    defs.append(arrow);
  }
  edges.append(defs);
  world.append(edges);
  container.replaceChildren(grid, world);
  controls.summary.textContent = cards.size + " nodes · " + links.length + " connections";
  controls.inspector.replaceChildren(node("p", "Select a box to inspect its evidence."));
  controls.fit.disabled = !cards.size;
  controls.reset.disabled = !cards.size;
  controls.zoomIn.disabled = !cards.size;
  controls.zoomOut.disabled = !cards.size;
  if (!cards.size) {
    const empty = node("p", "Run a pivot or import evidence to start the graph.");
    empty.className = "graph-empty";
    container.append(empty);
  }

  let selected;
  let view = {x: 0, y: 0, zoom: 1};
  let activity;
  let hover;
  let frame = 0;
  let minimumZoom = .15;
  const buttons = [...controls.filters.querySelectorAll("button[data-filter]")];
  let kind = buttons.find(button => button.getAttribute("aria-pressed") === "true")?.dataset.filter || "";
  const connections = new Map();
  const children = new Map();
  const collapsed = new Set();
  const flow = [];
  const drawTransform = () => {
    world.style.transform = "translate(" + view.x + "px," + view.y + "px) scale(" + view.zoom + ")";
    const spacing = GRID_SIZE * view.zoom;
    grid.style.backgroundSize = spacing + "px " + spacing + "px";
    grid.style.backgroundPosition = view.x + "px " + view.y + "px";
    controls.zoom.textContent = Math.round(view.zoom * 100) + "%";
  };
  const clamp = (value, min, max) => Math.min(max, Math.max(min, value));
  const canvasHeight = () => Math.max(100, container.clientHeight - controls.hud.offsetHeight - 20);
  function fit() {
    if (!cards.size) return;
    let left = Infinity, top = Infinity, right = -Infinity, bottom = -Infinity;
    for (const item of cards.values()) {
      if (item.element.hidden) continue;
      left = Math.min(left, item.x);
      top = Math.min(top, item.y);
      right = Math.max(right, item.x + WIDTH);
      bottom = Math.max(bottom, item.y + HEIGHT);
    }
    const height = canvasHeight();
    view.zoom = clamp(Math.min((container.clientWidth - 48) / (right - left),
      (height - 30) / (bottom - top)), .001, 1);
    minimumZoom = Math.min(.15, view.zoom);
    view.x = (container.clientWidth - (left + right) * view.zoom) / 2;
    view.y = (height - (top + bottom) * view.zoom) / 2;
    drawTransform();
  }
  function descendants(id) {
    const seen = new Set();
    const pending = [...(children.get(id) || [])];
    while (pending.length) {
      const candidate = pending.pop();
      if (seen.has(candidate)) continue;
      seen.add(candidate);
      pending.push(...(children.get(candidate) || []));
    }
    return seen;
  }
  function visibility() {
    const term = controls.search.value.trim().toLowerCase();
    const hidden = new Set();
    for (const id of collapsed) for (const child of descendants(id)) hidden.add(child);
    for (const item of cards.values()) {
      // Overlaps (cross-case correlations) are red and multiply fast; keep them off the canvas
      // until the Overlaps filter is chosen. They always remain in the side panel.
      const overlapHidden = item.kind === "OVERLAP" && kind !== "OVERLAP";
      item.element.hidden = hidden.has(item.id) || overlapHidden;
      const kindMatch = !kind || (kind === "NEW" ? item.detail.is_new : kind === item.kind);
      item.element.classList.toggle("dimmed", !kindMatch || !item.search.includes(term));
      if (item.toggle) {
        const open = !collapsed.has(item.id);
        item.toggle.textContent = open ? "[-]" : "[+]";
        item.toggle.setAttribute("aria-expanded", String(open));
        item.toggle.setAttribute("aria-label", open ? "Collapse children" : "Expand children");
        item.count.hidden = open;
        item.footerDetail.hidden = !open;
      }
    }
    for (const edge of flow) {
      const invisible = edge.from.element.hidden || edge.to.element.hidden;
      edge.group.classList.toggle("collapsed-edge", invisible);
    }
    const shown = [...cards.values()].filter(item => !item.element.hidden).length;
    controls.summary.textContent = shown === cards.size
      ? cards.size + " nodes · " + links.length + " connections"
      : shown + " of " + cards.size + " nodes shown";
  }
  function highlight() {
    const active = hover || selected;
    const linked = new Set(active ? connections.get(active.id) : []);
    const neighbors = new Set();
    for (const edge of linked) {
      neighbors.add(edge.from);
      neighbors.add(edge.to);
    }
    for (const item of cards.values()) {
      item.element.classList.toggle("is-focus", item === active);
      item.element.classList.toggle("is-linked", item !== active && neighbors.has(item));
      item.element.classList.toggle("context-dim", Boolean(active) && item !== active && !neighbors.has(item));
    }
    for (const edge of flow) {
      const related = linked.has(edge);
      edge.group.classList.toggle("is-linked", related);
      edge.group.classList.toggle("is-muted", Boolean(active) && !related);
      edge.line.setAttribute("marker-end", related ? "url(#flow-arrow-active)" : "url(#flow-arrow)");
    }
  }
  function note(item) {
    const clean = value => String(value || "").replace(/[\r\n\t]+/g, " ")
      .replace(/[\\<>*_[\]\x60]/g, "\\$&");
    const related = new Set([item.id, item.detail.artifact, item.detail.related, ...descendants(item.id)]);
    const linked = overlaps.filter(alert => related.has(alert.id) ||
      related.has(alert.left_artifact) || related.has(alert.right_artifact));
    const match = item.kind === "OVERLAP" ? item.detail : null;
    const observed = cards.get(item.detail.artifact || item.detail.related ||
      (match?.left_case === state.case_slug ? match?.left_artifact : match?.right_artifact))?.detail;
    const evidence = item.detail.sha256_of_evidence || observed?.sha256_of_evidence ||
      (match?.left_case === state.case_slug ? match?.left_evidence_sha256 : match?.right_evidence_sha256);
    const source = item.detail.source_platform ? item.detail : (observed || item.detail);
    const provenance = [source.source_platform, source.repo_or_url,
      source.file_path, source.commit_sha].filter(Boolean).join(" / ") || caseName(state.case_slug);
    return ["# " + clean(item.title), "",
      "- Indicator: " + clean(item.title),
      "- Confidence: " + clean(item.detail.confidence || item.detail.status || (match ? "confirmed observations" : "unclassified")),
      "- SHA-256: " + (evidence || "See linked evidence"),
      "- Provenance: " + clean(provenance),
      ...linked.map(alert => "- Overlap: " + clean(alert.indicator_value) + " (" +
        clean(alert.left_case) + " / " + clean(alert.right_case) + ") " +
        alert.left_evidence_sha256 + " / " + alert.right_evidence_sha256), ""].join("\n");
  }
  function select(id, reveal = false) {
    const item = cards.get(id);
    if (!item) return;
    let expanded = false;
    for (const parent of [...collapsed]) {
      if (descendants(parent).has(id)) {
        collapsed.delete(parent);
        expanded = true;
      }
    }
    if (expanded) relayout();
    visibility();
    if (selected) selected.element.dataset.selected = "false";
    selected?.button.setAttribute("aria-pressed", "false");
    selected = item;
    item.element.dataset.selected = "true";
    item.button.setAttribute("aria-pressed", "true");
    highlight();
    const copy = node("button", "Copy Obsidian Note");
    copy.type = "button";
    copy.className = "copy-note";
    const notice = node("p");
    notice.setAttribute("role", "status");
    copy.onclick = async () => {
      try {
        await navigator.clipboard.writeText(note(item));
        notice.textContent = "Copied to clipboard.";
      } catch {
        notice.textContent = "Clipboard unavailable.";
      }
    };
    controls.inspector.replaceChildren(node("strong", item.title), node("p", item.kind + " · " + item.meta),
      copy, notice, node("pre", JSON.stringify(item.detail, null, 2)));
    if (reveal) {
      view.x = container.clientWidth / 2 - (item.x + WIDTH / 2) * view.zoom;
      view.y = canvasHeight() / 2 - (item.y + HEIGHT / 2) * view.zoom;
      drawTransform();
    }
  }
  function drawEdge({from, to, line, pill}) {
    const start = from.x + WIDTH;
    const end = to.x;
    const y1 = from.y + HEIGHT / 2;
    const y2 = to.y + HEIGHT / 2;
    const bend = Math.max(44, Math.abs(end - start) * .55);
    line.setAttribute("d", ["M", start, y1, "C", start + bend, y1, end - bend, y2, end, y2].join(" "));
    pill.setAttribute("transform", "translate(" + ((start + end) / 2) + " " + ((y1 + y2) / 2 - 11) + ")");
  }
  function place(item) {
    item.element.style.left = item.x + "px";
    item.element.style.top = item.y + "px";
    for (const edge of connections.get(item.id) || []) drawEdge(edge);
  }
  for (const [from, to, text] of links) {
    if (!cards.has(from) || !cards.has(to)) continue;
    const line = svg("path", {"class": "flow-line", "marker-end": "url(#flow-arrow)"});
    const label = svg("text", {"class": "flow-label"});
    label.textContent = text;
    const width = text.length * 6 + 16;
    const pill = svg("g");
    pill.append(svg("rect", {"class": "flow-label-bg", x: -width / 2, y: -8, width, height: 16, rx: 4}), label);
    const group = svg("g", {"class": "flow-edge"});
    group.append(line, pill);
    edges.append(group);
    const edge = {from: cards.get(from), to: cards.get(to), group, line, pill};
    flow.push(edge);
    if (text === "spawns" || text === "yields" || text === "overlaps_with") {
      if (!children.has(from)) children.set(from, []);
      children.get(from).push(to);
    }
    for (const key of [from, to]) {
      if (!connections.has(key)) connections.set(key, []);
      connections.get(key).push(edge);
    }
  }
  for (const item of cards.values()) {
    const element = node("div");
    element.className = "graph-node";
    element.dataset.nodeId = item.id;
    element.dataset.kind = item.kind;
    element.dataset.selected = "false";
    item.search = [item.kind, item.title, item.meta, JSON.stringify(item.detail)].join(" ").toLowerCase();
    const selectButton = node("button");
    selectButton.type = "button";
    selectButton.className = "node-select";
    selectButton.setAttribute("aria-label", item.kind + " " + item.title);
    selectButton.setAttribute("aria-pressed", "false");
    item.button = selectButton;
    const header = node("span");
    header.className = "node-header";
    const badge = node("span", item.kind);
    badge.className = "node-kind";
    header.append(badge);
    if (item.detail.is_new) {
      const fresh = node("span", "NEW");
      fresh.className = "node-new";
      header.append(fresh);
    }
    const body = node("span");
    body.className = "node-body";
    const title = node("strong", item.title);
    title.className = "node-title";
    const secondary = node("span", item.meta);
    secondary.className = "node-secondary";
    body.append(title, secondary);
    const footer = node("span");
    footer.className = "node-footer";
    item.footerDetail = node("span", item.digest ? "sha256:" + item.digest.slice(0, 8) + "…" : "No evidence digest");
    item.footerDetail.className = "node-digest";
    if (item.digest) item.footerDetail.title = item.digest;
    footer.append(item.footerDetail);
    selectButton.append(header, body, footer);
    selectButton.onclick = event => { if (!event.detail) select(item.id, true); };
    element.append(selectButton);
    for (const side of ["input", "output"]) {
      const port = node("span");
      port.className = "node-port node-port-" + side;
      port.setAttribute("aria-hidden", "true");
      element.append(port);
    }
    if (["SEED", "INTENT"].includes(item.kind) && children.has(item.id)) {
      item.toggle = node("button");
      item.toggle.type = "button";
      item.toggle.className = "node-toggle";
      item.toggle.onclick = () => {
        if (collapsed.has(item.id)) collapsed.delete(item.id);
        else collapsed.add(item.id);
        // Re-flow around the toggled box so it stays put on screen.
        const anchor = {x: item.x, y: item.y};
        relayout();
        view.x += (anchor.x - item.x) * view.zoom;
        view.y += (anchor.y - item.y) * view.zoom;
        drawTransform();
        visibility();
      };
      const leafCount = [...descendants(item.id)].filter(id => !children.has(id)).length;
      item.count = node("span", "+" + leafCount + " hidden");
      item.count.className = "node-count";
      footer.append(item.count);
      element.append(item.toggle);
    }
    item.element = element;
    world.append(element);
    place(item);
  }
  function boxAt(target) {
    return target instanceof Element ? cards.get(target.closest(".graph-node")?.dataset.nodeId) : undefined;
  }
  function hoverCard(card) {
    if (hover === card) return;
    hover = card;
    highlight();
  }
  container.onpointerover = event => { if (!activity) hoverCard(boxAt(event.target)); };
  container.onpointerout = event => { if (!activity) hoverCard(boxAt(event.relatedTarget)); };
  container.onpointerdown = event => {
    if (event.button !== 0 || activity || event.target.closest(".node-toggle")) return;
    const card = boxAt(event.target);
    activity = {card, downX: event.clientX, downY: event.clientY, left: card?.x ?? view.x,
      top: card?.y ?? view.y, dx: 0, dy: 0, moved: false, pointer: event.pointerId};
    container.setPointerCapture(event.pointerId);
  };
  function paintDrag() {
    frame = 0;
    if (!activity?.moved) return;
    const {card, left, top, dx, dy} = activity;
    if (card) {
      card.x = clamp(left + dx / view.zoom, -100000, 100000);
      card.y = clamp(top + dy / view.zoom, -100000, 100000);
      card.element.style.translate = (card.x - left) + "px " + (card.y - top) + "px";
      for (const edge of connections.get(card.id) || []) drawEdge(edge);
    } else {
      view.x = left + dx;
      view.y = top + dy;
      drawTransform();
    }
  }
  container.onpointermove = event => {
    if (!activity || activity.pointer !== event.pointerId) return;
    const dx = event.clientX - activity.downX;
    const dy = event.clientY - activity.downY;
    if (!activity.moved && Math.hypot(dx, dy) < 4) return;
    if (!activity.moved) activity.card?.element.classList.add("dragging");
    activity.moved = true;
    activity.dx = dx;
    activity.dy = dy;
    if (!frame) frame = requestAnimationFrame(paintDrag);
  };
  function finish(event) {
    if (!activity || activity.pointer !== event.pointerId) return;
    const {card, moved, left, top} = activity;
    const completed = event.type === "pointerup";
    if (frame) cancelAnimationFrame(frame);
    frame = 0;
    if (moved && completed) {
      activity.dx = event.clientX - activity.downX;
      activity.dy = event.clientY - activity.downY;
      paintDrag();
    }
    activity = null;
    if (container.hasPointerCapture(event.pointerId)) container.releasePointerCapture(event.pointerId);
    if (!card) return;
    card.element.classList.remove("dragging");
    card.element.style.translate = "";
    if (moved) {
      if (!completed) Object.assign(card, {x: left, y: top});
      place(card);
      if (completed) {
        card.pinned = true;
        save({positions: {[card.id]: {x: card.x, y: card.y}}, reset: false});
      }
    } else if (completed) select(card.id);
  }
  container.onpointerup = finish;
  container.onpointercancel = finish;
  container.onlostpointercapture = finish;
  function zoomAt(factor, x = container.clientWidth / 2, y = canvasHeight() / 2) {
    if (!cards.size || activity) return;
    const previous = view.zoom;
    view.zoom = clamp(previous * factor, minimumZoom, 2);
    view.x = x - (x - view.x) * view.zoom / previous;
    view.y = y - (y - view.y) * view.zoom / previous;
    drawTransform();
  }
  container.onwheel = event => {
    if (!cards.size) return;
    event.preventDefault();
    const rect = container.getBoundingClientRect();
    zoomAt(Math.exp(-event.deltaY * .0018), event.clientX - rect.left, event.clientY - rect.top);
  };
  controls.search.oninput = visibility;
  for (const button of buttons) {
    button.onclick = () => {
      kind = button.dataset.filter;
      for (const other of buttons) other.setAttribute("aria-pressed", String(other === button));
      visibility();
    };
  }
  controls.zoomIn.onclick = () => zoomAt(1.2);
  controls.zoomOut.onclick = () => zoomAt(1 / 1.2);
  function expand(open) {
    controls.workspace.classList.toggle("is-expanded", open);
    controls.fullscreen.setAttribute("aria-pressed", String(open));
    controls.fullscreen.textContent = open ? "Exit Full Screen" : "Full Screen";
    fit();
  }
  controls.fullscreen.onclick = () => expand(!controls.workspace.classList.contains("is-expanded"));
  controls.workspace.onkeydown = event => {
    if (event.key === "Escape" && controls.workspace.classList.contains("is-expanded")) {
      expand(false);
      controls.fullscreen.focus();
    }
  };
  controls.fit.onclick = fit;
  controls.reset.onclick = () => {
    for (const item of cards.values()) item.pinned = false;
    relayout();
    fit();
    save({positions: {}, reset: true});
  };
  // Tree layout: each root's branch occupies its own rows (seed -> pivot -> evidence -> exposure), and the
  // branches wrap into columns so the canvas stays close to the screen's shape instead of one tall strip.
  function layout() {
    const positions = new Map();
    const placed = new Set();
    const parents = new Set([...children.values()].flat());
    const size = id => descendants(id).size;
    const roots = [...cards.keys()].filter(id => !parents.has(id))
      .sort((a, b) => (cards.get(b).kind === "SEED") - (cards.get(a).kind === "SEED") || size(b) - size(a));
    const blocks = [];
    let deepest = 0;
    for (const root of roots) {
      const local = [];
      let rows = 0;
      let depthMax = 0;
      const visit = (id, depth) => {
        if (placed.has(id)) return;
        placed.add(id);
        deepest = Math.max(deepest, depth);
        depthMax = Math.max(depthMax, depth);
        const next = collapsed.has(id) ? [] : (children.get(id) || []).filter(child => !placed.has(child));
        local.push([id, depth, rows]);
        if (!next.length) rows += 1;
        for (const child of next) visit(child, depth + 1);
      };
      visit(root, 0);
      blocks.push({local, rows, depth: depthMax});
    }
    const width = (deepest + 1) * COLUMN + 120;
    const total = blocks.reduce((sum, block) => sum + block.rows + 1, 0);
    const columns = clamp(Math.round(Math.sqrt(total * ROW * 1.6 / width)), 1, 8);
    const target = total / columns;
    // Assign branches to columns, then size each column to its deepest branch.
    const assigned = [[]];
    let cursor = 0;
    for (const block of blocks) {
      if (cursor > 0 && cursor + block.rows > target * 1.15 && assigned.length < columns) {
        assigned.push([]);
        cursor = 0;
      }
      assigned.at(-1).push(block);
      cursor += block.rows + 1;
    }
    let left = GRID_SIZE;
    for (const group of assigned) {
      let top = 0;
      for (const block of group) {
        for (const [id, depth, row] of block.local) {
          positions.set(id, {x: left + depth * COLUMN, y: GRID_SIZE + (top + row) * ROW});
        }
        top += block.rows + 1;
      }
      left += (Math.max(...group.map(block => block.depth)) + 1) * COLUMN + 120;
    }
    // Folded descendants wait at their ancestor's position until the branch opens.
    for (const id of collapsed) {
      for (const child of descendants(id)) if (!positions.has(child)) positions.set(child, positions.get(id));
    }
    return positions;
  }
  function relayout() {
    const positions = layout();
    for (const item of cards.values()) {
      const position = positions.get(item.id);
      if (position && !item.pinned) Object.assign(item, position);
      place(item);
    }
  }
  if (cards.size > FOLD_ABOVE) {
    const seeds = [...cards.values()].filter(item => item.kind === "SEED" && children.has(item.id));
    const biggest = seeds.reduce((best, item) => !best || descendants(item.id).size > descendants(best.id).size ? item : best, null);
    for (const seed of seeds) {
      const findings = [...descendants(seed.id)].some(id => ["EXPOSURE", "OVERLAP"].includes(cards.get(id).kind));
      if (seed !== biggest && !findings) collapsed.add(seed.id);
    }
    // Fold big source branches (a single ct/subfinder run can yield hundreds of hosts) so the graph
    // opens readable instead of as a wall of nodes. A branch that reached an exposure stays open.
    for (const item of cards.values()) {
      if (item.kind !== "INTENT" || !children.has(item.id) || collapsed.has(item.id)) continue;
      const kids = descendants(item.id);
      if (kids.size >= FOLD_BRANCH && ![...kids].some(id => cards.get(id).kind === "EXPOSURE")) {
        collapsed.add(item.id);
      }
    }
  }
  relayout();
  visibility();
  if (cards.size) fit();
  else drawTransform();
  return {select};
}
