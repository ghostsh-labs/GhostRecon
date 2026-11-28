
const NS = "http://www.w3.org/2000/svg";
const WIDTH = 218;
const HEIGHT = 88;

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
  const lanes = [0, 0, 0, 0];
  function add(id, kind, title, meta, detail, lane) {
    const position = {x: 28 + 310 * lane, y: 28 + 110 * lanes[lane]++};
    cards.set(id, {id, kind, title, meta, detail, auto: position, ...position, ...state.layout?.[id]});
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
    const mark = item.sha256_of_evidence ? "SHA-256 " + item.sha256_of_evidence.slice(0, 12) : "Analyst inference";
    add(id, item.confidence.toUpperCase(), title, mark, item, 2);
    links.push([item.pivot, id, "yields"]);
    if (item.related) links.push([item.related, id, "resolves_to"]);
  }
  for (const [id, item] of Object.entries(state.findings)) {
    add(id, "EXPOSURE", item.category.replaceAll("_", " "), item.status, item, 3);
    links.push([item.artifact, id, "yields"]);
  }
  for (const item of overlaps) {
    const left = item.left_case === state.case_slug;
    const other = left ? item.right_case : item.left_case;
    add(item.id, "OVERLAP", item.indicator_value, caseName(other), item, 3);
    links.push([left ? item.left_artifact : item.right_artifact, item.id, "overlaps_with"]);
  }
  return {cards, links};
}

export function renderGraph(container, state, overlaps, caseName, save, controls) {
  const {cards, links} = graphData(state, overlaps, caseName);
  const world = node("div");
  world.className = "graph-world";
  const edges = svg("svg", {"class": "graph-edges", "aria-hidden": "true", width: 1, height: 1});
  const defs = svg("defs");
  const arrow = svg("marker", {id: "flow-arrow", markerWidth: 8, markerHeight: 8, refX: 7, refY: 4, orient: "auto"});
  arrow.append(svg("path", {d: "M0 0 L8 4 L0 8 z", "class": "flow-arrow"}));
  defs.append(arrow);
  edges.append(defs);
  world.append(edges);
  container.replaceChildren(world);
  controls.summary.textContent = cards.size + " nodes · " + links.length + " connections";
  controls.inspector.replaceChildren(node("p", "Select a box to inspect its evidence."));
  controls.fit.disabled = !cards.size;
  controls.reset.disabled = !cards.size;
  if (!cards.size) {
    const empty = node("p", "Run a pivot or import evidence to start the graph.");
    empty.className = "graph-empty";
    container.append(empty);
  }

  let selected;
  let view = {x: 0, y: 0, zoom: 1};
  let activity;
  const connections = new Map();
  const children = new Map();
  const collapsed = new Set();
  const flow = [];
  const drawTransform = () => {
    world.style.transform = "translate(" + view.x + "px," + view.y + "px) scale(" + view.zoom + ")";
    controls.zoom.textContent = Math.round(view.zoom * 100) + "%";
  };
  const clamp = (value, min, max) => Math.min(max, Math.max(min, value));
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
    view.zoom = clamp(Math.min((container.clientWidth - 48) / (right - left),
      (container.clientHeight - 48) / (bottom - top)), 0.15, 1);
    view.x = (container.clientWidth - (left + right) * view.zoom) / 2;
    view.y = (container.clientHeight - (top + bottom) * view.zoom) / 2;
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
    const kind = controls.kind.value;
    const hidden = new Set();
    for (const id of collapsed) for (const child of descendants(id)) hidden.add(child);
    for (const item of cards.values()) {
      item.element.hidden = hidden.has(item.id);
      const kindMatch = !kind || (kind === "NEW" ? item.detail.is_new : kind === item.kind);
      item.element.classList.toggle("dimmed", !kindMatch || !item.search.includes(term));
      if (item.toggle) {
        const open = !collapsed.has(item.id);
        item.toggle.textContent = open ? "[-]" : "[+]";
        item.toggle.setAttribute("aria-expanded", String(open));
        item.toggle.setAttribute("aria-label", open ? "Collapse children" : "Expand children");
        item.count.hidden = open;
      }
    }
    for (const edge of flow) {
      const invisible = hidden.has(edge.from.id) || hidden.has(edge.to.id);
      edge.line.classList.toggle("collapsed-edge", invisible);
      edge.label.classList.toggle("collapsed-edge", invisible);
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
    for (const parent of collapsed) {
      if (descendants(parent).has(id)) collapsed.delete(parent);
    }
    visibility();
    if (selected) selected.element.dataset.selected = "false";
    selected?.button.setAttribute("aria-pressed", "false");
    selected = item;
    item.element.dataset.selected = "true";
    item.button.setAttribute("aria-pressed", "true");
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
      view.y = container.clientHeight / 2 - (item.y + HEIGHT / 2) * view.zoom;
      drawTransform();
    }
  }
  function drawEdge({from, to, line, label}) {
    const sameLane = Math.abs(from.x - to.x) < WIDTH;
    const forward = from.x <= to.x;
    const x1 = from.x + (sameLane || forward ? WIDTH : 0);
    const y1 = from.y + HEIGHT / 2;
    const x2 = to.x + (sameLane || !forward ? WIDTH : 0);
    const y2 = to.y + HEIGHT / 2;
    const bend = Math.max(32, Math.abs(x2 - x1) * .47) * (forward ? 1 : -1);
    const outside = Math.max(x1, x2) + 104;
    const control1 = sameLane ? outside : x1 + bend;
    const control2 = sameLane ? outside : x2 - bend;
    line.setAttribute("d", ["M", x1, y1, "C", control1, y1, control2, y2, x2, y2].join(" "));
    label.setAttribute("x", sameLane ? outside : (x1 + x2) / 2);
    label.setAttribute("y", (y1 + y2) / 2 - 8);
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
    edges.append(line, label);
    const edge = {from: cards.get(from), to: cards.get(to), line, label};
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
    item.search = (item.title + " " + item.meta + " " + JSON.stringify(item.detail)).toLowerCase();
    const selectButton = node("button");
    selectButton.type = "button";
    selectButton.className = "node-select";
    selectButton.setAttribute("aria-label", item.kind + " " + item.title);
    selectButton.setAttribute("aria-pressed", "false");
    item.button = selectButton;
    for (const [className, value] of [["node-kind", item.kind], ["node-title", item.title], ["node-meta", item.meta]]) {
      const field = node(className === "node-title" ? "strong" : "span", value);
      field.className = className;
      selectButton.append(field);
    }
    selectButton.onclick = event => { if (!event.detail) select(item.id, true); };
    element.append(selectButton);
    if (item.detail.is_new) {
      const badge = node("span", "NEW");
      badge.className = "node-new";
      element.append(badge);
    }
    if (["SEED", "INTENT"].includes(item.kind) && children.has(item.id)) {
      item.toggle = node("button");
      item.toggle.type = "button";
      item.toggle.className = "node-toggle";
      item.toggle.onclick = () => {
        if (collapsed.has(item.id)) collapsed.delete(item.id);
        else collapsed.add(item.id);
        visibility();
      };
      const leafCount = [...descendants(item.id)].filter(id => !children.has(id)).length;
      item.count = node("span", "+" + leafCount + " children");
      item.count.className = "node-count";
      element.append(item.toggle, item.count);
    }
    item.element = element;
    world.append(element);
    place(item);
  }
  container.onpointerdown = event => {
    if (event.button !== 0 || activity || event.target.closest(".node-toggle")) return;
    const card = cards.get(event.target.closest(".graph-node")?.dataset.nodeId);
    activity = {card, downX: event.clientX, downY: event.clientY, left: card?.x ?? view.x,
      top: card?.y ?? view.y, moved: false, pointer: event.pointerId};
    container.setPointerCapture(event.pointerId);
  };
  container.onpointermove = event => {
    if (!activity || activity.pointer !== event.pointerId) return;
    const dx = event.clientX - activity.downX;
    const dy = event.clientY - activity.downY;
    if (!activity.moved && Math.hypot(dx, dy) < 4) return;
    activity.moved = true;
    const item = activity.card;
    if (item) {
      item.element.classList.add("dragging");
      item.x = clamp(activity.left + dx / view.zoom, -100000, 100000);
      item.y = clamp(activity.top + dy / view.zoom, -100000, 100000);
      place(item);
    } else {
      view.x = activity.left + dx;
      view.y = activity.top + dy;
      drawTransform();
    }
  };
  function finish(event) {
    if (!activity || activity.pointer !== event.pointerId) return;
    const {card, moved} = activity;
    activity = null;
    if (container.hasPointerCapture(event.pointerId)) container.releasePointerCapture(event.pointerId);
    if (!card) return;
    card.element.classList.remove("dragging");
    if (moved) save({positions: {[card.id]: {x: card.x, y: card.y}}, reset: false});
    else if (event.type === "pointerup") select(card.id);
  }
  container.onpointerup = finish;
  container.onpointercancel = finish;
  container.onwheel = event => {
    if (!cards.size) return;
    event.preventDefault();
    const rect = container.getBoundingClientRect();
    const x = event.clientX - rect.left, y = event.clientY - rect.top;
    const previous = view.zoom;
    view.zoom = clamp(previous * Math.exp(-event.deltaY * .0018), .15, 2);
    view.x = x - (x - view.x) * view.zoom / previous;
    view.y = y - (y - view.y) * view.zoom / previous;
    drawTransform();
  };
  controls.search.oninput = visibility;
  controls.kind.onchange = visibility;
  controls.fit.onclick = fit;
  controls.reset.onclick = () => {
    for (const item of cards.values()) {
      Object.assign(item, item.auto);
      place(item);
    }
    fit();
    save({positions: {}, reset: true});
  };
  visibility();
  fit();
  return {select};
}
