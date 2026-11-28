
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
    const title = item.masked_preview || facts.host || facts.ip || facts.url_reference ||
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
  const drawTransform = () => {
    world.style.transform = "translate(" + view.x + "px," + view.y + "px) scale(" + view.zoom + ")";
    controls.zoom.textContent = Math.round(view.zoom * 100) + "%";
  };
  const clamp = (value, min, max) => Math.min(max, Math.max(min, value));
  function fit() {
    if (!cards.size) return;
    let left = Infinity, top = Infinity, right = -Infinity, bottom = -Infinity;
    for (const item of cards.values()) {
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
  function select(id, reveal = false) {
    const item = cards.get(id);
    if (!item) return;
    selected?.element.setAttribute("aria-pressed", "false");
    selected = item;
    item.element.setAttribute("aria-pressed", "true");
    controls.inspector.replaceChildren(node("strong", item.title), node("p", item.kind + " · " + item.meta),
      node("pre", JSON.stringify(item.detail, null, 2)));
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
    for (const key of [from, to]) {
      if (!connections.has(key)) connections.set(key, []);
      connections.get(key).push(edge);
    }
  }
  for (const item of cards.values()) {
    const element = node("button");
    element.type = "button";
    element.className = "graph-node";
    element.dataset.nodeId = item.id;
    element.dataset.kind = item.kind;
    element.setAttribute("aria-pressed", "false");
    for (const [className, value] of [["node-kind", item.kind], ["node-title", item.title], ["node-meta", item.meta]]) {
      const field = node(className === "node-title" ? "strong" : "span", value);
      field.className = className;
      element.append(field);
    }
    element.onclick = event => { if (!event.detail) select(item.id, true); };
    item.element = element;
    world.append(element);
    place(item);
  }
  container.onpointerdown = event => {
    if (event.button !== 0 || activity) return;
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
  controls.fit.onclick = fit;
  controls.reset.onclick = () => {
    for (const item of cards.values()) {
      Object.assign(item, item.auto);
      place(item);
    }
    fit();
    save({positions: {}, reset: true});
  };
  fit();
  return {select};
}
