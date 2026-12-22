
const NS = "http://www.w3.org/2000/svg";
const WIDTH = 232;
const HEIGHT = 88; // keep in step with .graph-node in dashboard.css
const GRID_SIZE = 22;
const COLUMN = 268; // horizontal step between tree depths
const ROW = 102; // vertical step between rows inside one block
const BLOCK_GAP = 14; // extra space between asset blocks stacked in one column
const COLUMN_GAP = 64; // extra space between wrapped columns
const FOLD_ABOVE = 40; // larger graphs open as an asset map with every asset's evidence folded
const FOLD_BRANCH = 12; // inside an opened asset, a source branch this large starts folded
const READABLE = .68; // an automatic view never opens smaller than this; Fit can go further
const OPEN_ZOOM = .85; // zoom for the automatic view when the whole map would be unreadable
const FAR = .5; // below this zoom, boxes switch to a large-title overview style
const MIN_ZOOM = .05;
const TIERS = ["critical", "high", "medium", "low", "lead", "info"];
const RISKS = ["critical", "high", "medium", "low"]; // the tiers that colour an asset
const CHIPS = {critical: "critical", high: "high", medium: "med", low: "low", lead: "to check"};
const levelName = level => level === "lead" ? "unconfirmed lead" : level;
const ASSET_LABEL = {domain: "DOMAIN", ip: "IP", organization: "ORG", github_org: "ORG", github_user: "USER",
  repository: "REPO", asn: "ASN", email: "EMAIL", ioc: "IOC", case: "CASE", artifact_file: "FILE"};
const FOLDING = new Set(["spawns", "yields", "overlaps_with"]); // links that fold away with their parent
const memory = new Map(); // per case: view, explicit folds and selection survive the refreshes a sweep triggers
let lastCase;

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

function push(map, key, value) {
  if (!map.has(key)) map.set(key, []);
  map.get(key).push(value);
}

const factsOf = item => item?.facts && typeof item.facts === "object" && !Array.isArray(item.facts) ? item.facts : {};
const plural = (count, word) => count + " " + word + (count === 1 ? "" : "s");
const strings = value => Array.isArray(value) ? value.filter(item => typeof item === "string") : [];

// The asset a seed describes: a URL belongs to its host, everything else is its own value.
function assetKey(seed) {
  if (seed.kind === "url") {
    try {
      const host = new URL(seed.value).hostname.replace(/^\[|\]$/g, "").toLowerCase();
      if (host) return [/^[\d.]+$/.test(host) || host.includes(":") ? "ip" : "domain", host];
    } catch {
      // Not a parseable URL: keep it as its own asset.
    }
  }
  return [seed.kind, seed.value];
}

function addressesIn(facts) {
  const found = [];
  if (typeof facts.address === "string") found.push(facts.address);
  if (typeof facts.ip === "string") found.push(facts.ip);
  if (["A", "AAAA"].includes(facts.record_type)) found.push(...strings(facts.answers));
  found.push(...strings(facts.a), ...strings(facts.aaaa));
  for (const row of Array.isArray(facts.observations) ? facts.observations : []) {
    if (typeof row?.address === "string") found.push(row.address);
  }
  return found;
}

// How much a finding matters on the map. Only evidence colours an asset: normal server behaviour (session cookies)
// and unchecked page references are informational, and an analyst hypothesis on an inferred record that nothing
// has confirmed yet is a lead to check, as is anything the reviewer turned down. A reviewed exposure takes the
// severity worked out from its impact and preconditions; otherwise the category decides, so a leaked private
// credential or DNS-confirmed dangling record is high.
export function findingTier(finding, artifact) {
  if (["false_positive", "remediated"].includes(finding.status)) return "";
  if (artifact?.relationship === "published_endpoint_reference" || artifact?.secret_type === "session_cookie") {
    return "info";
  }
  const confirmed = finding.status === "confirmed_exposure";
  if (!confirmed && (finding.review || artifact?.confidence !== "confirmed")) return "lead";
  if (confirmed && RISKS.includes(finding.severity)) return finding.severity;
  const facts = factsOf(artifact);
  switch (finding.category) {
    case "dangling_dns":
      return "high";
    case "exposed_storage":
      if (facts.verified_open === true || facts.access === "open") {
        return RISKS.includes(facts.severity) ? facts.severity : "high";
      }
      return "high";
    case "leaked_credential":
      if (artifact?.secret_type === "jwks_private_key") return "critical";
      if (artifact?.classification === "public_client_key" || artifact?.secret_type === "credential_assignment") return "low";
      if (artifact?.severity === "critical") return "critical";
      return "high";
    case "exposed_service": {
      const rel = artifact?.relationship;
      if (rel === "jwks_private_key" || facts.jwks_private_key) return "critical";
      if (["unclaimed_scoped_package", "unclaimed_package", "unclaimed_pypi_package", "ci_cd_risk"].includes(rel)
        || facts.ci_cd_risk || facts.unclaimed_package) {
        return TIERS.includes(facts.severity) ? facts.severity : "high";
      }
      return TIERS.includes(facts.severity) ? facts.severity : "medium";
    }
    case "vulnerable_software": {
      const kev = facts.kev;
      const kevTotal = facts.kev_total;
      if ((Array.isArray(kev) && kev.length > 0) || (Number.isInteger(kevTotal) && kevTotal > 0)) {
        return "high";
      }
      const crit = facts.critical;
      const critTotal = facts.critical_total;
      if ((Array.isArray(crit) && crit.length > 0) || (Number.isInteger(critTotal) && critTotal > 0)) {
        return ["high", "medium"].includes(facts.severity) ? facts.severity : "medium";
      }
      return TIERS.includes(facts.severity) ? facts.severity : "low";
    }
    case "shadow_it":
      return "medium";
    default:
      return "low";
  }
}

function graphData(state, overlaps, caseName) {
  const planner = state.planner;
  const cards = new Map();
  const links = [];
  function add(id, kind, title, meta, detail, digest) {
    const saved = state.layout?.[id];
    const card = {id, kind, title: String(title ?? ""), meta, detail, digest, x: GRID_SIZE, y: GRID_SIZE,
      pinned: Boolean(saved), ...saved};
    cards.set(id, card);
    return card;
  }

  // Assets: one box per domain, IP, organization... An IP seed joins the one domain that resolved to it; a shared
  // address (a CDN edge serving many hosts) keeps its own box.
  const groups = new Map();
  const group = (kind, value) => {
    const name = kind + " " + value;
    if (!groups.has(name)) groups.set(name, {kind, value, seeds: []});
    return groups.get(name);
  };
  const deferred = [];
  for (const [id, seed] of Object.entries(planner.seeds)) {
    const [kind, value] = assetKey(seed);
    if (kind === "ip") deferred.push([id, seed, value]);
    else group(kind, value).seeds.push([id, seed]);
  }
  const seedOfPivot = new Map(Object.entries(planner.pivots).map(([id, pivot]) => [id, pivot.seed]));
  const seedAddresses = new Map();
  for (const artifact of Object.values(planner.artifacts)) {
    const seedId = seedOfPivot.get(artifact.pivot);
    if (seedId) for (const value of addressesIn(factsOf(artifact))) push(seedAddresses, seedId, value);
  }
  const owners = new Map();
  for (const entry of groups.values()) {
    if (entry.kind !== "domain") continue;
    for (const [id] of entry.seeds) {
      for (const value of seedAddresses.get(id) || []) {
        if (!owners.has(value)) owners.set(value, new Set());
        owners.get(value).add(entry);
      }
    }
  }
  for (const [id, seed, value] of deferred) {
    const owner = owners.get(value);
    (owner?.size === 1 ? [...owner][0] : group("ip", value)).seeds.push([id, seed]);
  }
  const hostOf = new Map();
  for (const entry of groups.values()) {
    // Saved positions are keyed by 64-hex ids, so the box reuses the id of its own domain/IP seed.
    const native = entry.seeds.filter(([, seed]) => seed.kind === entry.kind).map(([id]) => id).sort();
    const id = native[0] || entry.seeds.map(([seedId]) => seedId).sort()[0];
    const card = add(id, "HOST", entry.value, "", {asset_kind: entry.kind, value: entry.value,
      seeds: entry.seeds.map(([seedId, seed]) => ({id: seedId, ...seed}))}, "");
    card.asset = ASSET_LABEL[entry.kind] || entry.kind.toUpperCase();
    for (const [seedId] of entry.seeds) hostOf.set(seedId, id);
  }

  // Evidence lineage: asset -> pivot -> artifact -> exposure / overlap.
  for (const [id, item] of Object.entries(planner.pivots)) {
    const intent = planner.intent_updates?.[id] || item.intent;
    add(id, "INTENT", intent, item.source + " · " + item.mode.toUpperCase(), {...item, intent});
    if (hostOf.has(item.seed)) links.push([hostOf.get(item.seed), id, "spawns"]);
  }
  for (const [id, item] of Object.entries(planner.artifacts)) {
    const facts = item.facts || {};
    const title = item.masked_preview || facts.tenant_id || facts.indicators?.[0]?.value ||
      (facts.favicon_mmh3 !== undefined ? "Favicon " + facts.favicon_mmh3 : "") || facts.path || facts.script_path ||
      facts.metadata_path && facts.host && facts.metadata_path !== "/" && facts.host + facts.metadata_path ||
      facts.host || facts.ip || facts.url || facts.url_reference || facts.hostnames?.[0] ||
      (Array.isArray(facts) && typeof facts[0] === "string" ? facts[0] : "") ||
      item.relationship || item.source_platform || "Analyst correlation";
    const detail = [item.source_platform || planner.pivots[item.pivot]?.source,
      facts.asn, Number.isInteger(facts.http_status) ? "HTTP " + facts.http_status : "",
      Array.isArray(facts.ports) && facts.ports.length ? facts.ports.length + " ports" : ""].filter(Boolean);
    add(id, item.confidence.toUpperCase(), title, detail.join(" · ") || "Analyst inference", item,
      item.sha256_of_evidence);
    links.push([item.pivot, id, "yields"]);
    if (item.related) links.push([item.related, id, "resolves_to"]);
  }
  for (const [id, item] of Object.entries(state.findings)) {
    const artifact = planner.artifacts[item.artifact];
    const card = add(id, "EXPOSURE", item.category.replaceAll("_", " "), item.status.replaceAll("_", " "), item,
      artifact?.sha256_of_evidence);
    card.level = findingTier(item, artifact);
    links.push([item.artifact, id, "yields"]);
  }
  for (const item of overlaps) {
    const left = item.left_case === state.case_slug;
    const other = left ? item.right_case : item.left_case;
    add(item.id, "OVERLAP", item.indicator_value, caseName(other), item,
      left ? item.left_evidence_sha256 : item.right_evidence_sha256);
    links.push([left ? item.left_artifact : item.right_artifact, item.id, "overlaps_with"]);
  }

  // Domain structure. Direct subdomains of a top-level domain lay out as their own blocks (a wrapped map instead
  // of one tall column); deeper names nest under the host they belong to.
  const hosts = [...cards.values()].filter(card => card.kind === "HOST");
  const domains = new Map(hosts.filter(card => card.detail.asset_kind === "domain").map(card => [card.title, card]));
  const ancestor = name => {
    const labels = name.split(".");
    for (let index = 1; index < labels.length - 1; index++) {
      const found = domains.get(labels.slice(index).join("."));
      if (found) return found;
    }
    return null;
  };
  for (const card of domains.values()) {
    const parent = ancestor(card.title);
    card.topLevel = !parent;
    if (parent && ancestor(parent.title)) links.push([parent.id, card.id, "contains"]);
  }

  // What each asset box says about its evidence without opening it.
  const pivotsOf = new Map();
  for (const [id, pivot] of Object.entries(planner.pivots)) if (hostOf.has(pivot.seed)) push(pivotsOf, hostOf.get(pivot.seed), [id, pivot]);
  const artifactsOf = new Map();
  for (const [id, artifact] of Object.entries(planner.artifacts)) push(artifactsOf, artifact.pivot, [id, artifact]);
  const findingsOf = new Map();
  for (const [id, finding] of Object.entries(state.findings)) push(findingsOf, finding.artifact, [id, finding]);
  for (const card of hosts) {
    const addresses = new Set(), tech = new Set(), found = [];
    const counts = Object.fromEntries(TIERS.map(level => [level, 0]));
    let status = null, rank = 9, title = "", ports = 0, evidence = 0, records = 0, fresh = false;
    const sources = pivotsOf.get(card.id) || [];
    for (const [pivotId, pivot] of sources) {
      for (const [artifactId, artifact] of artifactsOf.get(pivotId) || []) {
        evidence += 1;
        fresh ||= Boolean(artifact.is_new);
        if (Array.isArray(artifact.facts)) records += artifact.facts.length;
        const facts = factsOf(artifact);
        for (const value of addressesIn(facts)) addresses.add(value);
        // HTTP status: the probe's root page wins, then the HEAD fingerprint, then an httpx observation.
        const consider = (level, value) => {
          if (Number.isInteger(value) && level < rank) [rank, status] = [level, value];
        };
        if (facts.metadata_path === "/") consider(0, facts.http_status);
        if (pivot.source === "headers") consider(1, facts.http_status);
        for (const row of Array.isArray(facts.observations) ? facts.observations : []) {
          consider(2, row?.http_status);
          for (const value of strings(row?.technologies)) tech.add(value);
        }
        for (const value of strings(facts.technologies)) tech.add(value);
        if (facts.metadata_path === "/" && typeof facts.title === "string" && facts.title) title = facts.title;
        if (Array.isArray(facts.ports)) ports = Math.max(ports, facts.ports.length);
        for (const [findingId, finding] of findingsOf.get(artifactId) || []) {
          fresh ||= Boolean(finding.is_new);
          const level = findingTier(finding, artifact);
          if (!level) continue;
          counts[level] += 1;
          found.push({id: findingId, level, category: finding.category, status: finding.status});
        }
      }
    }
    found.sort((left, right) => TIERS.indexOf(left.level) - TIERS.indexOf(right.level));
    const list = [...addresses];
    // httpx and the probe spell some names differently ("cloudflare" / "Cloudflare"): keep one of each.
    const technologies = [...new Map([...tech].map(value => [value.toLowerCase(), value])).values()].slice(0, 6);
    card.counts = counts;
    card.severity = RISKS.find(level => counts[level]) || "";
    card.meta = [list.length ? list[0] + (list.length > 1 ? " +" + (list.length - 1) : "") : "",
      status !== null ? "HTTP " + status : "", technologies.slice(0, 2).join(", "), ports ? plural(ports, "port") : "",
      !list.length && status === null && records ? records + (records === 1 ? " list entry" : " list entries") : ""]
      .filter(Boolean).join(" · ") ||
      (evidence ? plural(evidence, "evidence record") : "No evidence yet");
    Object.assign(card.detail, {addresses: list, http_status: status, technologies, title, ports, evidence,
      sources: sources.length, findings: found, is_new: fresh});
  }
  return {cards, links, hostOf};
}

// One summary per asset box, exactly as the map computes it, for the findings panel.
export function assetSummaries(state) {
  return [...graphData(state, [], name => name).cards.values()].filter(card => card.kind === "HOST")
    .map(card => ({...card.detail, id: card.id, name: card.title, asset: card.asset, severity: card.severity,
      counts: card.counts, root: Boolean(card.topLevel)}));
}

export function renderGraph(container, state, overlaps, caseName, save, controls) {
  const {cards, links, hostOf} = graphData(state, overlaps, caseName);
  const key = state.case_slug || "legacy";
  const past = memory.get(key);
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
  // A refresh keeps whatever the inspector shows (a selection, a transcript); a new case starts clean.
  if (lastCase !== key) controls.inspector.replaceChildren(node("p", "Select a box to inspect its evidence."));
  lastCase = key;
  for (const control of [controls.fit, controls.reset, controls.zoomIn, controls.zoomOut]) control.disabled = !cards.size;
  if (!cards.size) {
    const empty = node("p", "Run a pivot or import evidence to start the graph.");
    empty.className = "graph-empty";
    container.append(empty);
  }

  let touched = Boolean(past?.touched); // once the operator pans, zooms, folds or selects, refreshes keep the view
  const view = touched ? {...past.view} : {x: 0, y: 0, zoom: 1};
  const toggled = new Map(past?.toggled || []); // explicit open/closed state per asset or source box
  let selected = past?.selected ? cards.get(past.selected) : undefined;
  let chainFocus = new Set();
  let activity;
  let hover;
  let frame = 0;
  let shown = new Set();
  const buttons = [...controls.filters.querySelectorAll("button[data-filter]")];
  let kind = buttons.find(button => button.getAttribute("aria-pressed") === "true")?.dataset.filter || "";
  const flow = [];
  const connections = new Map();
  const folding = new Map(); // parent -> children that fold away with it
  const structure = new Map(); // host -> nested hosts, always shown
  const foldParent = new Map();
  const hasParent = new Set();
  for (const [from, to, type] of links) {
    if (!cards.has(from) || !cards.has(to)) continue;
    const edge = {from: cards.get(from), to: cards.get(to), type};
    flow.push(edge);
    if (type === "contains") push(structure, from, to);
    if (FOLDING.has(type)) {
      push(folding, from, to);
      foldParent.set(to, from);
    }
    if (type !== "resolves_to") hasParent.add(to);
    push(connections, from, edge);
    push(connections, to, edge);
  }
  function descendants(id) {
    const seen = new Set();
    const pending = [...(folding.get(id) || [])];
    while (pending.length) {
      const candidate = pending.pop();
      if (seen.has(candidate)) continue;
      seen.add(candidate);
      pending.push(...(folding.get(candidate) || []));
    }
    return seen;
  }
  const small = cards.size <= FOLD_ABOVE;
  const foldFirst = new Set();
  const evidenceOf = new Map();
  for (const card of cards.values()) {
    if (card.kind === "HOST") evidenceOf.set(card.id, [...descendants(card.id)].map(id => cards.get(id)));
    if (small || card.kind !== "INTENT" || !folding.has(card.id)) continue;
    // A big source branch (a probe with a dozen bundles, a wide exposure check) opens folded unless it led to an
    // exposure that matters.
    const kids = [...descendants(card.id)].map(id => cards.get(id));
    if (kids.length >= FOLD_BRANCH && !kids.some(item => item.kind === "EXPOSURE" && RISKS.includes(item.level))) {
      foldFirst.add(card.id);
    }
  }
  const isOpen = id => toggled.has(id) ? toggled.get(id) : cards.get(id).kind === "HOST" ? small : !foldFirst.has(id);
  const rank = card => card.kind !== "HOST" ? 7 : card.topLevel ? 0 : card.detail.asset_kind !== "domain" ? 6
    : {critical: 1, high: 2, medium: 3, low: 4}[card.severity] || 5;
  const roots = [...cards.values()].filter(card => !hasParent.has(card.id)).sort((left, right) =>
    rank(left) - rank(right) || (rank(left) === 0 ? right.detail.evidence - left.detail.evidence : 0) ||
    left.title.localeCompare(right.title)).map(card => card.id);

  const remember = () => memory.set(key, {view: {...view}, touched, toggled: [...toggled], selected: selected?.id});
  const drawTransform = () => {
    world.style.transform = "translate(" + view.x + "px," + view.y + "px) scale(" + view.zoom + ")";
    world.classList.toggle("zoom-far", view.zoom < FAR);
    const spacing = GRID_SIZE * view.zoom;
    grid.style.backgroundSize = spacing + "px " + spacing + "px";
    grid.style.backgroundPosition = view.x + "px " + view.y + "px";
    controls.zoom.textContent = Math.round(view.zoom * 100) + "%";
    remember();
  };
  const clamp = (value, min, max) => Math.min(max, Math.max(min, value));
  const canvasHeight = () => Math.max(100, container.clientHeight - controls.hud.offsetHeight - 20);
  function fit(force = false) {
    if (!shown.size) return;
    let left = Infinity, top = Infinity, right = -Infinity, bottom = -Infinity;
    for (const id of shown) {
      const item = cards.get(id);
      left = Math.min(left, item.x);
      top = Math.min(top, item.y);
      right = Math.max(right, item.x + WIDTH);
      bottom = Math.max(bottom, item.y + HEIGHT);
    }
    const height = canvasHeight();
    const zoom = clamp(Math.min((container.clientWidth - 48) / (right - left), (height - 30) / (bottom - top)),
      MIN_ZOOM, 1);
    if (force || zoom >= READABLE) {
      view.zoom = zoom;
      view.x = (container.clientWidth - (left + right) * zoom) / 2;
      view.y = (height - (top + bottom) * zoom) / 2;
    } else {
      // The whole map would be unreadable: open at a readable zoom on the top-left, where the root domain and the
      // riskiest assets sit. Fit still shows everything on request.
      view.zoom = OPEN_ZOOM;
      view.x = 24 - left * OPEN_ZOOM;
      view.y = 20 - top * OPEN_ZOOM;
    }
    drawTransform();
  }

  function computeVisible() {
    const visible = new Set();
    const visit = id => {
      if (visible.has(id)) return;
      const card = cards.get(id);
      // Overlaps multiply across cases; they stay off the canvas unless filtered for or selected.
      if (card.kind === "OVERLAP" && kind !== "OVERLAP" && card !== selected) return;
      visible.add(id);
      for (const child of structure.get(id) || []) visit(child);
      if (isOpen(id)) for (const child of folding.get(id) || []) visit(child);
    };
    for (const id of roots) visit(id);
    return visible;
  }
  // Tree layout per block (an asset and what hangs off it), blocks wrapped into columns. The column count comes
  // from the folded map so it matches the canvas shape; opening an asset only pushes its neighbours down.
  function layout() {
    const positions = new Map();
    const placed = new Set();
    const blocks = [];
    const kids = id => [...(folding.get(id) || []), ...(structure.get(id) || [])].filter(child => shown.has(child));
    const baseRows = id => (structure.get(id) || []).reduce((sum, child) => sum + baseRows(child), 0) || 1;
    const baseDepth = id => 1 + Math.max(0, ...(structure.get(id) || []).map(baseDepth));
    for (const root of roots) {
      if (!shown.has(root) || placed.has(root)) continue;
      const local = [];
      let rows = 0, depth = 0;
      const visit = (id, level) => {
        if (placed.has(id)) return;
        placed.add(id);
        depth = Math.max(depth, level);
        local.push([id, level, rows]);
        const next = kids(id).filter(child => !placed.has(child));
        if (!next.length) rows += 1;
        for (const child of next) visit(child, level + 1);
      };
      visit(root, 0);
      blocks.push({local, rows, depth, base: baseRows(root), width: baseDepth(root)});
    }
    if (!blocks.length) return positions;
    const aspect = Math.max(.5, container.clientWidth / canvasHeight());
    const total = blocks.reduce((sum, block) => sum + block.base * ROW + BLOCK_GAP, 0);
    const pitch = blocks.reduce((sum, block) => sum + block.width - 1, 0) / blocks.length * COLUMN + WIDTH + COLUMN_GAP;
    const columns = clamp(Math.round(Math.sqrt(total * aspect / pitch)), 1, 16);
    const target = total / columns;
    const assigned = [[]];
    let cursor = 0;
    for (const block of blocks) {
      const height = block.base * ROW + BLOCK_GAP;
      if (cursor > 0 && cursor + height > target * 1.08 && assigned.length < columns) {
        assigned.push([]);
        cursor = 0;
      }
      assigned.at(-1).push(block);
      cursor += height;
    }
    let left = GRID_SIZE;
    for (const column of assigned) {
      let top = GRID_SIZE;
      for (const block of column) {
        for (const [id, level, row] of block.local) positions.set(id, {x: left + level * COLUMN, y: top + row * ROW});
        top += block.rows * ROW + BLOCK_GAP;
      }
      left += Math.max(...column.map(block => block.depth)) * COLUMN + WIDTH + COLUMN_GAP;
    }
    return positions;
  }

  function drawEdge({from, to, line}) {
    const start = from.x + WIDTH;
    const end = to.x;
    const y1 = from.y + HEIGHT / 2;
    const y2 = to.y + HEIGHT / 2;
    const bend = Math.max(44, Math.abs(end - start) * .55);
    line.setAttribute("d", ["M", start, y1, "C", start + bend, y1, end - bend, y2, end, y2].join(" "));
  }
  function place(item) {
    item.element.style.left = item.x + "px";
    item.element.style.top = item.y + "px";
    for (const edge of connections.get(item.id) || []) if (edge.line && edge.visible) drawEdge(edge);
  }
  function ensureEdge(edge) {
    if (edge.group) return;
    edge.line = svg("path", {"class": "flow-line", "marker-end": "url(#flow-arrow)"});
    edge.group = svg("g", {"class": "flow-edge", "data-type": edge.type});
    edge.group.append(edge.line);
    edges.append(edge.group);
  }
  // Boxes are built the first time they are shown, so folded evidence costs nothing.
  function ensure(card) {
    if (card.element) return;
    const host = card.kind === "HOST";
    const element = node("div");
    element.className = "graph-node";
    element.dataset.nodeId = card.id;
    element.dataset.kind = card.kind;
    element.dataset.selected = "false";
    if (host) {
      element.dataset.asset = card.asset;
      if (card.severity) element.dataset.severity = card.severity;
      else if (card.counts.lead) element.dataset.pending = "true";
      if (card.topLevel) element.dataset.root = "true";
      if (hasParent.has(card.id)) element.dataset.nested = "true";
    }
    const button = node("button");
    button.type = "button";
    button.className = "node-select";
    button.setAttribute("aria-label", (host ? card.asset : card.kind) + " " + card.title);
    button.setAttribute("aria-pressed", "false");
    const header = node("span");
    header.className = "node-header";
    const badge = node("span", host ? card.asset : card.kind);
    badge.className = "node-kind";
    header.append(badge);
    if (card.detail.is_new) {
      const fresh = node("span", "NEW");
      fresh.className = "node-new";
      header.append(fresh);
    }
    const body = node("span");
    body.className = "node-body";
    const title = node("strong", card.title);
    title.className = "node-title";
    title.title = card.title;
    const secondary = node("span", card.meta);
    secondary.className = "node-secondary";
    body.append(title, secondary);
    const footer = node("span");
    footer.className = "node-footer";
    if (host) {
      for (const level of [...RISKS, "lead"]) {
        if (!card.counts[level]) continue;
        const chip = node("span", card.counts[level] + " " + CHIPS[level]);
        if (level === "lead") chip.title = "Analyst hypotheses on inferred records; no evidence confirms them yet";
        chip.className = "node-chip";
        chip.dataset.level = level;
        footer.append(chip);
      }
      card.footerDetail = node("span", plural(card.detail.evidence, "record"));
    } else {
      card.footerDetail = node("span", card.digest ? "sha256:" + card.digest.slice(0, 8) + "…" : "No evidence digest");
      if (card.digest) card.footerDetail.title = card.digest;
    }
    card.footerDetail.className = "node-digest";
    footer.append(card.footerDetail);
    button.append(header, body, footer);
    button.onclick = event => { if (!event.detail) select(card.id, true); };
    element.append(button);
    for (const side of ["input", "output"]) {
      const port = node("span");
      port.className = "node-port node-port-" + side;
      port.setAttribute("aria-hidden", "true");
      element.append(port);
    }
    if ((host || card.kind === "INTENT") && folding.has(card.id)) {
      card.toggle = node("button");
      card.toggle.type = "button";
      card.toggle.className = "node-toggle";
      card.toggle.onclick = () => toggle(card);
      if (!host) {
        const leaves = [...descendants(card.id)].filter(id => !folding.has(id)).length;
        card.count = node("span", "+" + leaves + " hidden");
        card.count.className = "node-count";
        footer.append(card.count);
      }
      element.append(card.toggle);
    }
    card.button = button;
    card.element = element;
    world.append(element);
  }

  const searchText = card => card.search ??= [card.kind, card.asset, card.title, card.meta,
    JSON.stringify(card.detail)].join(" ").toLowerCase();
  const matchesKind = card => !kind || (kind === "NEW" ? Boolean(card.detail.is_new) : card.kind === kind);
  const own = (card, term) => matchesKind(card) && (!term || searchText(card).includes(term));
  // An asset matches a filter or search when it, or any of its folded evidence, does.
  function matches(card, term) {
    if (card.kind !== "HOST") return own(card, term);
    if (!kind && (!term || searchText(card).includes(term))) return true;
    return evidenceOf.get(card.id).some(item => own(item, term));
  }
  function paint() {
    const term = controls.search.value.trim().toLowerCase();
    for (const id of shown) {
      const card = cards.get(id);
      card.element.classList.toggle("dimmed", !matches(card, term));
    }
  }
  function sync() {
    shown = computeVisible();
    const positions = layout();
    for (const card of cards.values()) {
      const position = positions.get(card.id);
      if (position && !card.pinned) Object.assign(card, position);
      if (!shown.has(card.id)) {
        if (card.element) card.element.hidden = true;
        continue;
      }
      ensure(card);
      card.element.hidden = false;
      card.element.style.left = card.x + "px";
      card.element.style.top = card.y + "px";
      if (card.toggle) {
        const open = isOpen(card.id);
        card.element.dataset.open = String(open);
        card.toggle.textContent = open ? "[-]" : "[+]";
        card.toggle.setAttribute("aria-expanded", String(open));
        card.toggle.setAttribute("aria-label", card.kind === "HOST" ? (open ? "Hide evidence" : "Show evidence")
          : (open ? "Collapse children" : "Expand children"));
        if (card.count) {
          card.count.hidden = open;
          card.footerDetail.hidden = !open;
        }
      }
    }
    for (const edge of flow) {
      edge.visible = shown.has(edge.from.id) && shown.has(edge.to.id);
      if (edge.visible) {
        ensureEdge(edge);
        drawEdge(edge);
      }
      edge.group?.classList.toggle("collapsed-edge", !edge.visible);
    }
    paint();
    highlight();
    const assets = [...cards.values()].filter(card => card.kind === "HOST").length;
    controls.summary.textContent = plural(assets, "asset") + " · " + plural(cards.size - assets, "evidence record") +
      (shown.size < cards.size ? " · " + shown.size + " boxes shown" : "");
  }
  function highlight() {
    const active = hover || selected;
    const linked = new Set(active && shown.has(active.id) ? connections.get(active.id) : []);
    const neighbors = new Set();
    for (const edge of linked) {
      neighbors.add(edge.from);
      neighbors.add(edge.to);
    }
    for (const id of shown) {
      const item = cards.get(id);
      const inChain = chainFocus.has(id);
      item.element.classList.toggle("is-chain-focus", inChain);
      item.element.classList.toggle("is-focus", item === active);
      item.element.classList.toggle("is-linked", item !== active && neighbors.has(item));
      const dimByActive = Boolean(active) && item !== active && !neighbors.has(item);
      const dimByChain = !active && chainFocus.size > 0 && !inChain;
      item.element.classList.toggle("context-dim", dimByActive || dimByChain);
    }
    for (const edge of flow) {
      if (!edge.visible) continue;
      const related = linked.has(edge);
      edge.group.classList.toggle("is-linked", related);
      edge.group.classList.toggle("is-muted", Boolean(active) && !related);
      if (edge.related !== related) {
        edge.related = related;
        edge.line.setAttribute("marker-end", related ? "url(#flow-arrow-active)" : "url(#flow-arrow)");
      }
    }
  }
  function toggle(card) {
    toggled.set(card.id, !isOpen(card.id));
    touched = true;
    // Re-flow around the toggled box so it stays put on screen.
    const anchor = {x: card.x, y: card.y};
    sync();
    view.x += (anchor.x - card.x) * view.zoom;
    view.y += (anchor.y - card.y) * view.zoom;
    drawTransform();
  }
  function note(item) {
    const clean = value => String(value ?? "").replace(/[\r\n\t]+/g, " ")
      .replace(/[\\<>*_[\]\x60]/g, "\\$&");
    if (item.kind === "HOST") {
      const detail = item.detail;
      return ["# " + clean(item.title), "",
        "- Asset: " + item.asset,
        "- Addresses: " + clean(detail.addresses.join(", ") || "none recorded"),
        "- HTTP: " + clean(detail.http_status ?? "not fingerprinted"),
        "- Evidence: " + detail.evidence + " records from " + detail.sources + " sources",
        ...detail.findings.map(finding => "- Exposure: " + clean(finding.category.replaceAll("_", " ")) + " (" +
          levelName(finding.level) + ", " + clean(finding.status.replaceAll("_", " ")) + ")"), ""].join("\n");
    }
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
  function inspect(item) {
    const heading = node("strong", item.title);
    heading.dataset.card = item.id;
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
    if (item.kind !== "HOST") {
      return [heading, node("p", item.kind + " · " + item.meta), copy, notice, node("pre", JSON.stringify(item.detail, null, 2))];
    }
    const detail = item.detail;
    const facts = node("dl");
    facts.className = "inspector-facts";
    for (const [label, value] of [["Addresses", detail.addresses.join(", ") || "None recorded"],
      ["HTTP", detail.http_status ?? "Not fingerprinted"], ["Page title", detail.title || "—"],
      ["Technologies", detail.technologies.join(", ") || "—"],
      ["Evidence", plural(detail.evidence, "record") + " from " + plural(detail.sources, "source")]]) {
      facts.append(node("dt", label), node("dd", String(value)));
    }
    const exposures = node("div");
    exposures.className = "inspector-findings";
    if (!detail.findings.length) exposures.append(node("p", "No exposures recorded for this asset."));
    for (const finding of detail.findings) {
      const button = node("button");
      button.type = "button";
      button.className = "alert-item";
      button.dataset.level = finding.level;
      button.append(node("strong", finding.category.replaceAll("_", " ")),
        node("small", levelName(finding.level) + " · " + finding.status.replaceAll("_", " ")));
      button.onclick = () => select(finding.id, true);
      exposures.append(button);
    }
    return [heading, node("p", item.asset + " · " + item.meta), facts, exposures, copy, notice];
  }
  function mark(item, value) {
    if (!item?.element) return;
    item.element.dataset.selected = String(value);
    item.button.setAttribute("aria-pressed", String(value));
  }
  function select(id, reveal = false) {
    // A seed folded into an asset box (a URL, an IP the domain resolved to) selects that box.
    if (!cards.has(id)) id = hostOf.get(id);
    const item = cards.get(id);
    if (!item) return;
    // Open every folded box on the way down, so the selection is on the canvas.
    for (let parent = foldParent.get(id); parent; parent = foldParent.get(parent)) {
      if (!isOpen(parent)) toggled.set(parent, true);
    }
    mark(selected, false);
    selected = item;
    sync();
    mark(item, true);
    controls.inspector.replaceChildren(...inspect(item));
    if (reveal) {
      touched = true;
      view.x = container.clientWidth / 2 - (item.x + WIDTH / 2) * view.zoom;
      view.y = canvasHeight() / 2 - (item.y + HEIGHT / 2) * view.zoom;
    }
    drawTransform();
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
      for (const edge of connections.get(card.id) || []) if (edge.visible) drawEdge(edge);
    } else {
      touched = true;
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
        touched = true;
        remember();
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
    touched = true;
    view.zoom = clamp(previous * factor, MIN_ZOOM, 2);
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
  controls.search.oninput = paint;
  for (const button of buttons) {
    button.onclick = () => {
      kind = button.dataset.filter;
      for (const other of buttons) other.setAttribute("aria-pressed", String(other === button));
      sync(); // the Overlaps filter adds or removes boxes
    };
  }
  controls.zoomIn.onclick = () => zoomAt(1.2);
  controls.zoomOut.onclick = () => zoomAt(1 / 1.2);
  function expand(open) {
    controls.workspace.classList.toggle("is-expanded", open);
    controls.fullscreen.setAttribute("aria-pressed", String(open));
    controls.fullscreen.textContent = open ? "Exit Full Screen" : "Full Screen";
    sync(); // the canvas changed shape, so the map re-wraps to match it
    fit();
  }
  controls.fullscreen.onclick = () => expand(!controls.workspace.classList.contains("is-expanded"));
  controls.workspace.onkeydown = event => {
    if (event.key === "Escape" && controls.workspace.classList.contains("is-expanded")) {
      expand(false);
      controls.fullscreen.focus();
    }
  };
  controls.fit.onclick = () => {
    touched = true;
    fit(true);
  };
  controls.reset.onclick = () => {
    for (const item of cards.values()) item.pinned = false;
    touched = true;
    sync();
    fit();
    save({positions: {}, reset: true});
  };

  function highlightChain(assetNames = [], findingIds = []) {
    chainFocus.clear();
    const assets = new Set();
    for (const raw of Array.isArray(assetNames) ? assetNames : []) {
      const text = String(raw || "").trim().toLowerCase();
      if (!text) continue;
      assets.add(text);
      if (text.includes("://")) {
        try {
          const host = new URL(text).hostname.replace(/^\[|\]$/g, "").toLowerCase();
          if (host) assets.add(host);
        } catch {
          // keep literal
        }
      }
    }
    const findings = new Set((Array.isArray(findingIds) ? findingIds : []).map(id => String(id || "")).filter(Boolean));
    for (const card of cards.values()) {
      let matched = findings.has(card.id);
      if (!matched && card.kind === "HOST") {
        if (assets.has(card.title.toLowerCase())) matched = true;
        else if (Array.isArray(card.detail?.addresses) && card.detail.addresses.some(a => assets.has(String(a).toLowerCase()))) {
          matched = true;
        }
      }
      if (!matched) continue;
      chainFocus.add(card.id);
      for (let parent = foldParent.get(card.id); parent; parent = foldParent.get(parent)) {
        if (!isOpen(parent)) toggled.set(parent, true);
      }
    }
    mark(selected, false);
    selected = undefined;
    sync();
    if (chainFocus.size) {
      let left = Infinity, top = Infinity, right = -Infinity, bottom = -Infinity;
      for (const id of chainFocus) {
        if (!shown.has(id)) continue;
        const item = cards.get(id);
        left = Math.min(left, item.x);
        top = Math.min(top, item.y);
        right = Math.max(right, item.x + WIDTH);
        bottom = Math.max(bottom, item.y + HEIGHT);
      }
      if (Number.isFinite(left)) {
        touched = true;
        view.x = container.clientWidth / 2 - ((left + right) / 2) * view.zoom;
        view.y = canvasHeight() / 2 - ((top + bottom) / 2) * view.zoom;
      }
    }
    drawTransform();
    return chainFocus.size;
  }

  sync();
  if (selected?.element) {
    mark(selected, true);
    // Refresh the inspector only if it still shows this box (not a transcript opened since).
    if (controls.inspector.querySelector("[data-card]")?.dataset.card === selected.id) {
      controls.inspector.replaceChildren(...inspect(selected));
    }
  }
  if (cards.size && !touched) fit();
  else drawTransform();
  return {select, highlightChain};
}
