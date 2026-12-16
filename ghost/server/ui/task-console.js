
// The findings panel: what a case has found, ranked, plus the surface it mapped, so nobody has to comb the graph.
import {assetSummaries, findingTier, node} from "./lineage-graph.js";

const STATUSES = ["unverified", "confirmed_exposure", "remediated", "false_positive"];
// [tier, heading, open by default]
const SECTIONS = [
  ["critical", "Critical", true],
  ["high", "High", true],
  ["medium", "Medium", true],
  ["low", "Low", true],
  ["lead", "To check: hypotheses that neither the evidence nor the reviewer confirmed", false],
  ["info", "Informational: normal server behaviour and unchecked references", false],
  ["closed", "Closed: ruled out by a check, remediated or false positive", false],
];
const BADGE = {critical: "CRITICAL", high: "HIGH", medium: "MED", low: "LOW", lead: "CHECK", info: "INFO", closed: "CLOSED"};
const CATEGORY = {leaked_credential: "Leaked credential", exposed_service: "Exposed service",
  dangling_dns: "Dangling DNS (possible takeover)", exposed_storage: "Exposed storage", shadow_it: "Shadow IT",
  infrastructure_link: "Infrastructure link", weak_email_posture: "Weak email posture",
  vulnerable_software: "Known-vulnerable version"};
const IMPACT = {data: "exposes data", control: "gives control of a resource", information: "reveals information only",
  none: "shows no exposure"};
const WEB_HOSTS = 12;
// The board under the panel title: one box per set, lit in its colour when anything is in it. Each severity also
// has its own shape, so a box never relies on colour alone. [tier, label, shape, note when empty]
const BOARD = [
  ["critical", "Critical", "octagon", "None found"],
  ["high", "High", "triangle", "None found"],
  ["medium", "Medium", "diamond", "None found"],
  ["low", "Low", "circle", "None found"],
  ["lead", "To check", "question", "Nothing waiting"],
  ["info", "Informational", "info", "Nothing recorded"],
  ["closed", "Closed", "check", "Nothing closed"],
];
const SHAPES = {
  octagon: "M5.4 1.5h5.2l3.9 3.9v5.2l-3.9 3.9H5.4l-3.9-3.9V5.4z",
  triangle: "M8 1.6 15 14.2H1z",
  diamond: "M8 1.2 14.8 8 8 14.8 1.2 8z",
  circle: "M8 1.5a6.5 6.5 0 1 1 0 13 6.5 6.5 0 0 1 0-13z",
};
const MARKS = {
  question: "M6.1 6.3a1.95 1.95 0 1 1 2.7 1.8c-.5.2-.8.6-.8 1.1v.5M8 11.3v.4",
  info: "M8 7.3v4.1M8 4.7v.4",
  check: "M5 8.3l2.1 2.1L11.2 6",
};
const SVG = "http://www.w3.org/2000/svg";

const words = value => String(value ?? "").replaceAll("_", " ");
const factsOf = item => item?.facts && typeof item.facts === "object" && !Array.isArray(item.facts) ? item.facts : {};
const plural = (count, word) => count + " " + word + (count === 1 ? "" : "s");

// Within a severity, order by how directly an outsider reaches the finding — the same order as the fix list in
// harness/priority.py (EXPOSURE_CLASS). Keep the two in step. A finding needing fewer preconditions comes first.
const REACH = ["leaked_credential", "dangling_dns", "exposed_storage", "exposed_service", "vulnerable_software",
  "shadow_it", "weak_email_posture", "infrastructure_link"];
const reachRank = finding => (REACH.indexOf(finding.category) + 1 || REACH.length + 1) - 1;
const preCount = finding => Array.isArray(finding.review?.preconditions) ? finding.review.preconditions.length : 0;

// A credential match inside a known third-party library or a minified bundle is almost always a library string,
// not the client's secret — the single biggest false-positive filter when triaging a leaked_credential.
const LIBRARY = /\b(?:jquery|jquery-ui|bootstrap|angular|react|vue|lodash|moment|plyr|swiper|slick|owl\.carousel|modernizr|popper|hls|video\.?js|wp-emoji|wp-embed|gtm|gtag|polyfill|clipboard|select2|datatables)[.\-]/i;
const MINIFIED = /\.min\.js(\?|$)|-[0-9a-f]{8,}\.(?:js|css)(\?|$)/i;
function sourceNote(path) {
  if (!path) return "";
  const plugin = /\/wp-content\/plugins\//.test(path);
  if (LIBRARY.test(path)) return plugin ? "a third-party library inside a WordPress plugin — likely noise, not a client secret"
    : "a third-party library file — likely noise, not a client secret";
  if (plugin) return "a WordPress plugin file";
  if (MINIFIED.test(path)) return "a minified bundle — check the surrounding context before acting";
  return "";
}

// A finding as a reader wants it: what it is, where, and the one line of evidence behind it.
function describe(finding, artifact, seed) {
  const facts = factsOf(artifact);
  let title = CATEGORY[finding.category] || words(finding.category);
  if (finding.category === "leaked_credential" && artifact?.secret_type === "session_cookie") {
    title = "Session cookie the site issues to visitors";
  } else if (finding.category === "leaked_credential" && artifact?.secret_type) {
    title = (artifact.classification === "public_client_key" ? "Public client key" : "Leaked credential") + ": " +
      words(artifact.secret_type);
  }
  let path = typeof facts.path === "string" ? facts.path
    : typeof facts.source_map_path === "string" ? facts.source_map_path : "";
  if (!path && seed?.kind === "url") {
    try {
      path = new URL(seed.value).pathname;
    } catch {
      path = "";
    }
  }
  if (finding.category === "exposed_service" && facts.disclosure === true) {
    // A disclosure GhostRecon verified in code in the response itself.
    const posture = factsOf({facts: facts.posture});
    const debug = Array.isArray(posture.debug_page) && posture.debug_page.length > 0;
    title = facts.source_map_path ? "Source map served" : posture.directory_listing && !debug ? "Directory listing"
      : "Debug page or stack trace";
  }
  if (finding.category === "exposed_service" && path.startsWith("/ghostrecon-")) title += " on the not-found page";
  else if (finding.category === "exposed_service" && path && path !== "/") title += ": " + path;
  if (finding.category === "vulnerable_software" && typeof facts.product === "string") {
    title += ": " + facts.product + " " + (typeof facts.version === "string" ? facts.version : "");
  }
  if (finding.category === "dangling_dns" && typeof facts.cname_target === "string") title += " → " + facts.cname_target;
  const observed = Array.isArray(facts.observations) ? facts.observations.find(row => row && typeof row === "object") : null;
  const status = Number.isInteger(facts.http_status) ? facts.http_status
    : Number.isInteger(observed?.http_status) ? observed.http_status : null;
  const page = typeof facts.title === "string" ? facts.title : typeof observed?.title === "string" ? observed.title : "";
  const where = artifact?.repo_or_url ? [artifact.repo_or_url, artifact.file_path].filter(Boolean).join(" ")
    : facts.script_path || facts.url || "";
  // A credential found on a page that also shows a debug page keeps its own evidence line, not the page's note.
  const detail = finding.category !== "leaked_credential" && typeof facts.note === "string" && facts.note ? facts.note
    : [artifact?.masked_preview, where && "in " + where, status !== null ? "HTTP " + status : "",
      page && "“" + page + "”", facts.auth_wall ? "behind an auth wall" : ""].filter(Boolean).join(" · ");
  // An exposure means content was served; one confirmed on an error page predates the 2xx gate and needs a look.
  const doubtful = finding.status === "confirmed_exposure" && status !== null && (status < 200 || status >= 300);
  return {title, detail, doubtful, review: [checked(finding), reviewed(finding)].filter(Boolean).join(". ")};
}

// Where the lead's test stands: pending, ruled out, confirmed, or open and why.
function checked(finding) {
  const check = finding.check;
  if (!check || typeof check !== "object") return "";
  const step = typeof check.tool === "string" && typeof check.target === "string" ? check.tool + " on " + check.target : "";
  const reason = typeof check.reason === "string" && check.reason ? ": " + check.reason : "";
  switch (check.state) {
    case "pending": return step ? "Test pending: " + step : "";
    case "needs_scope": return "Its test needs scope approval" + reason;
    case "refuted": return "Ruled out" + (step ? " by " + step : "") + reason;
    case "confirmed": return step ? "Tested with " + step : "";
    case "open": return "Checked" + (step ? " with " + step : "") + reason;
    case "inconclusive": return "Tested" + (step ? " with " + step : "") + ", inconclusive" + reason;
    default: return "";
  }
}

// The skeptical second pass, in one line: what it decided, what an outsider gets and needs, and why.
function reviewed(finding) {
  const review = finding.review;
  if (!review || typeof review !== "object") return "";
  const reason = typeof review.reason === "string" && review.reason ? ". " + review.reason : "";
  if (review.by === "evidence gate") return "Evidence check declined it" + reason;
  if (finding.status !== "confirmed_exposure" || review.verdict !== "confirmed") {
    return "Reviewer kept it as a lead (" + words(review.verdict) + ")" + reason;
  }
  const needs = Array.isArray(review.preconditions) && review.preconditions.length
    ? "needs " + review.preconditions.join("; ") : "no preconditions";
  return "Reviewer confirmed: " + (IMPACT[review.impact] || words(review.impact)) + ", " + needs + reason;
}

function collect(state) {
  const planner = state.planner;
  const assets = assetSummaries(state);
  const assetOf = new Map();
  for (const asset of assets) for (const item of asset.findings) assetOf.set(item.id, asset);
  // Where each piece of evidence was seen, keyed by its content hash, so a credential can show the exact file it
  // was found in (the credential artifact itself often only records the host).
  const observed = new Map();
  for (const art of Object.values(planner.artifacts)) {
    const f = factsOf(art);
    const where = f.script_path || f.url || f.path;
    if (art.sha256_of_evidence && typeof where === "string" && where && !observed.has(art.sha256_of_evidence)) {
      observed.set(art.sha256_of_evidence, {path: where, host: f.host, address: f.address});
    }
  }
  const entries = Object.entries(state.findings).map(([id, finding]) => {
    const artifact = planner.artifacts[finding.artifact];
    const seed = planner.seeds[planner.pivots[artifact?.pivot]?.seed];
    const level = findingTier(finding, artifact) || "closed";
    const source = observed.get(artifact?.sha256_of_evidence);
    return {id, finding, artifact, level, asset: assetOf.get(id)?.name || seed?.value || "unknown asset",
      fresh: Boolean(finding.is_new), source, sourceNote: sourceNote(source?.path),
      ...describe(finding, artifact, seed)};
  });
  const order = SECTIONS.map(([level]) => level);
  entries.sort((left, right) => order.indexOf(left.level) - order.indexOf(right.level) ||
    Number(right.finding.status === "confirmed_exposure") - Number(left.finding.status === "confirmed_exposure") ||
    reachRank(left.finding) - reachRank(right.finding) ||
    preCount(left.finding) - preCount(right.finding) ||
    Number(right.fresh) - Number(left.fresh) || left.asset.localeCompare(right.asset));
  return {assets, entries};
}

function triage(id, finding, artifact, post, refresh, report) {
  const box = node("details");
  box.className = "finding-triage";
  box.append(node("summary", "Triage"));
  const form = node("form");
  const select = node("select");
  select.setAttribute("aria-label", "Exposure status");
  for (const status of STATUSES) {
    const option = new Option(words(status), status);
    option.disabled = status === "confirmed_exposure" && artifact?.confidence !== "confirmed";
    select.add(option);
  }
  select.value = finding.status;
  const escalation = node("input");
  escalation.type = "checkbox";
  escalation.checked = Boolean(finding.ir_escalated);
  const label = node("label");
  label.append(escalation, "Escalate to IR");
  const save = node("button", "Save triage");
  const allowEscalation = () => {
    escalation.disabled = select.value !== "confirmed_exposure";
    if (escalation.disabled) escalation.checked = false;
  };
  select.addEventListener("change", allowEscalation);
  allowEscalation();
  form.append(select, label, save);
  form.addEventListener("submit", async event => {
    event.preventDefault();
    save.disabled = true;
    try {
      await post("triage", {finding: id, status: select.value, escalate: escalation.checked});
      await refresh();
      report("Triage saved.");
    } catch (error) {
      report(error.message, true);
    } finally {
      save.disabled = false;
    }
  });
  box.append(form);
  return box;
}

// Reveal the real credential from the local vault, on a deliberate click, with a copy button for the report.
function reveal(hash, post, report) {
  const box = node("details");
  box.className = "finding-reveal";
  box.append(node("summary", "Reveal credential value"));
  const body = node("div");
  body.className = "reveal-body";
  const button = node("button", "Reveal value");
  button.type = "button";
  body.append(button);
  box.append(body);
  button.onclick = async () => {
    button.disabled = true;
    try {
      const data = await post("reveal", {hash});
      body.replaceChildren();
      const field = node("textarea");
      field.readOnly = true;
      field.rows = 2;
      field.className = "reveal-value";
      field.value = data.value || "";
      const copy = node("button", "Copy");
      copy.type = "button";
      copy.onclick = async () => {
        try {
          await navigator.clipboard.writeText(data.value || "");
          report("Credential copied to clipboard.");
        } catch {
          field.focus();
          field.select();
          report("Copy blocked by the browser — the value is selected, press Ctrl+C.", true);
        }
      };
      body.append(field, copy);
      if (data.context) {
        const context = node("p", "In context: " + data.context);
        context.className = "reveal-context";
        body.append(context);
      }
      field.focus();
      field.select();
    } catch (error) {
      report(error.message, true);
      button.disabled = false;
    }
  };
  return box;
}

function row(entry, show, post, refresh, report, slug = "") {
  const {id, finding, artifact, level} = entry;
  const article = node("article");
  article.className = "finding-row";
  article.dataset.level = level;
  article.dataset.finding = id;
  const head = node("div");
  head.className = "finding-head";
  const badge = node("span", BADGE[level]);
  badge.className = "finding-tier";
  head.append(badge, node("strong", entry.title));
  if (entry.fresh) {
    const fresh = node("span", "NEW");
    fresh.className = "node-new";
    head.append(fresh);
  }
  const evidence = artifact?.confidence === "confirmed" ? "evidence recorded" : "analyst inference";
  const meta = node("p", [entry.asset, words(finding.status), evidence].join(" · "));
  meta.className = "finding-meta";
  article.append(head, meta);
  if (entry.detail) {
    const detail = node("p", entry.detail);
    detail.className = "finding-detail";
    article.append(detail);
  }
  if (entry.review) {
    const review = node("p", entry.review);
    review.className = "finding-review";
    article.append(review);
  }
  if (entry.source?.path) {
    const where = ["Found in " + entry.source.path, entry.source.host && "on " + entry.source.host,
      entry.source.address && "(" + entry.source.address + ")"].filter(Boolean).join(" ");
    const location = node("p", where);
    location.className = "finding-source";
    article.append(location);
  }
  if (entry.sourceNote) {
    const flag = node("p", entry.sourceNote);
    flag.className = "finding-flag";
    flag.dataset.noise = String(/likely noise/.test(entry.sourceNote));
    article.append(flag);
  }
  if (entry.doubtful) {
    const warning = node("p", "Confirmed on a non-2xx response, so nothing was actually served: likely a false " +
      "positive. Review it and triage it as false positive if so.");
    warning.className = "finding-warning";
    article.append(warning);
  }
  const actions = node("div");
  actions.className = "finding-actions";
  const locate = node("button", "Show on map");
  locate.type = "button";
  locate.onclick = () => show(id);
  const exportBtn = node("button", "Export .md");
  exportBtn.type = "button";
  exportBtn.title = "Download a standalone, credential-masked Markdown report for this finding";
  exportBtn.onclick = () => {
    const caseSlug = encodeURIComponent(slug || "legacy");
    window.location.assign(`/api/cases/${caseSlug}/findings/${encodeURIComponent(id)}/report?download=1`);
  };
  actions.append(locate, exportBtn, triage(id, finding, artifact, post, refresh, report));
  // A retained credential can be revealed from the local vault; other categories have nothing to reveal.
  if (finding.category === "leaked_credential" && typeof artifact?.secret_value_hash === "string") {
    actions.append(reveal(artifact.secret_value_hash, post, report));
  }
  article.append(actions);
  return article;
}

function counts(entries) {
  const found = Object.fromEntries(SECTIONS.map(([level]) => [level, 0]));
  for (const entry of entries) found[entry.level] += 1;
  return found;
}

function headline(found, assets) {
  const parts = [["critical", "critical"], ["high", "high"], ["medium", "medium"], ["low", "low"], ["lead", "to check"]]
    .filter(([level]) => found[level]).map(([level, label]) => found[level] + " " + label);
  const scope = plural(assets.length, "asset");
  return parts.length ? parts.join(" · ") + " across " + scope : assets.length
    ? "No exposures recorded across " + scope : "Nothing mapped yet. Run a pivot or a sweep.";
}

function surface(container, state, assets, show) {
  container.replaceChildren();
  if (!assets.length) return;
  const kinds = new Map();
  for (const asset of assets) kinds.set(asset.asset, (kinds.get(asset.asset) || 0) + 1);
  const web = assets.filter(asset => asset.http_status !== null && asset.http_status !== undefined);
  const buckets = new Map();
  for (const asset of web) {
    const bucket = Math.floor(asset.http_status / 100) + "xx";
    buckets.set(bucket, (buckets.get(bucket) || 0) + 1);
  }
  const tech = new Map(); // keyed case-insensitively: httpx says "cloudflare", the probe says "Cloudflare"
  for (const asset of assets) {
    for (const name of new Set(asset.technologies.map(value => value.toLowerCase()))) {
      const entry = tech.get(name) || [asset.technologies.find(value => value.toLowerCase() === name), 0];
      tech.set(name, [entry[0], entry[1] + 1]);
    }
  }
  const ports = new Set();
  let records = 0, fresh = 0;
  for (const artifact of Object.values(state.planner.artifacts)) {
    records += 1;
    if (artifact.is_new) fresh += 1;
    for (const port of Array.isArray(factsOf(artifact).ports) ? factsOf(artifact).ports : []) {
      const value = typeof port === "object" && port ? port.port : port;
      if (Number.isInteger(value)) ports.add(value);
    }
  }
  const facts = node("dl");
  facts.className = "surface-facts";
  const add = (label, value) => {
    if (value) facts.append(node("dt", label), node("dd", value));
  };
  add("Assets", [...kinds].sort((a, b) => b[1] - a[1]).map(([kind, count]) => count + " " + kind).join(" · "));
  add("Web hosts", web.length ? web.length + " answered HTTP (" +
    [...buckets].sort().map(([bucket, count]) => count + "× " + bucket).join(", ") + ")" : "");
  add("Open ports", [...ports].sort((a, b) => a - b).slice(0, 16).join(", ") + (ports.size > 16 ? " …" : ""));
  add("Technologies", [...tech.values()].sort((a, b) => b[1] - a[1]).slice(0, 8)
    .map(([name, count]) => name + (count > 1 ? " (" + count + ")" : "")).join(", "));
  add("Evidence", plural(records, "record") + (fresh ? " · " + fresh + " new since the previous run" : ""));
  container.append(node("h4", "Mapped surface"), facts);
  if (!web.length) return;
  // Live web hosts first (what an attacker would look at), then redirects and errors.
  const rank = status => status < 300 ? 0 : status < 400 ? 1 : status < 500 ? 3 : 2;
  web.sort((left, right) => rank(left.http_status) - rank(right.http_status) || left.name.localeCompare(right.name));
  container.append(node("h4", "Web hosts"));
  const list = node("ul");
  list.className = "surface-hosts";
  for (const asset of web.slice(0, WEB_HOSTS)) {
    const item = node("li");
    const button = node("button");
    button.type = "button";
    button.dataset.status = String(Math.floor(asset.http_status / 100));
    const status = node("span", String(asset.http_status));
    status.className = "surface-status";
    const name = node("span", asset.name);
    name.className = "surface-name";
    const about = node("span", asset.title || asset.technologies.slice(0, 2).join(", "));
    about.className = "surface-about";
    button.append(status, name, about);
    button.title = asset.name + (asset.title ? " · " + asset.title : "");
    button.onclick = () => show(asset.id);
    item.append(button);
    list.append(item);
  }
  container.append(list);
  if (web.length > WEB_HOSTS) container.append(node("p", "+" + (web.length - WEB_HOSTS) + " more on the map"));
}

function icon(shape) {
  const mark = document.createElementNS(SVG, "svg");
  mark.setAttribute("viewBox", "0 0 16 16");
  mark.setAttribute("aria-hidden", "true");
  mark.classList.add("tile-icon");
  const outline = document.createElementNS(SVG, "path");
  outline.setAttribute("d", SHAPES[shape] || SHAPES.circle);
  outline.classList.add("tile-shape");
  const inner = document.createElementNS(SVG, "path");
  inner.setAttribute("d", MARKS[shape] || "M8 4.6v4.1M8 11v.4"); // severities carry an exclamation mark
  mark.append(outline, inner);
  return mark;
}

// One box per set: how many, on how many assets, and a click opens that section of the list.
function board(container, entries, found, list) {
  container.replaceChildren();
  const refuted = entries.filter(entry => entry.level === "closed" && entry.finding.check?.state === "refuted").length;
  for (const [level, label, shape, empty] of BOARD) {
    const count = found[level] || 0;
    const rows = entries.filter(entry => entry.level === level);
    const assets = new Set(rows.map(entry => entry.asset)).size;
    let note = empty;
    if (count && level === "closed") {
      note = refuted === count ? "ruled out by checks" : refuted ? refuted + " ruled out by checks"
        : "remediated or false positive";
    } else if (count && level === "lead") note = "not yet confirmed";
    else if (count) note = "on " + plural(assets, "asset");
    const tile = node("button");
    tile.type = "button";
    tile.className = "tile";
    tile.dataset.level = level;
    tile.dataset.lit = String(count > 0);
    tile.disabled = !count;
    tile.setAttribute("aria-label", label + ": " + count + ", " + note + (count ? ". Show them" : ""));
    const head = node("span");
    head.className = "tile-head";
    head.append(icon(shape), node("span", label));
    const value = node("span", count.toLocaleString());
    value.className = "tile-count";
    const caption = node("span", note);
    caption.className = "tile-note";
    tile.append(head, value, caption);
    tile.onclick = () => {
      const section = list.querySelector(`.finding-section[data-level="${level}"]`);
      if (!section) return;
      section.open = true;
      section.scrollIntoView({behavior: "smooth", block: "start"});
      section.classList.remove("is-flash");
      void section.offsetWidth; // restart the highlight when the same box is clicked twice
      section.classList.add("is-flash");
    };
    container.append(tile);
  }
}

// Where the hypothesis checks stand, in one line under the board.
function tally(container, entries) {
  const states = {};
  for (const entry of entries) {
    const state = entry.finding.check?.state;
    if (typeof state === "string") states[state] = (states[state] || 0) + 1;
  }
  const open = (states.open || 0) + (states.inconclusive || 0) + (states.pending || 0) + (states.needs_scope || 0);
  container.hidden = !Object.keys(states).length;
  container.textContent = container.hidden ? "" : "Hypothesis checks: " + [
    (states.confirmed || 0) + " confirmed", (states.refuted || 0) + " ruled out", open + " open",
    states.pending ? states.pending + " waiting to run" : "",
    states.needs_scope ? states.needs_scope + " need scope approval" : ""].filter(Boolean).join(" · ");
}

function markdown(caseName, found, assets, entries) {
  const clean = value => String(value ?? "").replace(/[\r\n\t]+/g, " ").replace(/[\\<>*_[\]\x60]/g, "\\$&");
  const lines = ["# Findings: " + clean(caseName), "", headline(found, assets), ""];
  for (const [level, heading] of SECTIONS.slice(0, 4)) {
    const rows = entries.filter(entry => entry.level === level);
    if (!rows.length) continue;
    lines.push("## " + heading, "");
    for (const entry of rows) {
      lines.push("- **" + clean(entry.title) + "**: " + clean(entry.asset) + " (" + clean(words(entry.finding.status)) +
        ")" + (entry.detail ? ". " + clean(entry.detail) : "") +
        (entry.review ? ". " + clean(entry.review) : "") +
        (entry.doubtful ? ". Likely false positive: confirmed on a non-2xx response" : "") +
        (entry.artifact?.sha256_of_evidence ? " sha256:" + entry.artifact.sha256_of_evidence : ""));
    }
    lines.push("");
  }
  if (found.lead) lines.push(found.lead + " hypotheses are still unconfirmed and not listed.", "");
  return lines.join("\n");
}

export function renderFindings(panel, state, post, refresh, report, show, caseName = "", slug = "") {
  const list = panel.querySelector("#findings");
  const {assets, entries} = collect(state);
  const found = counts(entries);
  panel.querySelector("#findings-summary").textContent = headline(found, assets);
  panel.dataset.severity = ["critical", "high", "medium", "low"].find(level => found[level]) || "";
  board(panel.querySelector("#severity"), entries, found, list);
  tally(panel.querySelector("#check-tally"), entries);
  list.replaceChildren();
  if (!entries.length) list.append(node("p", "No exposure findings yet."));
  for (const [level, heading, open] of SECTIONS) {
    const rows = entries.filter(entry => entry.level === level);
    if (!rows.length) continue;
    const section = node("details");
    section.className = "finding-section";
    section.dataset.level = level;
    // Keep each section open or closed across the refreshes a running sweep triggers.
    const key = "ghostrecon.findings." + level;
    const saved = sessionStorage.getItem(key);
    section.open = saved === null ? open : saved === "open";
    section.addEventListener("toggle", () => sessionStorage.setItem(key, section.open ? "open" : "closed"));
    const summary = node("summary");
    summary.append(node("span", heading), node("span", String(rows.length)));
    section.append(summary, ...rows.map(entry => row(entry, show, post, refresh, report, slug)));
    list.append(section);
  }
  surface(panel.querySelector("#surface"), state, assets, show);
  const copy = panel.querySelector("#findings-copy");
  copy.disabled = !entries.length;
  copy.onclick = async () => {
    try {
      await navigator.clipboard.writeText(markdown(caseName, found, assets, entries));
      report("Findings summary copied to clipboard.");
    } catch {
      report("Clipboard unavailable.", true);
    }
  };
}
