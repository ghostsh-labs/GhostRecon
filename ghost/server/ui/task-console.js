
// The findings panel: what a case has found, ranked, plus the surface it mapped, so nobody has to comb the graph.
import {assetSummaries, findingTier, node} from "./lineage-graph.js";

const STATUSES = ["unverified", "confirmed_exposure", "remediated", "false_positive"];
// [tier, heading, open by default]
const SECTIONS = [
  ["high", "High", true],
  ["medium", "Medium", true],
  ["low", "Low", true],
  ["lead", "To check: hypotheses that neither the evidence nor the reviewer confirmed", false],
  ["info", "Informational: normal server behaviour and unchecked references", false],
  ["closed", "Closed: ruled out by a check, remediated or false positive", false],
];
const BADGE = {high: "HIGH", medium: "MED", low: "LOW", lead: "CHECK", info: "INFO", closed: "CLOSED"};
const CATEGORY = {leaked_credential: "Leaked credential", exposed_service: "Exposed service",
  dangling_dns: "Dangling DNS (possible takeover)", exposed_storage: "Exposed storage", shadow_it: "Shadow IT",
  infrastructure_link: "Infrastructure link", weak_email_posture: "Weak email posture",
  vulnerable_software: "Known-vulnerable version"};
const IMPACT = {data: "exposes data", control: "gives control of a resource", information: "reveals information only",
  none: "shows no exposure"};
const WEB_HOSTS = 12;

const words = value => String(value ?? "").replaceAll("_", " ");
const factsOf = item => item?.facts && typeof item.facts === "object" && !Array.isArray(item.facts) ? item.facts : {};
const plural = (count, word) => count + " " + word + (count === 1 ? "" : "s");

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
  const entries = Object.entries(state.findings).map(([id, finding]) => {
    const artifact = planner.artifacts[finding.artifact];
    const seed = planner.seeds[planner.pivots[artifact?.pivot]?.seed];
    const level = findingTier(finding, artifact) || "closed";
    return {id, finding, artifact, level, asset: assetOf.get(id)?.name || seed?.value || "unknown asset",
      fresh: Boolean(finding.is_new), ...describe(finding, artifact, seed)};
  });
  const order = SECTIONS.map(([level]) => level);
  entries.sort((left, right) => order.indexOf(left.level) - order.indexOf(right.level) ||
    Number(right.finding.status === "confirmed_exposure") - Number(left.finding.status === "confirmed_exposure") ||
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

function row(entry, show, post, refresh, report) {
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
  actions.append(locate, triage(id, finding, artifact, post, refresh, report));
  article.append(actions);
  return article;
}

function counts(entries) {
  const found = Object.fromEntries(SECTIONS.map(([level]) => [level, 0]));
  for (const entry of entries) found[entry.level] += 1;
  return found;
}

function headline(found, assets) {
  const parts = [["high", "high"], ["medium", "medium"], ["low", "low"], ["lead", "to check"]]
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

function markdown(caseName, found, assets, entries) {
  const clean = value => String(value ?? "").replace(/[\r\n\t]+/g, " ").replace(/[\\<>*_[\]\x60]/g, "\\$&");
  const lines = ["# Findings: " + clean(caseName), "", headline(found, assets), ""];
  for (const [level, heading] of SECTIONS.slice(0, 3)) {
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

export function renderFindings(panel, state, post, refresh, report, show, caseName = "") {
  const list = panel.querySelector("#findings");
  const {assets, entries} = collect(state);
  const found = counts(entries);
  panel.querySelector("#findings-summary").textContent = headline(found, assets);
  panel.dataset.severity = ["high", "medium", "low"].find(level => found[level]) || "";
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
    section.append(summary, ...rows.map(entry => row(entry, show, post, refresh, report)));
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
