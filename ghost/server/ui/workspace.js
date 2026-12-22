
import {bindRun} from "./run-control.js";
import {node, renderGraph} from "./lineage-graph.js";
import {renderAudit, renderChains, renderFindings} from "./task-console.js";
import {bindSweep} from "./sweep-control.js";
import {bindWatch} from "./watch-control.js";

const status = document.querySelector("#status");
const selector = document.querySelector("#case-select");
const dialog = document.querySelector("#case-dialog");
const createForm = document.querySelector("#case-create");
const caseError = document.querySelector("#case-error");
const names = {"cti-campaign": "CTI CAMPAIGN", "client-surface": "CLIENT SURFACE"};
let selected = new URLSearchParams(window.location.search).get("case") || "";
let catalog = new Map();
let revision = 0;
let saves = Promise.resolve();
let currentGraph;

function report(message, error = false) {
  status.textContent = message;
  status.dataset.error = String(error);
}

async function api(route, body) {
  const response = await fetch("/api/" + route, body === undefined ? undefined : {
    method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)
  });
  if (!response.ok) throw new Error((await response.text()).trim() || "GhostRecon request failed.");
  return response.json();
}

function scoped(slug, route, body) {
  return api(route + (slug ? "?case=" + encodeURIComponent(slug) : ""), body);
}

function selectCase(slug) {
  document.querySelector("#evidence-health").textContent = "Loading evidence…";
  selected = slug;
  watchRuns(slug);
  watchSweep(slug);
  watchContinuous(slug);
  const url = new URL(window.location);
  url.searchParams.set("case", slug);
  window.history.replaceState(null, "", url);
  report("");
  reload();
}

function renderOverlaps(alerts, graph, slug) {
  const panel = document.querySelector("#overlaps");
  panel.replaceChildren();
  document.querySelector("#overlap-count").textContent = alerts.length;
  if (!alerts.length) panel.append(node("p", "No shared confirmed indicators."));
  for (const alert of alerts) {
    const other = slug === alert.left_case ? alert.right_case : alert.left_case;
    const button = node("button");
    button.type = "button";
    button.className = "alert-item";
    button.append(node("strong", alert.indicator_value), node("small", catalog.get(other)?.title || other));
    button.onclick = () => graph.select(alert.id, true);
    panel.append(button);
  }
}

async function loadChains(slug, turn) {
  const panel = document.querySelector("#chains-panel");
  if (!panel) return;
  try {
    const data = await api("cases/" + encodeURIComponent(slug) + "/chains");
    if (turn !== revision) return;
    renderChains(panel, data, (assets, findingIds) => {
      currentGraph?.highlightChain?.(assets, findingIds);
      document.querySelector("#canvas-workspace")?.scrollIntoView({behavior: "smooth", block: "start"});
    });
  } catch {
    if (turn === revision) renderChains(panel, {chains: []}, null);
  }
}

async function loadAudit(slug, turn, {fresh = false} = {}) {
  const panel = document.querySelector("#audit-panel");
  if (!panel) return;
  const query = fresh ? "?fresh=1" : "";
  try {
    const data = await api("cases/" + encodeURIComponent(slug) + "/audit" + query);
    if (turn !== revision) return;
    renderAudit(panel, data, {
      onAuthorize: async rule => {
        try {
          await api("cases/" + encodeURIComponent(slug) + "/scope", {action: "add", rules: [rule], exclude: false});
          window.dispatchEvent(new CustomEvent("ghostrecon:scope-changed", {detail: {slug}}));
          await loadAudit(slug, revision, {fresh: true});
        } catch (error) {
          if (selected === slug) report(error.message, true);
          throw error;
        }
      }
    });
  } catch {
    if (turn === revision) renderAudit(panel, null);
  }
}

async function refresh() {
  const turn = ++revision;
  await saves;
  const cases = await api("cases");
  if (turn !== revision) return;
  catalog = new Map(cases.map(item => [item.slug, item]));
  if (selected && selected !== "legacy" && !catalog.has(selected)) selected = "";
  const state = await scoped(selected, "state");
  if (turn !== revision) return;
  const slug = state.case_slug || "legacy";
  const alerts = slug === "legacy" ? [] : await api("cases/" + encodeURIComponent(slug) + "/overlaps");
  if (turn !== revision) return;
  selected = slug;
  watchRuns(slug);
  watchSweep(slug);
  watchContinuous(slug);
  const url = new URL(window.location);
  url.searchParams.set("case", slug);
  window.history.replaceState(null, "", url);
  selector.replaceChildren(new Option("Single workspace", "legacy"),
    ...cases.map(item => new Option(item.title, item.slug)));
  selector.value = slug;
  const meta = catalog.get(slug);
  const open = Object.values(state.findings).filter(row => !["false_positive", "remediated"].includes(row.status));
  const latest = Object.values(state.planner.artifacts).reduce((stamp, row) => {
    const seen = Date.parse(row.last_seen || row.first_seen);
    return row.confidence === "confirmed" && seen > stamp ? seen : stamp;
  }, 0);
  document.querySelector("#evidence-health").textContent = `${open.length} unresolved · ` +
    (latest ? "Latest confirmed evidence " + new Date(latest).toLocaleString() : "No confirmed evidence");
  document.querySelector("#case-title").textContent = meta?.title || "Single workspace";
  const badge = document.querySelector("#case-type");
  badge.textContent = names[meta?.case_type] || "SINGLE WORKSPACE";
  badge.dataset.caseType = meta?.case_type || "legacy";
  const description = document.querySelector("#case-description");
  description.textContent = meta?.description || "";
  description.hidden = !description.textContent;
  const persist = patch => {
    saves = saves.then(() => api("tasks/" + encodeURIComponent(slug) + "/layout", patch)).catch(error => {
      if (selected === slug) report(error.message, true);
    });
  };
  const graph = renderGraph(document.querySelector("#graph"), state, alerts,
    name => catalog.get(name)?.title || name, persist, {
      inspector: document.querySelector("#inspector"),
      summary: document.querySelector("#graph-summary"),
      search: document.querySelector("#graph-search"),
      filters: document.querySelector("#graph-kind"),
      hud: document.querySelector("#canvas-hud"),
      workspace: document.querySelector("#canvas-workspace"),
      fullscreen: document.querySelector("#canvas-fullscreen"),
      zoom: document.querySelector("#graph-zoom"),
      zoomIn: document.querySelector("#zoom-in"),
      zoomOut: document.querySelector("#zoom-out"),
      fit: document.querySelector("#fit"),
      reset: document.querySelector("#reset-layout")
    });
  currentGraph = graph;
  renderOverlaps(alerts, graph, slug);
  // "Show on map" opens the finding's asset on the canvas and brings the canvas into view.
  const show = id => {
    graph.select(id, true);
    document.querySelector("#canvas-workspace").scrollIntoView({behavior: "smooth", block: "start"});
  };
  renderFindings(document.querySelector("#findings-panel"), state,
    (route, body) => scoped(slug, route, body), refresh, report, show, meta?.title || slug, slug);
  loadChains(slug, turn);
  loadAudit(slug, turn);
}

function reload() {
  refresh().catch(error => report(error.message, true));
}

document.querySelector("#brief-download")?.addEventListener("click", () => {
  const slug = selected || "legacy";
  window.location.assign("/api/cases/" + encodeURIComponent(slug) + "/brief?download=1");
});
document.querySelector("#audit-refresh")?.addEventListener("click", async event => {
  const btn = event.currentTarget;
  const slug = selected || "legacy";
  btn.disabled = true;
  try {
    await loadAudit(slug, revision, {fresh: true});
  } finally {
    btn.disabled = false;
  }
});
document.querySelector("#audit-llm")?.addEventListener("click", async event => {
  const btn = event.currentTarget;
  const panel = document.querySelector("#audit-panel");
  const slug = selected || "legacy";
  const turn = revision;
  const sweepForm = document.querySelector("#sweep");
  const engine = sweepForm?.elements?.engine?.value || "";
  const model = sweepForm?.elements?.model?.value?.trim() || "";
  btn.disabled = true;
  try {
    const data = await api("cases/" + encodeURIComponent(slug) + "/audit", {
      llm: true,
      ...(engine ? {engine} : {}),
      ...(model ? {model} : {})
    });
    if (turn !== revision) return;
    renderAudit(panel, data, {
      onAuthorize: async rule => {
        try {
          await api("cases/" + encodeURIComponent(slug) + "/scope", {action: "add", rules: [rule], exclude: false});
          window.dispatchEvent(new CustomEvent("ghostrecon:scope-changed", {detail: {slug}}));
          await loadAudit(slug, revision, {fresh: true});
        } catch (error) {
          if (selected === slug) report(error.message, true);
          throw error;
        }
      }
    });
  } catch (error) {
    if (turn === revision) report(error.message, true);
  } finally {
    btn.disabled = false;
  }
});
document.querySelector("#refresh").addEventListener("click", reload);
selector.addEventListener("change", () => selectCase(selector.value));
document.querySelector("#new-case").onclick = () => {
  caseError.textContent = "";
  dialog.showModal();
};
document.querySelector("#case-cancel").onclick = () => dialog.close();
createForm.addEventListener("submit", async event => {
  event.preventDefault();
  const data = Object.fromEntries(new FormData(createForm));
  data.tags = data.tags.split(",").map(tag => tag.trim()).filter(Boolean);
  const button = createForm.querySelector("[type=submit]");
  button.disabled = true;
  caseError.textContent = "";
  try {
    const created = await api("cases", data);
    createForm.reset();
    dialog.close();
    selectCase(created.slug);
  } catch (error) {
    caseError.textContent = error.message;
  } finally {
    button.disabled = false;
  }
});
const watchRuns = bindRun(document.querySelector("#run"), scoped, reload, report);
watchRuns(selected);
const watchSweep = bindSweep({
  form: document.querySelector("#sweep"), status: document.querySelector("#sweep-status"),
  feed: document.querySelector("#activity"), transcripts: document.querySelector("#transcripts"),
  inspector: document.querySelector("#inspector"), askForm: document.querySelector("#ask"),
  askScope: document.querySelector("#ask-scope"), answer: document.querySelector("#ask-answer"), api,
  select: id => currentGraph?.select(id, true), changed: reload
});
const watchContinuous = bindWatch({
  form: document.querySelector("#watch"), status: document.querySelector("#watch-status"),
  feed: document.querySelector("#watch-alerts"), api, changed: reload
});
reload();
