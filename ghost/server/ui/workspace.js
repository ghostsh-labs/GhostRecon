
import {bindRun} from "./run-control.js";
import {renderGraph} from "./lineage-graph.js";
import {renderFindings} from "./task-console.js";

const status = document.querySelector("#status");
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
async function refresh() {
  const state = await api("state");
  renderGraph(document.querySelector("#graph"), state.planner);
  renderFindings(document.querySelector("#findings"), state, api, refresh, report);
}
function reload() {
  refresh().catch(error => report(error.message, true));
}
document.querySelector("#refresh").addEventListener("click", reload);
bindRun(document.querySelector("#run"), api, refresh, report);
reload();
