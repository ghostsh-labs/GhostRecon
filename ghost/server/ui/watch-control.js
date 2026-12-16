
import {node} from "./lineage-graph.js";

// Continuous leak watch controls and live alerts feed (watch_state.json + alerts.jsonl).
export function bindWatch({form, status, feed, api, changed}) {
  if (!form || !status || !feed) return () => {};
  const {domain, org, mode, interval, auto_sweep, webhook_url} = form.elements;
  const start = form.querySelector("[type=submit]");
  const stop = form.querySelector("#watch-stop");
  const coverage = document.querySelector("#watch-health");
  const delivery = document.querySelector("#delivery-health");
  const details = document.querySelector("#watch-checks");
  let slug = "";
  let generation = 0;
  let timer;
  let lastUpdate = "";
  const route = path => "cases/" + encodeURIComponent(slug) + "/" + path;

  function renderHealth(health) {
    const checks = health?.checks || [];
    const count = status => checks.filter(row => row.status === status).length;
    const partial = checks.some(row => row.status !== "completed");
    coverage.dataset.error = String(partial);
    coverage.textContent = checks.length ? [
      partial ? "Incomplete" : "Finished", `${count("completed")} completed`,
      `${count("failed")} failed`, `${count("skipped")} skipped`
    ].join(" · ") : health ? "No checks recorded this cycle" : "No cycle data";
    const problem = health?.storage === "pending" || ["failed", "unknown", "pending"].includes(health?.webhook);
    delivery.dataset.error = String(problem);
    delivery.textContent = health && health.storage !== "none" ?
      `Local log ${health.storage} · Webhook ${health.webhook}` +
      (health.last_saved_at && health.storage === "saved" ? " · " + new Date(health.last_saved_at).toLocaleString() : "") :
      "No delivery data";
    const successes = health?.last_success || {};
    const rows = new Map(Object.keys(successes).map(key => [key, "previous cycle"]));
    for (const row of checks) rows.set(row.check + " " + row.target, row.status);
    details.hidden = !rows.size;
    const list = details.querySelector("ul");
    list.replaceChildren();
    for (const [key, outcome] of rows) {
      const last = successes[key] ? new Date(successes[key]).toLocaleString() : "never";
      const item = node("li", `${key} · ${outcome} · Last success ${last}`);
      item.dataset.error = String(["failed", "skipped"].includes(outcome));
      list.append(item);
    }
    return partial || problem;
  }

  function render(data) {
    const active = Boolean(data?.active);
    const alerts = Array.isArray(data?.alerts) ? data.alerts : [];
    const state = data?.state && typeof data.state === "object" ? data.state : null;
    start.disabled = active;
    stop.disabled = !active;
    const degraded = renderHealth(state?.health);
    status.dataset.state = degraded ? "failed" : active ? "running" : "idle";
    const summaryParts = [active ? "Watching" : "Idle"];
    if (degraded) summaryParts.push("Review watch checks and delivery");
    if (state?.known_hosts?.length) summaryParts.push(`${state.known_hosts.length} known host(s)`);
    if (alerts.length) summaryParts.push(`${alerts.length} recent alert(s)`);
    if (state?.updated_at) summaryParts.push(`updated ${String(state.updated_at).slice(11, 19)} UTC`);
    status.textContent = summaryParts.join(" | ");

    feed.replaceChildren();
    if (!alerts.length) {
      const empty = node("li");
      empty.className = "activity-row";
      empty.append(node("span", "No continuous watch alerts yet."));
      feed.append(empty);
    } else {
      for (const alert of alerts.slice(0, 50)) {
        const item = node("li");
        item.className = "activity-row";
        item.dataset.kind = alert.type || "alert";
        if (alert.type === "leaked_credential" || alert.type === "force_pushed_commit") item.dataset.error = "true";
        const tag = node("span", alert.type || "alert");
        tag.className = "activity-tag";
        const target = [alert.target || alert.repo || "", alert.secret_type || "", alert.masked_preview || "",
          alert.file || ""].filter(Boolean).join(" · ");
        item.append(node("time", String(alert.at || "").slice(11, 19)), tag, node("span", target || "event recorded"));
        feed.append(item);
      }
    }
    if (lastUpdate && state?.updated_at && lastUpdate !== state.updated_at) changed?.();
    lastUpdate = state?.updated_at || "";
  }

  async function poll() {
    const turn = generation;
    if (!slug) return;
    try {
      const data = await api(route("watch"));
      if (turn === generation) render(data);
    } catch (error) {
      if (turn === generation) {
        status.textContent = "Watch status unavailable: " + error.message;
        renderHealth(null);
        coverage.textContent = delivery.textContent = "Status unavailable";
      }
    }
  }

  form.addEventListener("submit", async event => {
    event.preventDefault();
    if (!slug) return;
    start.disabled = true;
    status.textContent = "Starting continuous watcher...";
    try {
      await api(route("watch"), {
        domain: domain.value.trim(),
        org: org.value.trim(),
        mode: mode.value,
        interval: Number(interval.value) || 60,
        auto_sweep: auto_sweep.checked,
        webhook_url: webhook_url.value.trim(),
      });
    } catch (error) {
      status.dataset.state = "failed";
      status.textContent = error.message;
      start.disabled = false;
      return;
    }
    poll();
  });

  stop.addEventListener("click", async () => {
    if (!slug) return;
    stop.disabled = true;
    try {
      await api(route("watch/stop"), {});
      status.textContent = "Stopping watcher...";
    } catch (error) {
      status.textContent = error.message;
    }
    poll();
  });

  return next => {
    if (next === slug) return;
    generation++;
    slug = next;
    lastUpdate = "";
    renderHealth(null);
    feed.replaceChildren();
    clearInterval(timer);
    if (!slug) return;
    poll();
    timer = setInterval(poll, 5000);
  };
}
