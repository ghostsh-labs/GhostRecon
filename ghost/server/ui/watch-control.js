
import {node} from "./lineage-graph.js";

// Continuous leak watch controls and live alerts feed (watch_state.json + alerts.jsonl).
export function bindWatch({form, status, feed, api, changed}) {
  if (!form || !status || !feed) return () => {};
  const {domain, org, mode, interval, auto_sweep, webhook_url} = form.elements;
  const start = form.querySelector("[type=submit]");
  const stop = form.querySelector("#watch-stop");
  let slug = "";
  let generation = 0;
  let timer;
  let lastCount = 0;
  const route = path => "cases/" + encodeURIComponent(slug) + "/" + path;

  function render(data) {
    const active = Boolean(data?.active);
    const alerts = Array.isArray(data?.alerts) ? data.alerts : [];
    const state = data?.state && typeof data.state === "object" ? data.state : null;
    start.disabled = active;
    stop.disabled = !active;
    status.dataset.state = active ? "running" : "idle";
    const summaryParts = [active ? "Watching" : "Idle"];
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
    if (alerts.length > lastCount && lastCount > 0) changed?.();
    lastCount = alerts.length;
  }

  async function poll() {
    const turn = generation;
    if (!slug) return;
    try {
      const data = await api(route("watch"));
      if (turn === generation) render(data);
    } catch (error) {
      if (turn === generation) status.textContent = "Watch status unavailable: " + error.message;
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
    lastCount = 0;
    clearInterval(timer);
    if (!slug) return;
    poll();
    timer = setInterval(poll, 5000);
  };
}
