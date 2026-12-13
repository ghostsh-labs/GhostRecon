
import {node} from "./lineage-graph.js";

const titles = {running: "Running", completed: "Completed", stopped: "Stopped", failed: "Failed"};

function pretty(text) {
  try {
    return JSON.stringify(JSON.parse(text), null, 2);
  } catch {
    return text;
  }
}

// Recon sweep controls, live activity feed (SSE), transcripts and read-only Ask.
export function bindSweep({form, status, feed, transcripts, inspector, askForm, askScope, answer, api, select, changed}) {
  const {seed, kind, mode, engine, rounds, analyze, consent} = form.elements;
  const start = form.querySelector("[type=submit]");
  const until = form.querySelector("#sweep-until");
  const stop = form.querySelector("#sweep-stop");
  const consentLabel = form.querySelector("#sweep-consent");
  const scopeRules = document.querySelector("#scope-rules");
  const scopeForm = document.querySelector("#scope-form");
  const scopeWarning = document.querySelector("#scope-warning");
  let scope = {allow: [], exclude: []};
  let slug = "";
  let stream;
  let timer;
  let lastId = 0;
  let refreshTimer;
  let transcriptTimer;
  let askInvocation = 0;
  let generation = 0;
  const route = path => "cases/" + encodeURIComponent(slug) + "/" + path;

  function updateMode() {
    consentLabel.hidden = mode.value !== "active";
    consent.required = mode.value === "active";
    scopeWarning.hidden = mode.value !== "active" || scope.allow.length > 0;
  }

  function renderScope(data) {
    scope = {allow: data.allow || [], exclude: data.exclude || []};
    scopeRules.replaceChildren();
    if (!scope.allow.length && !scope.exclude.length) scopeRules.append(node("small", "Nothing authorized yet."));
    for (const [list, excluded] of [[scope.allow, false], [scope.exclude, true]]) {
      for (const rule of list) {
        const chip = node("span");
        chip.className = "scope-chip";
        chip.dataset.excluded = String(excluded);
        const remove = node("button", "×");
        remove.type = "button";
        remove.setAttribute("aria-label", `Remove ${rule}`);
        remove.onclick = () => editScope("remove", [rule], excluded);
        chip.append(node("span", (excluded ? "exclude " : "") + rule), remove);
        scopeRules.append(chip);
      }
    }
    updateMode();
  }

  async function loadScope() {
    const turn = generation;
    try {
      const data = await api(route("scope"));
      if (turn === generation) renderScope(data);
    } catch (error) {
      if (turn === generation) scopeRules.replaceChildren(node("small", error.message));
    }
  }

  async function editScope(action, rules, exclude) {
    try {
      renderScope(await api(route("scope"), {action, rules, exclude}));
      scopeForm.elements.rule.value = "";
    } catch (error) {
      scopeRules.append(node("small", " " + error.message));
    }
  }

  scopeForm.addEventListener("submit", event => {
    event.preventDefault();
    const rule = scopeForm.elements.rule.value.trim();
    if (rule) editScope("add", [rule], false);
  });
  document.querySelector("#scope-exclude").addEventListener("click", () => {
    const rule = scopeForm.elements.rule.value.trim();
    if (rule) editScope("add", [rule], true);
  });
  document.querySelector("#scope-root").addEventListener("click", () => {
    const root = seed.value.trim();
    if (!root) return seed.reportValidity();
    editScope("add", kind.value === "domain" ? [root, "*." + root] : [root], false);
  });
  mode.addEventListener("change", updateMode);
  updateMode();

  function line(row) {
    const item = node("li");
    item.className = "activity-row";
    item.dataset.kind = row.kind;
    if (row.is_error) item.dataset.error = "true";
    const tag = node("span", row.worker + "/" + row.kind);
    tag.className = "activity-tag";
    item.append(node("time", (row.at || "").slice(11, 19)), tag, node("span", row.summary));
    const ids = Array.isArray(row.artifact_ids) ? row.artifact_ids : [];
    if (ids.length || row.invocation_id) {
      item.classList.add("is-link");
      item.tabIndex = 0;
      item.title = ids.length ? "Select the recorded evidence" : "Open the transcript";
      item.onclick = () => ids.length ? select(ids[0]) : showInvocation(row.invocation_id);
      item.onkeydown = event => { if (event.key === "Enter") item.onclick(); };
    }
    feed.append(item);
    while (feed.children.length > 300) feed.firstChild.remove();
    feed.scrollTop = feed.scrollHeight;
  }

  function receive(row, live = true) {
    if (row.id <= lastId) return;
    lastId = row.id;
    line(row);
    if (!live) return;
    if (row.kind === "evidence" || row.kind === "analysis") {
      clearTimeout(refreshTimer);
      refreshTimer = setTimeout(changed, 1500);
    }
    if (["planner", "analyzer", "reviewer"].includes(row.worker)) {
      clearTimeout(transcriptTimer);
      transcriptTimer = setTimeout(loadTranscripts, 1000);
    }
    if (row.kind === "stop" || row.kind === "round") poll();
  }

  function connect() {
    stream?.close();
    if (!slug) return;
    stream = new EventSource("/api/stream?case=" + encodeURIComponent(slug) + "&after=" + lastId);
    stream.onmessage = event => receive(JSON.parse(event.data));
  }

  function render(state) {
    const run = state.run;
    const active = state.active;
    start.disabled = until.disabled = active;
    stop.disabled = !active;
    status.dataset.state = active ? "running" : state.stale ? "failed" : run?.state || "idle";
    if (!run) {
      status.textContent = active ? "Starting..." : "Idle | No sweep has run in this case";
      return;
    }
    if (!seed.value) {
      seed.value = run.seed_value;
      kind.value = run.seed_kind;
    }
    const progress = `round ${run.rounds}/${run.max_rounds} | ${run.tool_calls}/${run.max_tool_calls} tool calls | ` +
      `${run.new_artifacts} new artifacts | ${run.new_exposures} exposure leads`;
    if (active) status.textContent = `Running | ${run.mode} | ${progress}`;
    else if (state.stale) status.textContent = `Interrupted | sweep ${run.id} stopped reporting | ${progress}`;
    else status.textContent = `${titles[run.state] || run.state} | ${progress} | ${run.stop_reason}`;
  }

  async function poll() {
    const turn = generation;
    if (!slug) return;
    try {
      const state = await api(route("sweep"));
      if (turn === generation) render(state);
    } catch (error) {
      if (turn === generation) status.textContent = "Sweep status unavailable: " + error.message;
    }
  }

  async function launch(untilStop) {
    if (!form.reportValidity()) return;
    start.disabled = until.disabled = true;
    status.dataset.state = "running";
    status.textContent = "Starting...";
    try {
      await api(route("sweep"), {seed: seed.value.trim(), kind: kind.value, mode: mode.value,
        ...(engine?.value && engine.value !== "claude" ? {engine: engine.value} : {}),
        rounds: Number(rounds.value) || 10, tool_calls: 0, analyze: analyze.checked, until_stop: untilStop});
    } catch (error) {
      status.dataset.state = "failed";
      status.textContent = error.message;
    }
    poll();
  }

  form.addEventListener("submit", event => {
    event.preventDefault();
    launch(false);
  });
  until.addEventListener("click", () => launch(true));
  stop.addEventListener("click", async () => {
    stop.disabled = true;
    try {
      await api(route("sweep/stop"), {});
      status.textContent = "Stopping after the tools in flight finish...";
    } catch (error) {
      status.textContent = error.message;
    }
  });

  async function showInvocation(id) {
    try {
      const call = await api(route("invocations/" + id));
      const askButton = node("button", "Ask about this call");
      askButton.type = "button";
      askButton.onclick = () => {
        askInvocation = call.id;
        askScope.textContent = `(invocation ${call.id})`;
        askForm.elements.question.focus();
      };
      inspector.replaceChildren(
        node("strong", `Invocation ${call.id} | ${call.role}`),
        node("p", `${call.engine} | run ${call.run_id ?? "-"} round ${call.round} | ${call.started_at}`),
        node("p", "Input sent to the engine (credential-masked)"), node("pre", pretty(call.prompt_text)),
        node("p", call.error_text ? "Call failed" : "Model reply (credential-masked)"),
        node("pre", call.error_text || call.response_text), askButton);
    } catch (error) {
      inspector.replaceChildren(node("p", error.message));
    }
  }

  async function loadTranscripts() {
    const turn = generation;
    try {
      const calls = await api(route("invocations"));
      if (turn !== generation) return;
      transcripts.replaceChildren();
      if (!calls.length) transcripts.append(node("p", "No sweep transcripts yet."));
      for (const call of calls.slice(0, 30)) {
        const button = node("button");
        button.type = "button";
        button.className = "transcript-item";
        if (call.error_text) button.dataset.error = "true";
        button.append(node("strong", `#${call.id} ${call.role}`),
          node("small", `round ${call.round} | ${call.started_at.slice(11, 19)}${call.error_text ? " | failed" : ""}`));
        button.onclick = () => showInvocation(call.id);
        transcripts.append(button);
      }
    } catch (error) {
      if (turn === generation) transcripts.replaceChildren(node("p", error.message));
    }
  }

  askForm.addEventListener("submit", async event => {
    event.preventDefault();
    const button = askForm.querySelector("button");
    button.disabled = true;
    answer.dataset.error = "false";
    answer.textContent = "Asking the engine about the recorded transcripts...";
    try {
      const selectedEngine = engine?.value && engine.value !== "claude" ? {engine: engine.value} : {};
      const result = await api(route("ask"), {question: askForm.elements.question.value, invocation: askInvocation,
        ...selectedEngine});
      answer.textContent = result.answer + (result.cited.length ? `\n\nCited: invocation ${result.cited.join(", ")}` : "");
      loadTranscripts();
    } catch (error) {
      answer.dataset.error = "true";
      answer.textContent = error.message;
    } finally {
      button.disabled = false;
    }
  });

  return async next => {
    if (next === slug) return;
    generation++;
    slug = next;
    lastId = 0;
    askInvocation = 0;
    askScope.textContent = "(recent calls)";
    answer.textContent = "";
    feed.replaceChildren();
    seed.value = "";
    clearInterval(timer);
    stream?.close();
    if (!slug) return;
    const turn = generation;
    try {
      const rows = await api(route("activity?tail=150"));
      if (turn !== generation) return;
      rows.forEach(row => receive(row, false));
    } catch (error) {
      if (turn === generation) status.textContent = error.message;
    }
    connect();
    poll();
    loadScope();
    loadTranscripts();
    timer = setInterval(poll, 3000);
  };
}
