
import {node} from "./lineage-graph.js";

const titles = {running: "Running", completed: "Completed", stopped: "Stopped", failed: "Failed", interrupted: "Interrupted"};

function pretty(text) {
  try {
    return JSON.stringify(JSON.parse(text), null, 2);
  } catch {
    return text;
  }
}

// Recon sweep controls, live activity feed (SSE), transcripts and read-only Ask.
export function bindSweep({form, status, feed, transcripts, inspector, askForm, askScope, answer, api, select, changed}) {
  const health = document.querySelector("#sweep-health");
  const {seed, kind, mode, goal, provider_kind: providerKind, engine, model, rounds, analyze, consent} = form.elements;
  const start = form.querySelector("[type=submit]");
  const until = form.querySelector("#sweep-until");
  const resume = form.querySelector("#sweep-resume");
  const stop = form.querySelector("#sweep-stop");
  const consentLabel = form.querySelector("#sweep-consent");
  const modelSuggestions = document.querySelector("#model-suggestions");
  const toolSummary = document.querySelector("#tool-summary");
  const toolPresets = document.querySelector("#tool-presets");
  const toolGrid = document.querySelector("#tool-grid");
  const engineSummary = document.querySelector("#engine-summary");
  const engineBadges = document.querySelector("#engine-badges");
  const engineSettingsForm = document.querySelector("#engine-settings-form");
  const engineTestBtn = document.querySelector("#engine-test-btn");
  const engineTestStatus = document.querySelector("#engine-test-status");
  const scopeRules = document.querySelector("#scope-rules");
  const scopeForm = document.querySelector("#scope-form");
  const scopeWarning = document.querySelector("#scope-warning");
  let scope = {allow: [], exclude: []};
  let caps = null;
  let selectedTools = new Set();
  let customToolsActive = false;
  let activePreset = "full_passive";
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
    updateToolSummary();
  }

  function updateModelSuggestions() {
    if (!modelSuggestions || !caps) return;
    const item = (caps.engines || []).find(e => e.id === engine.value);
    modelSuggestions.replaceChildren();
    for (const slugName of item?.suggested_models || []) {
      const opt = document.createElement("option");
      opt.value = slugName;
      modelSuggestions.append(opt);
    }
  }

  function applyProviderFilter() {
    if (!providerKind || !caps) return;
    const wanted = providerKind.value;
    const enginesList = caps.engines || [];
    const byId = new Map(enginesList.map(e => [e.id, e]));
    let firstVisible = "";
    let firstReady = "";
    for (const opt of engine.options) {
      const info = byId.get(opt.value);
      const show = wanted === "all" || info?.kind === wanted;
      opt.hidden = !show;
      opt.disabled = !show;
      if (show && !firstVisible) firstVisible = opt.value;
      if (show && info?.available && !firstReady) firstReady = opt.value;
    }
    const current = engine.selectedOptions[0];
    if (!current || current.disabled) {
      engine.value = firstReady || firstVisible || engine.value;
    }
    updateModelSuggestions();
  }

  function updateToolSummary() {
    if (!toolSummary || !caps) return;
    if (!customToolsActive) {
      const usableCount = (caps.tools || []).filter(t => t.available && (mode.value === "active" || t.tier === "passive")).length;
      toolSummary.textContent = `All ${usableCount} available ${mode.value} tools`;
      return;
    }
    const names = [...selectedTools];
    toolSummary.textContent = names.length
      ? `${names.length} selected (${names.slice(0, 5).join(", ")}${names.length > 5 ? "…" : ""})`
      : "No tools selected — pick at least one tool or preset";
  }

  function renderToolGrid() {
    if (!toolGrid || !caps) return;
    toolGrid.replaceChildren();
    for (const tool of caps.tools || []) {
      const label = document.createElement("label");
      label.className = "tool-item";
      label.title = tool.summary;
      if (!tool.available) label.dataset.unavailable = "true";
      const box = document.createElement("input");
      box.type = "checkbox";
      box.value = tool.name;
      box.checked = customToolsActive ? selectedTools.has(tool.name) : (tool.available && (mode.value === "active" || tool.tier === "passive"));
      box.addEventListener("change", () => {
        if (!customToolsActive) {
          selectedTools = new Set([...toolGrid.querySelectorAll("input:checked")].map(i => i.value));
          customToolsActive = true;
          activePreset = "";
          renderPresets();
        } else if (box.checked) {
          selectedTools.add(tool.name);
        } else {
          selectedTools.delete(tool.name);
        }
        updateToolSummary();
      });
      const badge = node("small", tool.available ? (tool.builtin ? "built-in" : tool.tier) : tool.reason);
      badge.className = "tool-badge";
      badge.dataset.tier = tool.available ? tool.tier : "missing";
      label.append(box, node("span", tool.name), badge);
      toolGrid.append(label);
    }
    updateToolSummary();
  }

  function renderPresets() {
    if (!toolPresets || !caps) return;
    toolPresets.replaceChildren();
    for (const [id, preset] of Object.entries(caps.presets || {})) {
      const btn = node("button", preset.label);
      btn.type = "button";
      btn.className = "preset-pill";
      if (activePreset === id) btn.dataset.active = "true";
      btn.onclick = () => {
        activePreset = id;
        if (preset.mode && mode.value !== preset.mode) {
          mode.value = preset.mode;
          updateMode();
        }
        if (id === "full_passive") {
          customToolsActive = false;
          selectedTools.clear();
        } else {
          customToolsActive = true;
          const availSet = new Set((caps.tools || []).filter(t => t.available).map(t => t.name));
          selectedTools = new Set((preset.tools || []).filter(name => availSet.has(name)));
        }
        renderPresets();
        renderToolGrid();
      };
      toolPresets.append(btn);
    }
  }

  function renderCapabilities(data, syncSelection = false) {
    caps = data;
    const settings = data.settings || {};
    const ready = (data.engines || []).filter(e => e.available);
    if (engineSummary) {
      const activeEng = settings.engine || engine.value;
      const parts = [`${ready.length} ready`];
      if (activeEng) parts.push(`default: ${activeEng}`);
      if (settings.model) parts.push(`model: ${settings.model}`);
      if (settings.fallback_model) parts.push(`fallback: ${settings.fallback_model}`);
      engineSummary.textContent = parts.join(" • ");
    }
    if (engineBadges) {
      engineBadges.replaceChildren();
      for (const item of data.engines || []) {
        const chip = node("span", `${item.id} ${item.available ? "✓" : "—"}`);
        chip.className = "engine-chip";
        chip.dataset.kind = item.kind;
        chip.dataset.ready = String(Boolean(item.available));
        chip.title = `${item.label} (${item.kind.toUpperCase()}): ${item.detail}`;
        engineBadges.append(chip);
      }
    }
    if (engineSettingsForm) {
      if (settings.engine) engineSettingsForm.elements.default_engine.value = settings.engine;
      engineSettingsForm.elements.default_model.value = settings.model || "";
      engineSettingsForm.elements.fallback_model.value = settings.fallback_model || "";
      engineSettingsForm.elements.effort.value = settings.effort || "";
      engineSettingsForm.elements.ollama_url.value = settings.ollama_url || "";
      const keys = settings.configured_keys || {};
      for (const engId of ["gemini-api", "anthropic-api", "openai-api"]) {
        const el = document.querySelector(`#key-state-${engId}`);
        if (el) {
          el.textContent = keys[engId] ? "configured ✓" : "not set";
          el.dataset.set = String(Boolean(keys[engId]));
        }
      }
    }
    if (syncSelection) {
      const preferred = settings.engine && (data.engines || []).some(e => e.id === settings.engine)
        ? settings.engine
        : (ready[0]?.id || engine.value);
      if (preferred) engine.value = preferred;
      if (settings.model && !model.value) model.value = settings.model;
    }
    applyProviderFilter();
    renderPresets();
    renderToolGrid();
  }

  async function loadCapabilities(syncSelection = false) {
    try {
      renderCapabilities(await api("capabilities"), syncSelection);
    } catch (error) {
      if (engineSummary) engineSummary.textContent = "Capabilities unavailable (" + error.message + ")";
    }
  }

  providerKind?.addEventListener("change", applyProviderFilter);
  engine?.addEventListener("change", updateModelSuggestions);
  document.querySelector("#tools-all")?.addEventListener("click", () => {
    if (!caps) return;
    customToolsActive = false;
    activePreset = mode.value === "active" ? "active_surface" : "full_passive";
    selectedTools.clear();
    renderPresets();
    renderToolGrid();
  });
  document.querySelector("#tools-builtin")?.addEventListener("click", () => {
    if (!caps) return;
    customToolsActive = true;
    activePreset = "";
    selectedTools = new Set((caps.tools || []).filter(t => t.builtin && t.available && (mode.value === "active" || t.tier === "passive")).map(t => t.name));
    renderPresets();
    renderToolGrid();
  });
  document.querySelector("#tools-clear")?.addEventListener("click", () => {
    customToolsActive = true;
    activePreset = "";
    selectedTools.clear();
    renderPresets();
    renderToolGrid();
  });

  engineSettingsForm?.addEventListener("submit", async event => {
    event.preventDefault();
    const f = engineSettingsForm.elements;
    const payload = {
      engine: f.default_engine.value,
      model: f.default_model.value.trim(),
      fallback_model: f.fallback_model.value.trim(),
      effort: f.effort.value,
      ollama_url: f.ollama_url.value.trim(),
    };
    const apiKeys = {};
    if (f.key_gemini.value.trim()) apiKeys["gemini-api"] = f.key_gemini.value.trim();
    if (f.key_anthropic.value.trim()) apiKeys["anthropic-api"] = f.key_anthropic.value.trim();
    if (f.key_openai.value.trim()) apiKeys["openai-api"] = f.key_openai.value.trim();
    if (Object.keys(apiKeys).length) payload.api_keys = apiKeys;
    engineTestStatus.dataset.error = "false";
    engineTestStatus.textContent = "Saving settings...";
    try {
      const updated = await api("settings", payload);
      f.key_gemini.value = f.key_anthropic.value = f.key_openai.value = "";
      renderCapabilities(updated, true);
      if (payload.model) model.value = payload.model;
      engineTestStatus.textContent = "Saved.";
    } catch (error) {
      engineTestStatus.dataset.error = "true";
      engineTestStatus.textContent = error.message;
    }
  });

  engineTestBtn?.addEventListener("click", async () => {
    engineTestBtn.disabled = true;
    engineTestStatus.dataset.error = "false";
    engineTestStatus.textContent = `Testing ${engine.value}...`;
    try {
      const res = await api("engine/test", {engine: engine.value, model: model?.value.trim() || ""});
      engineTestStatus.textContent = `OK (${res.engine}${res.model ? " / " + res.model : ""}): ${res.reply}`;
    } catch (error) {
      engineTestStatus.dataset.error = "true";
      engineTestStatus.textContent = error.message;
    } finally {
      engineTestBtn.disabled = false;
    }
  });

  loadCapabilities(true);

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
  window.addEventListener("ghostrecon:scope-changed", event => {
    if (!event.detail?.slug || event.detail.slug === slug) loadScope();
  });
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
    if (["planner", "analyzer", "reviewer", "strategist", "auditor"].includes(row.worker)) {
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
    const h = run?.health;
    const partial = state.stale || h?.degraded;
    health.dataset.error = String(Boolean(partial));
    health.textContent = h ? [
      partial ? "Incomplete" : active ? "In progress" : h.completed ? "Finished" : "No checks executed",
      `${h.completed} completed`, `${h.failed} failed`, `${h.skipped} skipped`,
      `${h.running} ${active ? "running" : "unfinished"}`, `${h.invalid_replies} invalid AI replies`,
      `${h.engine_errors} engine errors`
    ].join(" · ") : run ? "Coverage unavailable" : "No sweep recorded";
    start.disabled = until.disabled = active;
    stop.disabled = !active;
    const canResume = Boolean(!active && run && (state.stale || ["interrupted", "stopped", "completed", "failed"].includes(run.state)));
    if (resume) resume.disabled = !canResume;
    status.dataset.state = active ? "running" : state.stale ? "failed" : run?.state || "idle";
    if (!run) {
      status.textContent = active ? "Starting..." : "Idle | No sweep has run in this case";
      return;
    }
    if (!seed.value) {
      seed.value = run.seed_value;
      kind.value = run.seed_kind;
    }
    if (goal && !goal.value && run.goal) {
      goal.value = run.goal;
    }
    const progress = `round ${run.rounds}/${run.max_rounds} | ${run.tool_calls}/${run.max_tool_calls} tool calls | ` +
      `${run.new_artifacts} new artifacts | ${run.new_exposures} exposure leads`;
    if (active) status.textContent = `Running | ${run.mode} | ${progress}`;
    else if (state.stale) status.textContent = `Interrupted | sweep ${run.id} stopped reporting | ${progress}`;
    else if (partial && run.state === "completed") {
      status.dataset.state = "degraded";
      status.textContent = `Partial coverage | ${progress} | ${run.stop_reason}`;
    } else status.textContent = `${titles[run.state] || run.state} | ${progress} | ${run.stop_reason}`;
  }

  async function poll() {
    const turn = generation;
    if (!slug) return;
    try {
      const state = await api(route("sweep"));
      if (turn === generation) render(state);
    } catch (error) {
      if (turn === generation) {
        status.textContent = "Sweep status unavailable: " + error.message;
        health.textContent = "Coverage unavailable";
        health.dataset.error = "true";
      }
    }
  }

  async function launch(untilStop) {
    if (!form.reportValidity()) return;
    if (customToolsActive && selectedTools.size === 0) {
      status.dataset.state = "failed";
      status.textContent = "Select at least one tool under 'What to run' (or choose a preset).";
      return;
    }
    start.disabled = until.disabled = true;
    if (resume) resume.disabled = true;
    status.dataset.state = "running";
    status.textContent = "Starting...";
    try {
      await api(route("sweep"), {seed: seed.value.trim(), kind: kind.value, mode: mode.value,
        ...(goal?.value.trim() ? {goal: goal.value.trim()} : {}),
        ...(engine?.value ? {engine: engine.value} : {}),
        ...(model?.value.trim() ? {model: model.value.trim()} : {}),
        ...(customToolsActive ? {tools: [...selectedTools]} : {}),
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
  resume?.addEventListener("click", async () => {
    if (resume.disabled) return;
    start.disabled = until.disabled = resume.disabled = true;
    status.dataset.state = "running";
    status.textContent = "Resuming...";
    try {
      await api(route("sweep/resume"), {
        ...(engine?.value ? {engine: engine.value} : {}),
        ...(model?.value.trim() ? {model: model.value.trim()} : {}),
        rounds: Number(rounds.value) || 0,
        tool_calls: 0,
        until_stop: false,
      });
    } catch (error) {
      status.dataset.state = "failed";
      status.textContent = error.message;
    }
    poll();
  });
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
      const selectedEngine = engine?.value ? {engine: engine.value} : {};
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
    health.textContent = "Checking coverage…";
    lastId = 0;
    askInvocation = 0;
    askScope.textContent = "(recent calls)";
    answer.textContent = "";
    feed.replaceChildren();
    seed.value = "";
    if (goal) goal.value = "";
    if (resume) resume.disabled = true;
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
