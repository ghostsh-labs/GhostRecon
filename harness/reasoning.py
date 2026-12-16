
"""Run one proposal-only reasoning turn over the masked case."""

import http.client
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from . import planner_context
from .secrets import digest, scrub
from .state import encoded

PRESETS = {
    "attack-surface": ("Map the recorded public footprint", "corp-footprint-passive"),
    "leak-hunt": ("Triage evidence from authorized source material", "github-secret-recon"),
    "ioc-pivot": ("Correlate a recorded incident indicator", "infra-pivot-cti"),
    "kali-passive": ("Review passive asset evidence", "kali-passive-enum"),
    "kali-active": ("Fingerprint a scope-approved HTTPS host", "kali-active-fingerprint"),
    "passive-footprint-chain": ("Correlate historical footprint evidence", "passive-footprint-chain"),
    "cloud-and-code-leaks": ("Review supplied cloud and repository exposure evidence", "cloud-and-code-leaks"),
    "brand-and-domain-monitoring": ("Review reported lookalikes and DNS posture", "brand-and-domain-monitoring"),
    "ioc-and-stix-correlation": ("Correlate observed indicators with case evidence", "ioc-and-stix-correlation"),
    "active-surface-verification": ("Verify one approved HTTPS asset", "active-surface-verification"),
}
INTENTS = {"footprint", "ownership", "historical_resolution", "exposure_triage", "infrastructure_overlap"}
RELATIONSHIPS = {"shared_infrastructure", "possible_ownership", "possible_alias"}
START = "<<<GHOSTRECON_STATE_PATCH>>>"
END = "<<<END>>>"
TURN_BYTES = 24 * 1024
API_TURN_BYTES = 96 * 1024
TURN_SECONDS = 180
MAX_RESPONSE_BYTES = 64 * 1024
MAX_STREAM_BYTES = 2 * 1024 * 1024
CLI_ENGINES = ("agy", "claude", "codex")
API_ENGINES = ("anthropic-api", "gemini-api", "openai-api", "ollama")
ENGINES = (*CLI_ENGINES, *API_ENGINES)
AGY_EFFORTS = frozenset({"none", "low", "medium", "high", "xhigh", "max"})
MODEL_RE = re.compile(r"^[A-Za-z0-9._:/-]{2,80}$")
KEY_ENV_MAP = {
    "gemini-api": ("GEMINI_API_KEY", "GOOGLE_API_KEY"),
    "anthropic-api": ("ANTHROPIC_API_KEY",),
    "openai-api": ("OPENAI_API_KEY",),
}
ENGINE_META = {
    "agy": ("Antigravity CLI (agy)", "cli",
            ["gemini-4-hydrogen-medium", "gemini-4-hydrogen-low", "claude-sonnet-5-5-low", "gemini-4-carbon-low"]),
    "claude": ("Claude Code CLI", "cli", ["sonnet", "opus", "haiku"]),
    "codex": ("OpenAI Codex CLI", "cli", ["o4-mini", "gpt-4.1"]),
    "gemini-api": ("Gemini API", "api", ["gemini-2.5-pro", "gemini-2.5-flash"]),
    "anthropic-api": ("Anthropic API", "api", ["claude-sonnet-4-5", "claude-haiku-4-5"]),
    "openai-api": ("OpenAI API", "api", ["gpt-4.1", "gpt-4.1-mini", "o4-mini"]),
    "ollama": ("Local Ollama", "api", ["qwen2.5:14b", "llama3.3:70b", "deepseek-r1:14b"]),
}


def settings_path():
    override = os.getenv("GHOSTRECON_SETTINGS_FILE", "").strip()
    if override:
        return Path(override)
    if os.name == "nt":
        base = Path(os.getenv("APPDATA") or (Path.home() / "AppData" / "Roaming"))
        return base / "ghostrecon" / "settings.json"
    base = Path(os.getenv("XDG_CONFIG_HOME") or (Path.home() / ".config"))
    return base / "ghostrecon" / "settings.json"


def load_settings():
    path = settings_path()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return raw if isinstance(raw, dict) else {}


def _validate_model(value, label="model"):
    value = str(value or "").strip()
    if value and not MODEL_RE.fullmatch(value):
        raise ValueError(f"Invalid {label} identifier")
    return value


def _validate_ollama_url(raw_url):
    raw_url = str(raw_url or "").strip()
    if not raw_url:
        return ""
    parts = urlsplit(raw_url)
    host = (parts.hostname or "").lower()
    if parts.scheme not in {"http", "https"} or not host:
        raise ValueError("Invalid Ollama URL")
    if host not in {"127.0.0.1", "localhost", "::1"} and os.getenv("GHOSTRECON_ALLOW_REMOTE_LLM") != "1":
        raise ValueError("Ollama URL must use loopback (127.0.0.1/localhost) unless GHOSTRECON_ALLOW_REMOTE_LLM=1")
    return raw_url


def save_settings(patch):
    if not isinstance(patch, dict):
        raise ValueError("Settings payload must be a JSON object")
    current = load_settings()
    if "engine" in patch:
        eng = str(patch["engine"] or "").strip()
        if eng and eng not in ENGINES:
            raise ValueError(f"Unknown reasoning engine: {eng}")
        if eng:
            current["engine"] = eng
        else:
            current.pop("engine", None)
    if "model" in patch:
        val = _validate_model(patch["model"], "model")
        if val:
            current["model"] = val
        else:
            current.pop("model", None)
    if "fallback_model" in patch:
        val = _validate_model(patch["fallback_model"], "fallback_model")
        if val:
            current["fallback_model"] = val
        else:
            current.pop("fallback_model", None)
    if "effort" in patch:
        val = str(patch["effort"] or "").strip().lower()
        if val and val not in AGY_EFFORTS:
            raise ValueError("Invalid reasoning effort value")
        if val:
            current["effort"] = val
        else:
            current.pop("effort", None)
    if "ollama_url" in patch:
        val = _validate_ollama_url(patch["ollama_url"])
        if val:
            current["ollama_url"] = val
        else:
            current.pop("ollama_url", None)
    if "api_keys" in patch:
        if not isinstance(patch["api_keys"], dict):
            raise ValueError("api_keys must be a JSON object")
        stored_keys = dict(current.get("api_keys") or {})
        for engine_id, raw_key in patch["api_keys"].items():
            if engine_id not in KEY_ENV_MAP:
                raise ValueError(f"API key is not applicable for engine: {engine_id}")
            if raw_key is None:
                continue
            val = str(raw_key).strip()
            if not val:
                stored_keys.pop(engine_id, None)
            else:
                if len(val) > 512 or any(ord(c) < 33 for c in val):
                    raise ValueError(f"Invalid API key format for {engine_id}")
                stored_keys[engine_id] = val
        if stored_keys:
            current["api_keys"] = stored_keys
        else:
            current.pop("api_keys", None)
    path = settings_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    text = json.dumps(current, indent=2, ensure_ascii=True) + "\n"
    if os.name == "nt":
        tmp.write_text(text, encoding="utf-8")
    else:
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
    os.replace(tmp, path)
    return public_settings(current)


def _api_key_for(engine, settings=None):
    for var in KEY_ENV_MAP.get(engine, ()):
        val = os.getenv(var, "").strip()
        if val:
            return val
    data = settings if settings is not None else load_settings()
    stored = (data.get("api_keys") or {}).get(engine, "")
    return str(stored).strip() if stored else ""


def public_settings(settings=None):
    data = settings if settings is not None else load_settings()
    env_engine = os.getenv("GHOSTRECON_ENGINE", "").strip()
    active_engine = env_engine if env_engine in ENGINES else (
        data.get("engine") if data.get("engine") in ENGINES else default_engine()
    )
    return {
        "engine": active_engine,
        "model": os.getenv("GHOSTRECON_MODEL", "").strip() or str(data.get("model") or ""),
        "fallback_model": os.getenv("GHOSTRECON_FALLBACK_MODEL", "").strip() or str(data.get("fallback_model") or ""),
        "effort": os.getenv("GHOSTRECON_EFFORT", "").strip().lower() or str(data.get("effort") or ""),
        "ollama_url": os.getenv("GHOSTRECON_LLM_URL", "").strip() or str(data.get("ollama_url") or "http://127.0.0.1:11434/api/chat"),
        "configured_keys": {eng: bool(_api_key_for(eng, data)) for eng in KEY_ENV_MAP},
    }


def engine_capabilities():
    data = load_settings()
    items = []
    for eng in ENGINES:
        label, kind, models = ENGINE_META[eng]
        if kind == "cli":
            found = shutil.which(eng)
            items.append({
                "id": eng,
                "label": label,
                "kind": "cli",
                "available": bool(found),
                "detail": Path(found).name if found else f"{eng} CLI not on PATH",
                "suggested_models": models,
            })
        elif eng == "ollama":
            url = os.getenv("GHOSTRECON_LLM_URL", "").strip() or str(data.get("ollama_url") or "http://127.0.0.1:11434/api/chat")
            items.append({
                "id": eng,
                "label": label,
                "kind": "api",
                "available": True,
                "detail": url,
                "suggested_models": models,
            })
        else:
            has_key = bool(_api_key_for(eng, data))
            items.append({
                "id": eng,
                "label": label,
                "kind": "api",
                "available": has_key,
                "detail": "API key configured" if has_key else f"Set {KEY_ENV_MAP[eng][0]} or save in UI",
                "suggested_models": models,
            })
    return {"engines": items, "settings": public_settings(data)}


def default_engine():
    """Default reasoning engine from GHOSTRECON_ENGINE, saved settings, or auto-detected CLI."""
    chosen = os.getenv("GHOSTRECON_ENGINE", "").strip()
    if chosen in ENGINES:
        return chosen
    saved = str(load_settings().get("engine") or "").strip()
    if saved in ENGINES:
        return saved
    return "claude"


def turn_bytes(engine="claude"):
    """Maximum serialized prompt bytes for the selected reasoning engine."""
    return API_TURN_BYTES if engine in API_ENGINES else TURN_BYTES


def context(db, root, mode, passive, active, preset=None, focus=None):
    playbook = None
    if preset:
        objective, skill = PRESETS[preset]
        playbook = (root / "skills" / (skill + ".md")).read_text(encoding="utf-8")
        db.record("objectives", {"preset": preset, "objective": objective, "skill": skill})
    return {
        "instructions": (root / "prompts" / "planner_system.md").read_text(encoding="utf-8"),
        "mode": mode,
        "sources": {"passive": sorted(passive), "active": sorted(active) if mode == "active" else []},
        "intents": sorted(INTENTS),
        "relationships": sorted(RELATIONSHIPS),
        "playbook": playbook,
        "state": planner_context.project(db, focus),
    }


def _http_post_json(scheme, host, port, path, headers, body):
    conn_cls = http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection
    kwargs = {"timeout": TURN_SECONDS}
    if scheme == "https":
        kwargs["context"] = ssl.create_default_context()
    raw_body = json.dumps(body, ensure_ascii=True).encode("ascii")
    with conn_cls(host, port, **kwargs) as conn:
        conn.request("POST", path, body=raw_body, headers={"Content-Type": "application/json", **headers})
        with conn.getresponse() as resp:
            data = resp.read(MAX_RESPONSE_BYTES * 2 + 1)
            status = resp.status
    if status < 200 or status >= 300:
        detail = scrub(data[:400].decode("utf-8", errors="replace").strip())[:200] or f"HTTP {status}"
        raise ValueError(f"Reasoning API {host} returned HTTP {status}: {detail}")
    if len(data) > MAX_RESPONSE_BYTES * 2:
        raise ValueError("Reasoning API exceeded response size limit")
    return json.loads(data.decode("utf-8"))


def _resolve_model(engine, explicit_model=None, settings=None):
    if explicit_model:
        return _validate_model(explicit_model, "model")
    env_model = os.getenv("GHOSTRECON_MODEL", "").strip()
    if env_model:
        return _validate_model(env_model, "GHOSTRECON_MODEL")
    data = settings if settings is not None else load_settings()
    saved_model = str(data.get("model") or "").strip()
    saved_engine = str(data.get("engine") or "").strip()
    if saved_model and (not saved_engine or saved_engine == engine):
        return _validate_model(saved_model, "model")
    return ""


def _invoke_api(engine, payload, *, model=None):
    prompt_text = payload.decode("ascii")
    settings = load_settings()
    model_override = _resolve_model(engine, model, settings)

    if engine == "anthropic-api":
        key = _api_key_for("anthropic-api", settings)
        if not key:
            raise ValueError("Set ANTHROPIC_API_KEY (or save it in Engine Settings) for the anthropic-api engine")
        chosen_model = model_override or "claude-sonnet-4-5"
        resp = _http_post_json(
            "https", "api.anthropic.com", 443, "/v1/messages",
            {"x-api-key": key, "anthropic-version": "2023-06-01"},
            {"model": chosen_model, "max_tokens": 4096, "temperature": 0.1,
             "messages": [{"role": "user", "content": prompt_text}]},
        )
        blocks = resp.get("content") if isinstance(resp, dict) else None
        text = "".join(item.get("text", "") for item in (blocks or [])
                       if isinstance(item, dict) and item.get("type") == "text")
    elif engine == "gemini-api":
        key = _api_key_for("gemini-api", settings)
        if not key:
            raise ValueError("Set GEMINI_API_KEY (or save it in Engine Settings) for the gemini-api engine")
        chosen_model = model_override or "gemini-2.5-pro"
        resp = _http_post_json(
            "https", "generativelanguage.googleapis.com", 443, f"/v1beta/models/{chosen_model}:generateContent",
            {"x-goog-api-key": key},
            {"contents": [{"role": "user", "parts": [{"text": prompt_text}]}],
             "generationConfig": {"temperature": 0.1, "maxOutputTokens": 4096}},
        )
        candidates = resp.get("candidates") if isinstance(resp, dict) else None
        parts = (((candidates or [{}])[0]).get("content") or {}).get("parts") or []
        text = "".join(part.get("text", "") for part in parts if isinstance(part, dict))
    elif engine == "openai-api":
        key = _api_key_for("openai-api", settings)
        if not key:
            raise ValueError("Set OPENAI_API_KEY (or save it in Engine Settings) for the openai-api engine")
        chosen_model = model_override or "gpt-4.1"
        resp = _http_post_json(
            "https", "api.openai.com", 443, "/v1/chat/completions",
            {"Authorization": f"Bearer {key}"},
            {"model": chosen_model, "temperature": 0.1, "max_tokens": 4096,
             "messages": [{"role": "user", "content": prompt_text}]},
        )
        choices = resp.get("choices") if isinstance(resp, dict) else None
        text = str((((choices or [{}])[0]).get("message") or {}).get("content") or "")
    elif engine == "ollama":
        raw_url = (os.getenv("GHOSTRECON_LLM_URL", "").strip()
                   or str(settings.get("ollama_url") or "").strip()
                   or "http://127.0.0.1:11434/api/chat")
        _validate_ollama_url(raw_url)
        parts = urlsplit(raw_url)
        host = (parts.hostname or "").lower()
        port = parts.port or (443 if parts.scheme == "https" else 80)
        path = (parts.path or "/api/chat") + (f"?{parts.query}" if parts.query else "")
        chosen_model = model_override or "qwen2.5:14b"
        body = {"model": chosen_model, "stream": False, "messages": [{"role": "user", "content": prompt_text}]}
        resp = _http_post_json(parts.scheme, host, port, path, {}, body)
        if isinstance(resp, dict) and isinstance(resp.get("message"), dict):
            text = str(resp["message"].get("content") or "")
        else:
            choices = resp.get("choices") if isinstance(resp, dict) else None
            text = str((((choices or [{}])[0]).get("message") or {}).get("content") or "")
    else:
        raise ValueError(f"Unknown reasoning engine: {engine}")

    encoded_out = text.encode("utf-8")
    if len(encoded_out) > MAX_RESPONSE_BYTES:
        raise ValueError("Reasoning engine exceeded the 64 KiB response limit")
    return text


def _run_agy_once(executable, payload, *, model="", effort=""):
    options = [
        "--input-format", "stream-json",
        "--output-format", "stream-json",
        "--disable-slash-commands",
        "--mode", "plan",
        "--sandbox",
        "--print-timeout", f"{TURN_SECONDS}s",
    ]
    if model:
        options.extend(["--model", _validate_model(model, "GHOSTRECON_MODEL")])
    if effort:
        if effort not in AGY_EFFORTS:
            raise ValueError("Invalid GHOSTRECON_EFFORT value")
        options.extend(["--effort", effort])
    stream_input = (json.dumps(
        {"event": "user", "message": {"content": payload.decode("ascii")}},
        ensure_ascii=True,
    ) + "\n").encode("ascii")
    env = None
    if (sys.platform.startswith("linux")
            and not os.getenv("SSH_CONNECTION")
            and not os.getenv("DISPLAY")
            and not os.getenv("WAYLAND_DISPLAY")):
        token_file = Path.home() / ".gemini" / "antigravity-cli" / "antigravity-oauth-token-unified"
        if token_file.is_file():
            env = {**os.environ, "SSH_CONNECTION": "1"}
    with tempfile.TemporaryDirectory(prefix="ghostrecon-turn-") as cwd:
        result = subprocess.run([executable, *options], cwd=cwd, input=stream_input, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, env=env, timeout=TURN_SECONDS + 15, check=False)
    if len(result.stdout) > MAX_STREAM_BYTES:
        raise ValueError("Reasoning engine agy exceeded the stream output limit")
    terminal = None
    for raw_line in result.stdout.decode("utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(event, dict) and event.get("event") == "result" and isinstance(event.get("result"), dict):
            terminal = event["result"]
    if terminal is not None:
        if terminal.get("status") != "SUCCESS":
            detail = scrub(str(terminal.get("error") or terminal.get("status") or "unknown error").strip())[:200]
            raise ValueError(f"Reasoning engine agy failed: {detail}")
        text = str(terminal.get("response") or "")
        if len(text.encode("utf-8")) > MAX_RESPONSE_BYTES:
            raise ValueError("Reasoning engine exceeded the 64 KiB response limit")
        return text
    if result.returncode:
        lines = result.stderr[-2048:].decode("utf-8", errors="replace").strip().splitlines()
        detail = scrub(lines[-1])[:200] if lines else "no diagnostic output"
        raise ValueError(f"Reasoning engine agy exited with status {result.returncode}: {detail}")
    raise ValueError("Reasoning engine agy returned no result event")


def _retryable_agy_error(message):
    low = str(message).lower()
    return any(needle in low for needle in (
        "content safety", "blocked by", "safety filter", "rate limit", "quota", "temporarily unavailable", "overloaded",
    ))


def _invoke_agy(executable, payload, *, model=None):
    settings = load_settings()
    primary = _resolve_model("agy", model, settings)
    effort = os.getenv("GHOSTRECON_EFFORT", "").strip().lower() or str(settings.get("effort") or "").strip().lower()
    fallback = (os.getenv("GHOSTRECON_FALLBACK_MODEL", "").strip()
                or str(settings.get("fallback_model") or "").strip())
    if fallback:
        fallback = _validate_model(fallback, "GHOSTRECON_FALLBACK_MODEL")
    try:
        return _run_agy_once(executable, payload, model=primary, effort=effort)
    except ValueError as err:
        if fallback and fallback != primary and _retryable_agy_error(err):
            return _run_agy_once(executable, payload, model=fallback, effort=effort)
        raise


def invoke(engine, snapshot, *, model=None):
    payload = json.dumps(snapshot, ensure_ascii=True).encode("ascii")
    if len(payload) > turn_bytes(engine):
        raise ValueError("Reasoning context exceeds the turn limit")
    if engine in API_ENGINES:
        return _invoke_api(engine, payload, model=model)
    executable = shutil.which(engine)
    if not executable:
        raise ValueError("Selected reasoning engine is unavailable")
    if engine == "agy":
        return _invoke_agy(executable, payload, model=model)
    resolved_model = _resolve_model(engine, model)
    if engine == "claude":
        options = ["-p", "--restricted", "--strict-mcp-config", "--no-chrome", "--tools", "",
                   "--no-session-persistence"]
        if resolved_model:
            options.extend(["--model", resolved_model])
    else:
        options = ["exec", "--ephemeral", "--skip-git-repo-check", "--sandbox", "read-only",
                   "--disable", "shell_tool", "--disable", "plugins", "--disable", "multi_agent_v2",
                   "--disable", "hooks", "--disable", "apps", "--disable", "unified_exec",
                   "-c", 'approval_policy="never"', "-c", 'web_search="disabled"',
                   "-c", "mcp_servers={}", "-"]
        if resolved_model:
            options = ["--model", resolved_model, *options]
    with tempfile.TemporaryDirectory(prefix="ghostrecon-turn-") as cwd:
        result = subprocess.run([executable, *options], cwd=cwd, input=payload, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=TURN_SECONDS, check=False)
    if result.returncode:
        lines = result.stderr[-2048:].decode("utf-8", errors="replace").strip().splitlines()
        detail = scrub(lines[-1])[:200] if lines else "no diagnostic output"
        raise ValueError(f"Reasoning engine {engine} exited with status {result.returncode}: {detail}")
    if len(result.stdout) > MAX_RESPONSE_BYTES:
        raise ValueError("Reasoning engine exceeded the 64 KiB response limit")
    return result.stdout.decode("utf-8")


def test_engine(engine, *, model=None):
    if engine not in ENGINES:
        raise ValueError(f"Unknown reasoning engine: {engine}")
    reply = invoke(engine, {"instructions": "Reply with ONLY the word READY"}, model=model)
    return {
        "ok": True,
        "engine": engine,
        "model": _resolve_model(engine, model),
        "reply": scrub(reply.strip())[:120],
    }


def shape(value, keys):
    if not isinstance(value, dict) or value.keys() != set(keys):
        raise ValueError("Invalid reasoning patch shape")
    return value


def rows(value):
    if not isinstance(value, list) or len(value) > 8:
        raise ValueError("Invalid or oversized reasoning patch list")
    return value


def apply(db, text, validate):
    """Validate the entire proposal before modifying the graph."""
    pattern = re.escape(START) + r"\s*(.*?)\s*" + re.escape(END)
    blocks = re.findall(pattern, text, re.DOTALL)
    if len(blocks) != 1 or text.count(START) != 1 or text.count(END) != 1:
        raise ValueError("Expected one reasoning patch block")
    patch = shape(json.loads(blocks[0]), ("pivot_intents", "correlations", "next"))
    planner = db.planner
    updates = []
    artifacts = []
    tasks = []
    for item in rows(patch["pivot_intents"]):
        item = shape(item, ("pivot", "intent"))
        if item["pivot"] not in planner["pivots"] or item["intent"] not in INTENTS:
            raise ValueError("Unknown pivot or intent")
        updates.append((item["pivot"], item["intent"]))
    for item in rows(patch["correlations"]):
        item = shape(item, ("pivot", "related", "relationship"))
        if (item["pivot"] not in planner["pivots"] or item["related"] not in planner["artifacts"]
                or item["relationship"] not in RELATIONSHIPS):
            raise ValueError("Invalid correlation reference")
        artifacts.append({**item, "confidence": "inferred"})
    for item in rows(patch["next"]):
        item = shape(item, ("seed", "source", "mode"))
        if item["seed"] not in planner["seeds"]:
            raise ValueError("Unknown seed reference")
        value = planner["seeds"][item["seed"]]
        validate(item["mode"], item["source"], value["kind"], value["value"])
        tasks.append(item)

    planner["intent_updates"].update(updates)
    artifact_ids = [db.record("artifacts", item) for item in artifacts]
    task_ids = []
    for item in tasks:
        uid = digest(encoded(item))
        planner["tasks"].setdefault(uid, {**item, "status": "queued"})
        task_ids.append(uid)
    return {"updated_intents": len(updates), "inferred_artifacts": artifact_ids, "tasks": task_ids}
