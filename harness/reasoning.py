
"""Run one proposal-only reasoning turn over the masked case."""

import http.client
import json
import os
import re
import shutil
import ssl
import subprocess
import tempfile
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
CLI_ENGINES = ("claude", "codex")
API_ENGINES = ("anthropic-api", "gemini-api", "openai-api", "ollama")
ENGINES = (*CLI_ENGINES, *API_ENGINES)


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


def _invoke_api(engine, payload):
    prompt_text = payload.decode("ascii")
    model_override = os.getenv("GHOSTRECON_MODEL", "").strip()
    if model_override and not re.fullmatch(r"[A-Za-z0-9._:/-]{2,80}", model_override):
        raise ValueError("Invalid GHOSTRECON_MODEL identifier")

    if engine == "anthropic-api":
        key = os.getenv("ANTHROPIC_API_KEY", "").strip()
        if not key:
            raise ValueError("Set ANTHROPIC_API_KEY for the anthropic-api engine")
        model = model_override or "claude-sonnet-4-5"
        resp = _http_post_json(
            "https", "api.anthropic.com", 443, "/v1/messages",
            {"x-api-key": key, "anthropic-version": "2023-06-01"},
            {"model": model, "max_tokens": 4096, "temperature": 0.1,
             "messages": [{"role": "user", "content": prompt_text}]},
        )
        blocks = resp.get("content") if isinstance(resp, dict) else None
        text = "".join(item.get("text", "") for item in (blocks or [])
                       if isinstance(item, dict) and item.get("type") == "text")
    elif engine == "gemini-api":
        key = (os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY") or "").strip()
        if not key:
            raise ValueError("Set GEMINI_API_KEY or GOOGLE_API_KEY for the gemini-api engine")
        model = model_override or "gemini-2.5-pro"
        resp = _http_post_json(
            "https", "generativelanguage.googleapis.com", 443, f"/v1beta/models/{model}:generateContent",
            {"x-goog-api-key": key},
            {"contents": [{"role": "user", "parts": [{"text": prompt_text}]}],
             "generationConfig": {"temperature": 0.1, "maxOutputTokens": 4096}},
        )
        candidates = resp.get("candidates") if isinstance(resp, dict) else None
        parts = (((candidates or [{}])[0]).get("content") or {}).get("parts") or []
        text = "".join(part.get("text", "") for part in parts if isinstance(part, dict))
    elif engine == "openai-api":
        key = os.getenv("OPENAI_API_KEY", "").strip()
        if not key:
            raise ValueError("Set OPENAI_API_KEY for the openai-api engine")
        model = model_override or "gpt-4.1"
        resp = _http_post_json(
            "https", "api.openai.com", 443, "/v1/chat/completions",
            {"Authorization": f"Bearer {key}"},
            {"model": model, "temperature": 0.1, "max_tokens": 4096,
             "messages": [{"role": "user", "content": prompt_text}]},
        )
        choices = resp.get("choices") if isinstance(resp, dict) else None
        text = str((((choices or [{}])[0]).get("message") or {}).get("content") or "")
    elif engine == "ollama":
        raw_url = os.getenv("GHOSTRECON_LLM_URL", "").strip() or "http://127.0.0.1:11434/api/chat"
        parts = urlsplit(raw_url)
        host = (parts.hostname or "").lower()
        if parts.scheme not in {"http", "https"} or not host:
            raise ValueError("Invalid GHOSTRECON_LLM_URL")
        if host not in {"127.0.0.1", "localhost", "::1"} and os.getenv("GHOSTRECON_ALLOW_REMOTE_LLM") != "1":
            raise ValueError("ollama engine restricts GHOSTRECON_LLM_URL to loopback unless GHOSTRECON_ALLOW_REMOTE_LLM=1")
        port = parts.port or (443 if parts.scheme == "https" else 80)
        path = (parts.path or "/api/chat") + (f"?{parts.query}" if parts.query else "")
        model = model_override or "qwen2.5:14b"
        body = {"model": model, "stream": False, "messages": [{"role": "user", "content": prompt_text}]}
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


def invoke(engine, snapshot):
    payload = json.dumps(snapshot, ensure_ascii=True).encode("ascii")
    if len(payload) > turn_bytes(engine):
        raise ValueError("Reasoning context exceeds the turn limit")
    if engine in API_ENGINES:
        return _invoke_api(engine, payload)
    executable = shutil.which(engine)
    if not executable:
        raise ValueError("Selected reasoning engine is unavailable")
    if engine == "claude":
        options = ["-p", "--restricted", "--strict-mcp-config", "--no-chrome", "--tools", "",
                   "--no-session-persistence"]
    else:
        options = ["exec", "--ephemeral", "--skip-git-repo-check", "--sandbox", "read-only",
                   "--disable", "shell_tool", "--disable", "plugins", "--disable", "multi_agent_v2",
                   "--disable", "hooks", "--disable", "apps", "--disable", "unified_exec",
                   "-c", 'approval_policy="never"', "-c", 'web_search="disabled"',
                   "-c", "mcp_servers={}", "-"]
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
