
"""Run one proposal-only reasoning turn over the masked case."""

import json
import re
import shutil
import subprocess
import tempfile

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
TURN_SECONDS = 180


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


def invoke(engine, snapshot):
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
    payload = json.dumps(snapshot, ensure_ascii=True).encode("ascii")
    if len(payload) > TURN_BYTES:
        raise ValueError("Reasoning context exceeds the turn limit")
    with tempfile.TemporaryDirectory(prefix="ghostrecon-turn-") as cwd:
        result = subprocess.run([executable, *options], cwd=cwd, input=payload, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=TURN_SECONDS, check=False)
    if result.returncode:
        lines = result.stderr[-2048:].decode("utf-8", errors="replace").strip().splitlines()
        detail = scrub(lines[-1])[:200] if lines else "no diagnostic output"
        raise ValueError(f"Reasoning engine {engine} exited with status {result.returncode}: {detail}")
    if len(result.stdout) > 64 * 1024:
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
