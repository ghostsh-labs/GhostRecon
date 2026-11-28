#!/usr/bin/env python3
"""GhostBounty - terminal orchestrator for authorized bug bounty research.

Runs a disciplined, single-step planning loop over a LOCAL CLI reasoning engine
(`claude -p` by default, or `codex exec` with --engine codex) that you are already
authenticated to. No web UI, no API keys, no auto-submission. All state is flat JSON
under state/, and progress renders in a live `rich` terminal dashboard.

See ARCHITECTURE_FLOW.md for the full design and prompts/planner_system.md for the
turn contract. Scope is enforced against state/scope.json before the loop starts and
is the authorization boundary for the whole run.

    python ghostbounty.py --target app.example.com --objective "find authz gaps" --engine claude
    python ghostbounty.py --resume
    python ghostbounty.py --target example.com --objective "demo" --dry-run   # no engine call
"""
from __future__ import annotations

import argparse
import datetime as _dt
import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
STATE_DIR = ROOT / "state"
PROMPTS_DIR = ROOT / "prompts"
SKILLS_DIR = ROOT / "skills"
CLAUDE_SKILLS_DIR = ROOT / ".claude" / "skills"

SCOPE_PATH = STATE_DIR / "scope.json"
PLANNER_PATH = STATE_DIR / "planner.json"
FINDINGS_PATH = STATE_DIR / "findings.json"
TELEMETRY_PATH = STATE_DIR / "telemetry.log"
PLANNER_SYSTEM_PATH = PROMPTS_DIR / "planner_system.md"
ARCHITECTURE_PATH = ROOT / "ARCHITECTURE_FLOW.md"

DEFAULT_CODEX = os.environ.get("CODEX_BIN") or \
    r"C:\Users\kalik\AppData\Local\Programs\OpenAI\Codex\bin\codex.exe"
ENGINE_TIMEOUT = int(os.environ.get("GHOSTBOUNTY_TIMEOUT", "900"))

PATCH_START = "<<<GHOSTBOUNTY_STATE_PATCH>>>"
PATCH_END = "<<<END>>>"
_CLAUDE_SYSTEM = ("You are the GhostBounty planner. Follow the instructions in the message "
                  "exactly, stay strictly within the authorized scope, and end your reply with "
                  "exactly one JSON state-patch block as specified.")
_CODEX_REFUSAL = "flagged for possible cybersecurity"
TASK_STATES = ("queued", "active", "completed", "dead_end")


# --------------------------------------------------------------------------- #
# State I/O
# --------------------------------------------------------------------------- #
def load_json(path: Path, default):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default
    except Exception as exc:  # malformed state should fail loud, not silently reset
        raise SystemExit(f"GhostBounty: cannot parse {path}: {exc}")


def save_json(path: Path, obj) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(path).with_suffix(Path(path).suffix + ".tmp")
    tmp.write_text(json.dumps(obj, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)


def append_telemetry(iteration: int, line: str) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    stamp = _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with TELEMETRY_PATH.open("a", encoding="utf-8") as fh:
        fh.write(f"[{stamp}] iter {iteration}: {line}\n")


def tail_telemetry(n: int = 14) -> list[str]:
    try:
        lines = TELEMETRY_PATH.read_text(encoding="utf-8", errors="replace").splitlines()
    except FileNotFoundError:
        return []
    return lines[-n:]


# --------------------------------------------------------------------------- #
# Scope enforcement (the authorization boundary)
# --------------------------------------------------------------------------- #
def host_of(target: str) -> str:
    """Bare host from a domain or URL, lowercased, port and trailing dot stripped."""
    t = (target or "").strip()
    if "://" in t:
        t = t.split("://", 1)[1]
    t = t.split("/", 1)[0].split("@")[-1].split(":", 1)[0]
    return t.rstrip(".").lower()


def domain_matches(host: str, pattern: str) -> bool:
    pat = (pattern or "").strip().rstrip(".").lower()
    if not host or not pat:
        return False
    if pat.startswith("*."):
        base = pat[2:]
        return host == base or host.endswith("." + base)
    return host == pat


def validate_scope(target: str, scope: dict) -> tuple[bool, str]:
    """Hard gate. Returns (ok, reason). Must pass before the loop runs."""
    host = host_of(target)
    if not host:
        return False, "no target host given"
    if (scope.get("jurisdiction") or "").upper() != "US-ONLY":
        return False, (f"scope.json jurisdiction is {scope.get('jurisdiction')!r}, "
                       "expected 'US-ONLY' - refusing to run")
    domains = scope.get("in_scope_domains") or []
    if not any(domain_matches(host, p) for p in domains):
        return False, (f"'{host}' is not matched by in_scope_domains in state/scope.json. "
                       "Add it ONLY if you are authorized to test it, then rerun.")
    program = scope.get("program_name", "")
    if program.upper().startswith("EXAMPLE") and host not in ("example.com", "www.example.com") \
            and not host.endswith(".example.com"):
        return False, ("state/scope.json still holds the placeholder program. Set program_name "
                       "and in_scope_domains to a program you are authorized to test.")
    return True, f"{host} in scope for {program or 'program'}"


def path_in_scope(path: str, scope: dict) -> bool:
    """False if the path matches any out_of_scope_paths glob. Used to tag proposed actions."""
    for bad in scope.get("out_of_scope_paths") or []:
        if fnmatch.fnmatch(path or "", bad) or (path or "").startswith(bad):
            return False
    return True


# --------------------------------------------------------------------------- #
# Skills
# --------------------------------------------------------------------------- #
def _skill_candidates(name: str) -> list[Path]:
    n = (name or "").strip()
    return [
        SKILLS_DIR / f"{n}.md",
        CLAUDE_SKILLS_DIR / n / "SKILL.md",
        CLAUDE_SKILLS_DIR / f"{n}-hunting" / "SKILL.md",
    ]


def resolve_skill(name: str) -> tuple[str, Path | None]:
    for cand in _skill_candidates(name):
        if cand.is_file():
            return cand.read_text(encoding="utf-8", errors="replace"), cand
    return "", None


def available_skills() -> list[str]:
    names: set[str] = set()
    if SKILLS_DIR.is_dir():
        names.update(p.stem for p in SKILLS_DIR.glob("*.md") if p.stem.lower() != "readme")
    if CLAUDE_SKILLS_DIR.is_dir():
        for d in CLAUDE_SKILLS_DIR.iterdir():
            if (d / "SKILL.md").is_file():
                names.add(d.name[:-8] if d.name.endswith("-hunting") else d.name)
    return sorted(names)


# --------------------------------------------------------------------------- #
# Prompt building
# --------------------------------------------------------------------------- #
def _read_or_empty(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return ""


def build_turn_prompt(planner: dict, findings: dict, scope: dict, task: dict,
                      skill_text: str, skill_name: str, available: list[str]) -> str:
    system = _read_or_empty(PLANNER_SYSTEM_PATH)
    architecture = _read_or_empty(ARCHITECTURE_PATH)
    scope_view = {
        "program_name": scope.get("program_name"),
        "jurisdiction": scope.get("jurisdiction"),
        "in_scope_domains": scope.get("in_scope_domains"),
        "out_of_scope_paths": scope.get("out_of_scope_paths"),
        "rate_limit_rules": scope.get("rate_limit_rules"),
    }
    skill_block = skill_text.strip() if skill_text.strip() else (
        f"(No skill file resolved for '{skill_name}'. Apply general hypothesis-driven "
        f"methodology and prefer one of the available skills next: {', '.join(available)}.)")
    return "\n\n".join([
        "# GHOSTBOUNTY PLANNER SYSTEM",
        system.strip(),
        "# ARCHITECTURE RULES",
        architecture.strip(),
        f"# ACTIVE SKILL: {skill_name}",
        skill_block,
        "# AUTHORIZED SCOPE (do not act outside this)",
        json.dumps(scope_view, indent=2, ensure_ascii=False),
        f"# AVAILABLE SKILLS FOR new_tasks\n{', '.join(available) or '(none found)'}",
        "# CURRENT PLANNER STATE",
        json.dumps(planner, indent=2, ensure_ascii=False),
        "# CURRENT FINDINGS",
        json.dumps(findings, indent=2, ensure_ascii=False),
        "# YOUR TASK THIS TURN (execute ONLY this one)",
        json.dumps(task, indent=2, ensure_ascii=False),
        "# NOW: reason in prose, then emit exactly one state-patch block and nothing after it.",
    ])


# --------------------------------------------------------------------------- #
# Engine invocation (local CLIs only)
# --------------------------------------------------------------------------- #
def resolve_engine_bin(engine: str) -> str | None:
    if engine == "codex":
        return DEFAULT_CODEX if Path(DEFAULT_CODEX).exists() else shutil.which("codex")
    return os.environ.get("CLAUDE_BIN") or shutil.which("claude")


def run_engine_turn(engine: str, prompt: str, timeout: int, binary: str) -> tuple[str | None, str | None]:
    """Run one planner turn through the local CLI. Returns (result_text, error)."""
    nowin = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    if engine == "codex":
        out_file = STATE_DIR / "_codex_turn.out"
        cmd = [binary, "exec", "-s", "read-only", "--skip-git-repo-check",
               "-c", 'approval_policy="never"', "-o", str(out_file)]
        try:
            proc = subprocess.run(cmd, input=prompt, capture_output=True, text=True,
                                  encoding="utf-8", errors="replace", timeout=timeout,
                                  cwd=str(ROOT), creationflags=nowin)
        except FileNotFoundError:
            return None, f"codex binary not found at {binary} (set CODEX_BIN)"
        except subprocess.TimeoutExpired:
            return None, f"codex timed out after {timeout}s"
        blob = (proc.stdout or "") + (proc.stderr or "")
        if _CODEX_REFUSAL in blob:
            return None, "codex refused (content filter); rephrase or switch --engine claude"
        try:
            out = out_file.read_text(encoding="utf-8", errors="replace")
        except Exception:
            out = proc.stdout or ""
        if not (out or "").strip():
            return None, f"codex produced no output (exit {proc.returncode})"
        return out, None

    # claude --print, tools locked off; same hardening as harness/tasks.py
    cmd = [binary, "--print", "--output-format", "json", "--tools", "",
           "--disable-slash-commands", "--strict-mcp-config", "--permission-mode", "dontAsk",
           "--no-session-persistence", "--system-prompt", _CLAUDE_SYSTEM]
    try:
        proc = subprocess.run(cmd, input=prompt, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=timeout,
                              cwd=str(ROOT), creationflags=nowin)
    except FileNotFoundError:
        return None, f"claude binary not found (set CLAUDE_BIN or add claude to PATH)"
    except subprocess.TimeoutExpired:
        return None, f"claude timed out after {timeout}s"
    raw = proc.stdout or ""
    if proc.returncode:
        low = (raw + (proc.stderr or "")).lower()
        if any(w in low for w in ("authenticat", "log in", "login", "api key", "401")):
            return None, "claude sign-in failed; check the CLI account"
        if "rate limit" in low or "usage limit" in low:
            return None, "claude reported a usage/rate limit"
        return None, f"claude exited {proc.returncode}: {(proc.stderr or raw)[:200]}"
    try:
        env = json.loads(raw)
        result = env.get("result")
        if env.get("is_error") or not isinstance(result, str) or not result.strip():
            return None, f"claude returned an error envelope: {str(env)[:200]}"
        return result, None
    except json.JSONDecodeError:
        return (raw, None) if raw.strip() else (None, "claude produced no output")


# --------------------------------------------------------------------------- #
# State-patch parsing & application
# --------------------------------------------------------------------------- #
def extract_state_patch(text: str) -> dict | None:
    if not text:
        return None
    m = re.search(re.escape(PATCH_START) + r"(.*?)" + re.escape(PATCH_END), text, re.S)
    blob = m.group(1).strip() if m else None
    if blob is None:  # fall back to the last balanced {...} object
        start = text.find("{")
        end = text.rfind("}")
        blob = text[start:end + 1] if 0 <= start < end else None
    if not blob:
        return None
    try:
        obj = json.loads(blob)
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def next_id(prefix: str, items: list[dict]) -> str:
    n = 0
    for it in items:
        s = str(it.get("id", ""))
        if s.startswith(prefix) and s[len(prefix):].isdigit():
            n = max(n, int(s[len(prefix):]))
    return f"{prefix}{n + 1}"


def _find(items: list[dict], _id: str) -> dict | None:
    return next((it for it in items if str(it.get("id")) == str(_id)), None)


def apply_patch(planner: dict, findings: dict, patch: dict, iteration: int) -> dict:
    """Merge one engine turn into state. Orchestrator owns all id assignment."""
    hyps = planner.setdefault("hypotheses", [])
    tasks = planner.setdefault("task_queue", [])
    flist = findings.setdefault("findings", [])
    summary = {"tasks_done": 0, "tasks_dead": 0, "hyps_added": 0,
               "tasks_added": 0, "findings_added": 0}

    if isinstance(patch.get("current_objective"), str) and patch["current_objective"].strip():
        planner["current_objective"] = patch["current_objective"].strip()

    for upd in patch.get("task_updates") or []:
        t = _find(tasks, upd.get("id"))
        if not t:
            continue
        st = upd.get("status")
        if st in TASK_STATES:
            t["status"] = st
            summary["tasks_done"] += st == "completed"
            summary["tasks_dead"] += st == "dead_end"
        if upd.get("reasoning"):
            t["reasoning"] = (t.get("reasoning", "") + f" | {upd['reasoning']}").strip(" |")

    # hypotheses first, so same-turn tasks can attach to them
    added_hyps: list[str] = []
    for h in patch.get("new_hypotheses") or []:
        hid = next_id("h", hyps)
        hyps.append({
            "id": hid, "statement": str(h.get("statement", "")).strip(),
            "confidence": h.get("confidence", "low"),
            "status": h.get("status", "open"), "created_iter": iteration,
        })
        added_hyps.append(hid)
        summary["hyps_added"] += 1

    def resolve_parent(ref: str) -> str | None:
        if ref and _find(hyps, ref):
            return ref
        for hid in added_hyps:  # match a just-created hypothesis by statement text
            h = _find(hyps, hid)
            if h and ref and ref.strip() and ref.strip().lower() in h["statement"].lower():
                return hid
        if added_hyps:
            return added_hyps[-1]
        return ref or planner.get("active_hypothesis")

    for nt in patch.get("new_tasks") or []:
        tid = next_id("t", tasks)
        try:
            depth = int(nt.get("depth_level", 1))
        except (TypeError, ValueError):
            depth = 1
        tasks.append({
            "id": tid, "parent_hypothesis": resolve_parent(nt.get("parent_hypothesis", "")),
            "skill": (nt.get("skill") or "recon").strip(), "depth_level": depth,
            "status": "queued", "reasoning": str(nt.get("reasoning", "")).strip(),
            "created_iter": iteration,
        })
        summary["tasks_added"] += 1

    for fa in patch.get("findings_add") or []:
        fid = next_id("f", flist)
        flist.append({
            "id": fid, "title": str(fa.get("title", "")).strip(),
            "severity": fa.get("severity", "info"), "endpoint": fa.get("endpoint", ""),
            "hypothesis_id": fa.get("hypothesis_id", ""),
            "root_cause": fa.get("root_cause", ""),
            "reproduction_notes": fa.get("reproduction_notes", ""),
            "created_iter": iteration,
        })
        summary["findings_added"] += 1

    ah = patch.get("active_hypothesis")
    if ah is None or _find(hyps, ah):
        planner["active_hypothesis"] = ah
    planner["_last_reasoning"] = str(patch.get("reasoning", "")).strip()
    return summary


def pick_task(planner: dict) -> dict | None:
    """Highest-priority queued task: chase the deepest warm lead, newest first."""
    queued = [t for t in planner.get("task_queue", []) if t.get("status") == "queued"]
    if not queued:
        return None
    return max(queued, key=lambda t: (int(t.get("depth_level", 1) or 1),
                                      _idnum(t.get("id"))))


def _idnum(tid) -> int:
    m = re.search(r"\d+", str(tid or ""))
    return int(m.group()) if m else 0


def init_fresh(objective: str) -> dict:
    return {
        "current_objective": objective,
        "active_hypothesis": None,
        "iteration": 0,
        "hypotheses": [],
        "task_queue": [{
            "id": "t1", "parent_hypothesis": None, "skill": "recon", "depth_level": 1,
            "status": "queued", "created_iter": 0,
            "reasoning": f"Map the authorized surface and derive hypotheses for: {objective}",
        }],
    }


# --------------------------------------------------------------------------- #
# Report drafting (reuses the harness report assembler's template)
# --------------------------------------------------------------------------- #
def draft_report(finding: dict, planner: dict, scope: dict) -> str:
    """Paste-ready writeup for a findings.json entry. Reuses harness.report's
    template/impact hints so GhostBounty and the harness produce the same shape."""
    sev = (finding.get("severity") or "TBD").lower()
    hyp = _find(planner.get("hypotheses", []), finding.get("hypothesis_id"))
    repro = (finding.get("reproduction_notes") or "").strip() or \
        "1. <authenticated as account A, ...>\n2. <...>"
    root, endpoint = finding.get("root_cause", ""), finding.get("endpoint", "")
    summary = f"{finding.get('title', '')}." + (f" {root}" if root else
              " <one-paragraph description of the issue and its impact>")
    evidence = "\n".join(x for x in [
        f"Endpoint: {endpoint}" if endpoint else "",
        f"Root cause: {root}" if root else "",
        f"Derived from hypothesis {hyp['id']}: {hyp['statement']}" if hyp else "",
    ] if x) or "<evidence>"
    poc_block = (f"```\n{repro}\n```" if finding.get("reproduction_notes")
                 else "<attach the runnable PoC / request-response pair that proves this>")
    retest_line = ("Evidence-gated GhostBounty finding - re-confirm the reproduction in scope "
                   "before submitting. GhostBounty never submits.")
    try:
        from harness.report import REPORT_TEMPLATE, _IMPACT_HINT
        return REPORT_TEMPLATE.format(
            title=finding.get("title", ""), program=scope.get("program_name", "<program>"),
            severity=finding.get("severity", "TBD"), status="draft", retest_line=retest_line,
            summary=summary, repro=repro, poc_block=poc_block, evidence=evidence,
            impact=_IMPACT_HINT.get(sev, _IMPACT_HINT["medium"]), fid=finding.get("id", ""))
    except Exception:  # harness not importable - compact standalone fallback
        return (f"# {finding.get('title','')}\n\n**Program:** {scope.get('program_name','?')}  |  "
                f"**Severity:** {finding.get('severity','TBD')}\n> {retest_line}\n\n"
                f"## Summary\n{summary}\n\n## Steps to reproduce\n{repro}\n\n"
                f"## Proof of concept\n{poc_block}\n\n**Evidence**\n{evidence}\n\n"
                f"## Impact\n<concrete effect and who is affected>\n\n"
                f"## Remediation\n<suggested fix>\n")


# --------------------------------------------------------------------------- #
# Dry-run stub engine (exercise the loop/TUI with no CLI call)
# --------------------------------------------------------------------------- #
def _dry_run_patch(task: dict) -> str:
    skill = task.get("skill", "recon")
    if skill == "recon":
        body = {
            "reasoning": "Mapped the authorized surface; the object-ownership boundary is the "
                         "highest-leverage assumption to test first.",
            "active_hypothesis": None,
            "task_updates": [{"id": task["id"], "status": "completed",
                              "reasoning": "surface mapped, hypotheses derived"}],
            "new_hypotheses": [{"statement": "object reads do not re-check org ownership",
                                "confidence": "medium", "status": "open"}],
            "new_tasks": [{"parent_hypothesis": "object reads do not re-check org ownership",
                           "skill": "idor", "depth_level": 2,
                           "reasoning": "test cross-org read on an id-addressed object endpoint"}],
            "findings_add": [],
            "telemetry": "recon complete; spawned idor probe at depth 2",
        }
    else:
        body = {
            "reasoning": f"Applied {skill} methodology; could not reproduce a cross-boundary "
                         "access, so this lead is cold.",
            "active_hypothesis": task.get("parent_hypothesis"),
            "task_updates": [{"id": task["id"], "status": "dead_end",
                              "reasoning": "ownership re-checked server-side; not reproducible"}],
            "new_hypotheses": [], "new_tasks": [], "findings_add": [],
            "telemetry": f"{skill} probe dead-ended (server enforces the check)",
        }
    return f"(dry-run)\n{PATCH_START}\n{json.dumps(body, indent=2)}\n{PATCH_END}"


# --------------------------------------------------------------------------- #
# Terminal dashboard (rich)
# --------------------------------------------------------------------------- #
def _force_utf8() -> None:
    """Braille/box-drawing output crashes the Windows legacy (cp1252) console. Make
    stdout/stderr UTF-8 so the dashboard renders instead of raising UnicodeEncodeError."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def _rich():
    try:
        from rich.console import Console
        from rich.layout import Layout
        from rich.live import Live
        from rich.panel import Panel
        from rich.table import Table
        from rich.text import Text
        from rich.tree import Tree
        return dict(Console=Console, Layout=Layout, Live=Live, Panel=Panel,
                    Table=Table, Text=Text, Tree=Tree)
    except ImportError:
        raise SystemExit("GhostBounty needs `rich`. Install it: pip install rich")


_STATUS_STYLE = {"active": "bold yellow", "queued": "cyan", "completed": "green",
                 "dead_end": "dim red"}
_SEV_STYLE = {"critical": "bold white on red", "high": "bold red", "medium": "yellow",
              "low": "cyan", "info": "dim"}


def build_layout(R, scope: dict, planner: dict, findings: dict, ui: dict):
    Layout, Panel, Text = R["Layout"], R["Panel"], R["Text"]
    layout = Layout()
    layout.split_column(Layout(name="header", size=3), Layout(name="body"))
    layout["body"].split_row(Layout(name="left", ratio=1), Layout(name="right", ratio=1))
    layout["left"].split_column(Layout(name="brain", ratio=1), Layout(name="tree", ratio=1))

    # Header / scope lock
    badge = Text()
    badge.append(" GhostBounty ", style="bold white on blue")
    badge.append(f"  engine: {ui['engine']}", style="bold")
    locked = ui.get("scope_ok")
    badge.append("   SCOPE ", style="bold")
    badge.append(" LOCKED " if locked else " OPEN/REFUSED ",
                 style="bold black on green" if locked else "bold white on red")
    badge.append(f" {scope.get('program_name','?')} · {scope.get('jurisdiction','?')}",
                 style="green" if locked else "red")
    badge.append(f"   iter {planner.get('iteration',0)}", style="bold")
    badge.append(f"   {ui.get('status','')}", style="italic")
    layout["header"].update(Panel(badge, border_style="blue"))

    # Planner brain
    brain = Text()
    brain.append("objective\n", style="bold")
    brain.append(f"  {planner.get('current_objective') or '(none)'}\n\n")
    ah = _find(planner.get("hypotheses", []), planner.get("active_hypothesis"))
    brain.append("active hypothesis\n", style="bold")
    brain.append(f"  {planner.get('active_hypothesis') or '-'}: "
                 f"{ah['statement'] if ah else '(none active)'}\n\n")
    brain.append("current task\n", style="bold")
    ct = ui.get("current_task")
    if ct:
        brain.append(f"  {ct['id']} [{ct['skill']}] d{ct.get('depth_level',1)}"
                     f"{'  ' + ui['spinner'] if ui.get('busy') else ''}\n")
        brain.append(f"  {ct.get('reasoning','')}\n\n", style="dim")
    else:
        brain.append("  (idle)\n\n")
    brain.append("last pivot\n", style="bold")
    brain.append(f"  {planner.get('_last_reasoning') or '-'}", style="italic")
    layout["brain"].update(Panel(brain, title="Planner Brain", border_style="magenta"))

    # Task & hypothesis tree
    layout["tree"].update(Panel(_tree(R, planner), title="Task & Hypothesis Tree",
                                border_style="cyan"))

    # Findings + telemetry
    layout["right"].update(Panel(_findings_panel(R, findings), title="Findings & Telemetry",
                                 border_style="green"))
    return layout


def _tree(R, planner: dict):
    Tree, Text = R["Tree"], R["Text"]
    tree = Tree(Text(planner.get("current_objective") or "objective", style="bold"))
    tasks = planner.get("task_queue", [])
    by_parent: dict = {}
    for t in tasks:
        by_parent.setdefault(t.get("parent_hypothesis"), []).append(t)

    def task_label(t):
        s = t.get("status", "queued")
        lbl = Text(f"{t['id']} ", style="bold")
        lbl.append(f"[{t.get('skill','?')}] d{t.get('depth_level',1)} ")
        lbl.append(s, style=_STATUS_STYLE.get(s, "white"))
        return lbl

    for t in by_parent.get(None, []):
        tree.add(task_label(t))
    for h in planner.get("hypotheses", []):
        node = tree.add(Text(f"{h['id']} ", style="bold yellow").append(
            f"{h.get('statement','')[:70]} ", style="white").append(
            f"({h.get('confidence','?')}/{h.get('status','?')})", style="dim"))
        for t in by_parent.get(h["id"], []):
            node.add(task_label(t))
    return tree


def _findings_panel(R, findings: dict):
    Table, Text = R["Table"], R["Text"]
    from rich.console import Group
    flist = findings.get("findings", [])
    if flist:
        table = Table(expand=True, show_edge=False, pad_edge=False)
        table.add_column("id", width=4)
        table.add_column("sev", width=8)
        table.add_column("title")
        for f in flist[-10:]:
            sev = f.get("severity", "info")
            table.add_row(f.get("id", "?"), Text(sev, style=_SEV_STYLE.get(sev, "white")),
                          f.get("title", "")[:48])
        head = table
    else:
        head = Text("no findings yet (evidence-gated; nothing auto-submitted)", style="dim italic")
    log = Text("\n".join(tail_telemetry(12)) or "(telemetry empty)", style="dim")
    rule = Text("── telemetry ──", style="dim")
    return Group(head, Text(""), rule, log)


# --------------------------------------------------------------------------- #
# Orchestration loop
# --------------------------------------------------------------------------- #
def run_loop(engine: str, scope: dict, planner: dict, findings: dict,
             dry_run: bool, max_iterations: int, binary: str | None) -> None:
    R = _rich()
    spinner_frames = r"|/-\\"
    ui = {"engine": engine, "scope_ok": True, "status": "starting", "busy": False,
          "spinner": spinner_frames[0], "current_task": None}

    is_tty = bool(getattr(sys.stdout, "isatty", lambda: False)())
    console = R["Console"](legacy_windows=False)
    with R["Live"](build_layout(R, scope, planner, findings, ui), console=console,
                   refresh_per_second=10, screen=is_tty) as live:
        done = 0
        while True:
            if max_iterations and done >= max_iterations:
                ui["status"] = f"stopped: reached --max-iterations {max_iterations}"
                break
            task = pick_task(planner)
            if not task:
                ui["status"] = "done: task queue drained"
                ui["current_task"] = None
                ui["busy"] = False
                live.update(build_layout(R, scope, planner, findings, ui))
                break

            task["status"] = "active"
            planner["iteration"] = planner.get("iteration", 0) + 1
            ui.update(current_task=task, busy=True, status="running turn")
            save_json(PLANNER_PATH, planner)

            skill_text, skill_path = resolve_skill(task.get("skill", "recon"))
            prompt = build_turn_prompt(planner, findings, scope, task, skill_text,
                                       task.get("skill", "recon"), available_skills())

            holder: dict = {}
            if dry_run:
                time.sleep(0.4)
                holder["text"], holder["err"] = _dry_run_patch(task), None
            else:
                th = threading.Thread(target=lambda: holder.update(
                    zip(("text", "err"), run_engine_turn(engine, prompt, ENGINE_TIMEOUT, binary))),
                    daemon=True)
                start = time.monotonic()
                th.start()
                i = 0
                while th.is_alive():
                    ui["spinner"] = spinner_frames[i % len(spinner_frames)]
                    ui["status"] = f"running {engine} turn  {int(time.monotonic()-start)}s"
                    live.update(build_layout(R, scope, planner, findings, ui))
                    time.sleep(0.12)
                    i += 1
                th.join()

            ui["busy"] = False
            text, err = holder.get("text"), holder.get("err")
            if err:
                task["status"] = "queued"  # leave it to retry by hand; don't burn quota looping
                ui["status"] = f"engine error: {err}"
                append_telemetry(planner["iteration"], f"ENGINE ERROR on {task['id']}: {err}")
                save_json(PLANNER_PATH, planner)
                live.update(build_layout(R, scope, planner, findings, ui))
                break

            patch = extract_state_patch(text)
            if not patch:
                task["status"] = "dead_end"
                task["reasoning"] = (task.get("reasoning", "") +
                                     " | no parseable state patch returned").strip(" |")
                append_telemetry(planner["iteration"],
                                 f"{task['id']}: no parseable patch; marked dead_end")
                save_json(PLANNER_PATH, planner)
                ui["status"] = "no parseable patch; stopping"
                live.update(build_layout(R, scope, planner, findings, ui))
                break

            summ = apply_patch(planner, findings, patch, planner["iteration"])
            # if the engine didn't explicitly resolve the active task, close it so we advance
            if _find(planner["task_queue"], task["id"])["status"] == "active":
                _find(planner["task_queue"], task["id"])["status"] = "completed"
            tele = patch.get("telemetry") or planner.get("_last_reasoning") or "(turn complete)"
            append_telemetry(planner["iteration"],
                             f"{task['id']}[{task.get('skill')}] -> {tele} "
                             f"(+{summ['hyps_added']}h +{summ['tasks_added']}t "
                             f"+{summ['findings_added']}f)")
            save_json(PLANNER_PATH, planner)
            save_json(FINDINGS_PATH, findings)
            done += 1
            ui["status"] = f"turn {planner['iteration']} applied"
            live.update(build_layout(R, scope, planner, findings, ui))
            time.sleep(0.3)

        live.update(build_layout(R, scope, planner, findings, ui))
    print(f"\nGhostBounty: {ui['status']}")
    print(f"  planner:  {PLANNER_PATH}")
    print(f"  findings: {len(findings.get('findings', []))} in {FINDINGS_PATH}")
    print(f"  telemetry: {TELEMETRY_PATH}")


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="ghostbounty",
        description="Terminal orchestrator for authorized bug bounty research.")
    ap.add_argument("--target", help="authorized target domain/host (must match state/scope.json)")
    ap.add_argument("--objective", help="what to investigate this run")
    ap.add_argument("--engine", choices=("claude", "codex"), default="claude",
                    help="local CLI engine to drive (default: claude)")
    ap.add_argument("--resume", action="store_true",
                    help="continue from existing state/planner.json without resetting")
    ap.add_argument("--max-iterations", type=int, default=0,
                    help="stop after N turns (0 = until the queue drains)")
    ap.add_argument("--dry-run", action="store_true",
                    help="exercise the loop/TUI with a stub engine (no CLI call, no quota)")
    args = ap.parse_args(argv)
    _force_utf8()

    scope = load_json(SCOPE_PATH, None)
    if scope is None:
        print(f"GhostBounty: missing {SCOPE_PATH}. Create it first (see ARCHITECTURE_FLOW.md).",
              file=sys.stderr)
        return 2

    planner = load_json(PLANNER_PATH, None)
    resuming = args.resume and planner and planner.get("task_queue")

    if resuming:
        target = args.target or planner.get("_target")
    else:
        if not args.objective:
            print("GhostBounty: --objective is required for a fresh run (or use --resume).",
                  file=sys.stderr)
            return 2
        target = args.target

    if not target:
        print("GhostBounty: --target is required (authorization boundary).", file=sys.stderr)
        return 2

    ok, reason = validate_scope(target, scope)
    if not ok:
        print(f"GhostBounty: SCOPE REFUSED — {reason}", file=sys.stderr)
        return 3
    print(f"GhostBounty: scope locked — {reason}")

    if not args.dry_run:
        binary = resolve_engine_bin(args.engine)
        if not binary:
            print(f"GhostBounty: {args.engine} CLI not found. "
                  f"Set {'CODEX_BIN' if args.engine=='codex' else 'CLAUDE_BIN'} or add it to PATH, "
                  f"or use --dry-run.", file=sys.stderr)
            return 4
    else:
        binary = None

    if not resuming:
        planner = init_fresh(args.objective)
    planner["_target"] = host_of(target)
    findings = load_json(FINDINGS_PATH, {"findings": []})

    save_json(PLANNER_PATH, planner)
    save_json(FINDINGS_PATH, findings)
    append_telemetry(planner.get("iteration", 0),
                     f"{'RESUME' if resuming else 'START'} target={host_of(target)} "
                     f"engine={args.engine} objective={planner.get('current_objective')!r}"
                     f"{' [dry-run]' if args.dry_run else ''}")

    try:
        run_loop(args.engine, scope, planner, findings, args.dry_run,
                 args.max_iterations, binary)
    except KeyboardInterrupt:
        save_json(PLANNER_PATH, planner)
        save_json(FINDINGS_PATH, findings)
        append_telemetry(planner.get("iteration", 0), "interrupted by operator (Ctrl-C)")
        print("\nGhostBounty: interrupted; state saved.")
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
