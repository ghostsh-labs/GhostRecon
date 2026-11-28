"""Lightweight Solidity surface mapper.

Regex-based (not a full parser - good enough to map the attack surface): lists
contracts, their external/public functions, visibility/mutability/modifiers, and
flags risk signals (state-changing with no access control, external calls,
low-level call/delegatecall, raw ether transfer, unchecked math regions).

Also extracts NatSpec `@invariant` notes to seed the "what must always hold"
list the hunter reasons against.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

# Declaration must sit at a statement boundary (line start, after indentation),
# so the word "contract"/"library" inside a comment or prose is not matched.
_CONTRACT = re.compile(
    r"^\s*(abstract\s+contract|contract|interface|library)\s+(\w+)", re.M)
_FUNC = re.compile(
    r"\bfunction\s+(\w+)\s*\(([^)]*)\)\s*([^\{;]*)", re.S)
_MODIFIER_DEF = re.compile(r"\bmodifier\s+(\w+)")
_INVARIANT = re.compile(r"(?:@invariant|invariant:)\s*(.+)", re.I)

_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.S)
_LINE_COMMENT = re.compile(r"//[^\n]*")


def _strip_comments(text: str) -> str:
    """Remove // and /* */ comments so declaration/keyword regexes don't match
    inside prose. Not string-aware (a `//` inside a string literal is stripped),
    which is fine for structural mapping (we never read string contents)."""
    text = _BLOCK_COMMENT.sub("", text)
    text = _LINE_COMMENT.sub("", text)
    return text

VISIBILITY = ("external", "public", "internal", "private")
ACCESS_HINTS = ("onlyowner", "onlyrole", "onlyadmin", "auth", "restricted",
                "onlygovernance", "requiresauth")
EXTCALL = re.compile(r"\.(call|delegatecall|staticcall|transfer|send)\s*[({]")


@dataclass
class FunctionInfo:
    name: str
    visibility: str
    mutability: str                 # payable | view | pure | nonpayable
    modifiers: list = field(default_factory=list)
    risks: list = field(default_factory=list)


@dataclass
class ContractInfo:
    name: str
    kind: str
    functions: list = field(default_factory=list)
    modifiers: list = field(default_factory=list)


def _classify_tail(tail: str) -> tuple[str, str, list]:
    t = " " + tail.lower() + " "
    vis = next((v for v in VISIBILITY if f" {v} " in t), "public")
    mut = ("payable" if " payable " in t else
           "view" if " view " in t else
           "pure" if " pure " in t else "nonpayable")
    # modifiers = identifiers in the tail that aren't keywords/returns
    kws = set(VISIBILITY) | {"payable", "view", "pure", "virtual", "override",
                             "returns", "public", "external"}
    mods = [w for w in re.findall(r"\b(\w+)\b", tail)
            if w.lower() not in kws and not w.isdigit()]
    return vis, mut, mods


def parse_sol(text: str) -> list[ContractInfo]:
    contracts = []
    text = _strip_comments(text)   # don't match keywords inside comments/prose
    # crude split: associate funcs with the nearest preceding contract header
    headers = [(m.start(), m.group(1), m.group(2)) for m in _CONTRACT.finditer(text)]
    if not headers:
        return []
    for i, (pos, kind, name) in enumerate(headers):
        end = headers[i + 1][0] if i + 1 < len(headers) else len(text)
        body = text[pos:end]
        c = ContractInfo(name=name, kind=kind.split()[-1],
                         modifiers=_MODIFIER_DEF.findall(body))
        for fm in _FUNC.finditer(body):
            fname, _params, tail = fm.group(1), fm.group(2), fm.group(3)
            vis, mut, mods = _classify_tail(tail)
            fn = FunctionInfo(fname, vis, mut, mods)
            # risk signals (heuristic leads, verify by reading)
            has_access = any(h in (" ".join(mods)).lower() for h in ACCESS_HINTS)
            # function body (best effort): from this match to next function/'}')
            fbody = body[fm.end(): fm.end() + 1200]
            if vis in ("external", "public") and mut != "view" and mut != "pure" and not has_access:
                fn.risks.append("state-changing, no obvious access control")
            if mut == "payable":
                fn.risks.append("payable")
            if EXTCALL.search(fbody):
                fn.risks.append("external call / value transfer (reentrancy, CEI)")
            if "delegatecall" in fbody:
                fn.risks.append("delegatecall")
            if "unchecked" in fbody:
                fn.risks.append("unchecked block (overflow/precision)")
            c.functions.append(fn)
        contracts.append(c)
    return contracts


def extract_invariants(text: str) -> list[str]:
    return [m.group(1).strip() for m in _INVARIANT.finditer(text)]


SKIP_DIRS = {"test", "tests", "lib", "node_modules", "out", "cache", "script",
             "mock", "mocks", ".git"}


def map_repo(src_dir: str | Path) -> dict:
    """Walk .sol files under src_dir (skipping tests/libs), return the aggregate map."""
    src = Path(src_dir)
    contracts, invariants, files = [], [], 0
    for p in sorted(src.rglob("*.sol")):
        if any(part.lower() in SKIP_DIRS for part in p.parts):
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        files += 1
        rel = p.relative_to(src).as_posix()
        for c in parse_sol(text):
            contracts.append({"file": rel, **_contract_dict(c)})
        invariants += [{"file": rel, "text": inv} for inv in extract_invariants(text)]
    return {"files": files, "contracts": contracts, "invariants": invariants}


def _contract_dict(c: ContractInfo) -> dict:
    return {"name": c.name, "kind": c.kind, "modifiers": c.modifiers,
            "functions": [{"name": f.name, "visibility": f.visibility,
                           "mutability": f.mutability, "modifiers": f.modifiers,
                           "risks": f.risks} for f in c.functions]}


def risky_functions(repo_map: dict) -> list[dict]:
    """Flatten to the functions carrying risk signals - the hunt shortlist."""
    out = []
    for c in repo_map["contracts"]:
        for f in c["functions"]:
            if f["risks"] and f["visibility"] in ("external", "public"):
                out.append({"contract": c["name"], "file": c["file"], **f})
    return out
