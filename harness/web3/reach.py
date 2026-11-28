"""Access-control + reachability analysis for a Solidity source tree.

Answers the two questions you ask constantly in an audit and that solmap's flat
"no obvious access control" flag can't:

  1. Is this external/public function ACTUALLY gated? (accounting for modifiers
     defined in BASE contracts, and inline `msg.sender` / `_assertOnly*` checks)
  2. Which PERMISSIONLESS entrypoints reach a RISKY sink (external call / value
     transfer / delegatecall / selfdestruct / verifier-nullify / state write)?

Regex + name-based (not a full parser / dataflow). Deliberately conservative:
it tells you where to LOOK, then you read. Inheritance is resolved by contract
name across the whole tree, so a modifier inherited from a base counts.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from .solmap import _strip_comments, SKIP_DIRS

# A contract header with its (optional) inheritance list up to the opening brace.
_CONTRACT_HDR = re.compile(
    r"^\s*(?:abstract\s+)?(?:contract|interface|library)\s+(\w+)([^{;]*)\{", re.M)
_IS_LIST = re.compile(r"\bis\b(.+)", re.S)
# header only; the body is captured brace-balanced via _match_body (handles
# single-line and nested-brace modifiers alike).
_MODIFIER_HDR = re.compile(r"\bmodifier\s+(\w+)\s*(?:\([^)]*\))?\s*\{")
# function name + the signature tail (visibility/modifiers) up to the body brace,
# then capture the body (best-effort: balanced-ish via lazy to next top-level close).
_FUNC = re.compile(
    r"\bfunction\s+(\w+)\s*\(([^)]*)\)\s*([^{;]*?)(\{|;)", re.S)

VIS = ("external", "public", "internal", "private")

# Modifier/body signals that mean "this is access-controlled".
ACCESS_MODIFIER_HINTS = (
    "onlyowner", "onlyrole", "onlyadmin", "onlyguardian", "onlymanager",
    "onlyownerormanager", "onlyproxyadmin", "onlygovernance", "auth",
    "requiresauth", "restricted", "authorized", "onlyself", "onlysystemconfig",
    "onlyregistered",
)
# Inline body patterns that gate on the caller.
_INLINE_GATE = re.compile(
    r"_assertonly|_checkowner|_authenticate|"
    r"msg\.sender\s*(==|!=)|"
    r"require\s*\(\s*msg\.sender|"
    r"if\s*\(\s*msg\.sender|"
    r"onlyproxyadmin|_assertvalid",
    re.I)

# Risky sinks worth flagging when reachable from a permissionless entry.
_SINKS = {
    "external-call/value": re.compile(r"\.call\s*\{|\.call\s*\(|\.transfer\s*\(|\.send\s*\("),
    "delegatecall": re.compile(r"\.delegatecall\s*\("),
    "selfdestruct": re.compile(r"\bselfdestruct\s*\("),
    "verifier-nullify": re.compile(r"\.nullify\s*\("),
    "low-level-staticcall": re.compile(r"\.staticcall\s*\("),
    "assembly": re.compile(r"\bassembly\s*\{"),
}


@dataclass
class Fn:
    name: str
    visibility: str
    modifiers: list = field(default_factory=list)
    body: str = ""
    file: str = ""
    contract: str = ""


@dataclass
class Contract:
    name: str
    bases: list = field(default_factory=list)
    modifiers: dict = field(default_factory=dict)   # name -> body
    functions: list = field(default_factory=list)   # Fn
    file: str = ""


def _match_body(text: str, open_idx: int) -> tuple[str, int]:
    """Return the brace-balanced body starting at `open_idx` ('{'), and the end index."""
    depth = 0
    for i in range(open_idx, len(text)):
        c = text[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1:i], i
    return text[open_idx + 1:], len(text)


def parse_contracts(text: str, file: str = "") -> list[Contract]:
    text = _strip_comments(text)
    out = []
    for m in _CONTRACT_HDR.finditer(text):
        name = m.group(1)
        inherit = m.group(2) or ""
        bases = []
        im = _IS_LIST.search(inherit)
        if im:
            bases = [b.strip().split("(")[0].split()[0]
                     for b in im.group(1).split(",") if b.strip()]
        body, end = _match_body(text, m.end() - 1)  # m.end()-1 is the '{'
        c = Contract(name=name, bases=bases, file=file)
        for mm in _MODIFIER_HDR.finditer(body):
            mbody, _ = _match_body(body, mm.end() - 1)  # mm.end()-1 == the '{'
            c.modifiers[mm.group(1)] = mbody
        for fm in _FUNC.finditer(body):
            fname, _p, tail, brace = fm.group(1), fm.group(2), fm.group(3), fm.group(4)
            vis = next((v for v in VIS if re.search(rf"\b{v}\b", tail)), "public")
            kws = set(VIS) | {"payable", "view", "pure", "virtual", "override", "returns"}
            mods = [w for w in re.findall(r"\b(\w+)\b", tail) if w.lower() not in kws]
            fbody = ""
            if brace == "{":
                fbody, _ = _match_body(body, fm.end() - 1)
            c.functions.append(Fn(fname, vis, mods, fbody, file, name))
        out.append(c)
    return out


def map_src(src_dir: str | Path) -> dict:
    src = Path(src_dir)
    contracts: dict[str, Contract] = {}
    for p in sorted(src.rglob("*.sol")):
        if any(part.lower() in SKIP_DIRS for part in p.parts):
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        rel = p.relative_to(src).as_posix()
        for c in parse_contracts(text, rel):
            contracts[c.name] = c   # last wins; fine for a single scope tree
    return contracts


def _modifier_is_access(contracts: dict, cname: str, mod: str, seen=None) -> bool:
    """Resolve a modifier across the contract + its bases; access-control if its
    name is a known hint or its body gates on the caller."""
    if mod.lower() in ACCESS_MODIFIER_HINTS:
        return True
    seen = seen or set()
    if cname in seen:
        return False
    seen.add(cname)
    c = contracts.get(cname)
    if not c:
        return False
    if mod in c.modifiers and _INLINE_GATE.search(c.modifiers[mod] or ""):
        return True
    for b in c.bases:
        if _modifier_is_access(contracts, b, mod, seen):
            return True
    return False


def classify(contracts: dict) -> list[dict]:
    """For every external/public function, decide gated vs permissionless."""
    rows = []
    for c in contracts.values():
        for f in c.functions:
            if f.visibility not in ("external", "public"):
                continue
            gated_by = [m for m in f.modifiers if _modifier_is_access(contracts, c.name, m)]
            inline = bool(_INLINE_GATE.search(f.body or ""))
            gated = bool(gated_by) or inline
            how = []
            if gated_by:
                how.append("modifier:" + ",".join(gated_by))
            if inline:
                how.append("inline msg.sender/_assert")
            rows.append({
                "contract": c.name, "file": c.file, "function": f.name,
                "visibility": f.visibility, "gated": gated,
                "how": "; ".join(how) or "—",
            })
    return rows


def _sinks_in(body: str) -> list[str]:
    return [label for label, rx in _SINKS.items() if rx.search(body or "")]


def reachable_sinks(contracts: dict, max_hops: int = 1) -> list[dict]:
    """Permissionless external/public entrypoints that reach a risky sink, either
    directly or via an internal function they call (name-based, up to max_hops)."""
    # index internal/private/public functions by name per contract (+ bases) for hop resolution
    by_contract_fn = {}
    for c in contracts.values():
        for f in c.functions:
            by_contract_fn.setdefault(c.name, {})[f.name] = f

    def resolve_fn(cname, fname, seen):
        if (cname, fname) in seen:
            return None
        seen.add((cname, fname))
        c = contracts.get(cname)
        if not c:
            return None
        if fname in by_contract_fn.get(cname, {}):
            return by_contract_fn[cname][fname]
        for b in c.bases:
            r = resolve_fn(b, fname, seen)
            if r:
                return r
        return None

    gated_lookup = {(r["contract"], r["function"]): r["gated"] for r in classify(contracts)}
    out = []
    for c in contracts.values():
        for f in c.functions:
            if f.visibility not in ("external", "public"):
                continue
            if gated_lookup.get((c.name, f.name), False):
                continue  # only care about permissionless entrypoints
            sinks = set(_sinks_in(f.body))
            via = {}
            if max_hops >= 1:
                callees = set(re.findall(r"\b(\w+)\s*\(", f.body or ""))
                for callee in callees:
                    if callee == f.name:
                        continue
                    target = resolve_fn(c.name, callee, set())
                    if target:
                        for s in _sinks_in(target.body):
                            sinks.add(s)
                            via.setdefault(s, callee)
            if sinks:
                out.append({
                    "contract": c.name, "file": c.file, "function": f.name,
                    "sinks": sorted(sinks),
                    "via": {s: v for s, v in via.items() if s not in _sinks_in(f.body)},
                })
    return out
