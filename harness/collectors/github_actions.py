"""Passive GitHub Actions CI/CD workflow security auditor (read-only api.github.com).

Inspects public repository `.github/workflows/*.{yml,yaml}` files statically for supply-chain and
privilege-escalation patterns:
- pwn_request (critical): pull_request_target / workflow_run checking out untrusted PR head code
- public_self_hosted_runner (high): self-hosted runner on a public repository
- workflow_script_injection (high): untrusted event expressions interpolated directly in `run:` blocks
- overprivileged_oidc_or_write_all (high): `permissions: write-all` or `id-token: write` on PR triggers
- unpinned_third_party_action (medium): third-party `uses: owner/repo@ref` not pinned to a 40-char SHA
- Hardcoded secrets in workflow YAML (masked via project_credentials before persisting)
"""

import base64
import binascii
import re
from urllib.parse import quote, urlencode

from ..orgs import VENDOR_ORGS
from ..recon import ProviderHTTPError, clean_facts, json_response
from ..secrets import detect, digest, project_credentials
from .github_events import HANDLE, HOST, REPO_NAME, github_credential

MAX_WORKFLOW_BYTES = 131_072
MAX_RISKS = 40
WORKFLOW_PATH = re.compile(r"\.github/workflows/[A-Za-z0-9._/-]{1,180}")
SHA40 = re.compile(r"[0-9a-fA-F]{40}")
FIRST_PARTY_OWNERS = frozenset({"actions", "github"})
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}

UNTRUSTED_CHECKOUT_REF = re.compile(
    r"github\.event\.pull_request\.head\b|github\.head_ref\b|github\.event\.workflow_run\.head_(?:sha|branch)\b"
)
UNTRUSTED_RUN_PROP = re.compile(
    r"\b(?:"
    r"github\.event\.(?:issue|pull_request|comment|discussion|head_commit|commits(?:\[[^\]]{0,32}\])?|review)"
    r"\.(?:title|body|head\.ref|head\.label|message|(?:author\.|committer\.)?(?:email|name)|user\.name)"
    r"|github\.head_ref"
    r")\b"
)
STEP_SIBLING_KEY = re.compile(
    r"^(?:name|id|if|uses|run|shell|with|env|working-directory|continue-on-error|timeout-minutes)\s*:"
)


def _extract_expressions(text):
    """Extract `${{ ... }}` GitHub Actions expressions in strict O(N) time without regex backtracking."""
    expressions = []
    pos = 0
    limit = len(text)
    while pos < limit:
        start = text.find("${{", pos)
        if start == -1:
            break
        close = text.find("}}", start + 3)
        if close == -1:
            break
        nested = text.rfind("${{", start + 3, close)
        if nested != -1:
            start = nested
        inner = text[start + 3:close]
        if len(inner) <= 500:
            expressions.append((text[start:close + 2], inner))
        pos = close + 2
    return expressions


def _strip_comment(line):
    """Strip YAML `# ...` comments outside single/double quotes."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def _indent(line):
    return len(line) - len(line.lstrip(" "))


def _clean_lines(yaml_text):
    return [_strip_comment(raw.replace("\t", "  ")) for raw in yaml_text.splitlines()]


def _extract_triggers(lines):
    """Extract workflow `on:` event trigger names (lowercased)."""
    triggers = set()
    i = 0
    total = len(lines)
    while i < total:
        line = lines[i]
        stripped = line.strip()
        if not stripped:
            i += 1
            continue
        ind = _indent(line)
        match = re.match(r"""^['"]?on['"]?\s*:\s*(.*)$""", stripped)
        if ind == 0 and match:
            rest = match.group(1).strip()
            if rest:
                inner = rest.strip("[]")
                for part in inner.split(","):
                    name = part.strip().strip("'\"").lower()
                    if re.fullmatch(r"[a-z0-9_-]+", name):
                        triggers.add(name)
                i += 1
                continue
            i += 1
            child_indent = None
            while i < total:
                sub = lines[i]
                sub_s = sub.strip()
                if not sub_s:
                    i += 1
                    continue
                sub_ind = _indent(sub)
                if sub_ind <= ind:
                    break
                if child_indent is None:
                    child_indent = sub_ind
                if sub_ind == child_indent:
                    item_m = re.match(r"""^(?:-\s+)?['"]?([A-Za-z0-9_-]+)['"]?\s*:?""", sub_s)
                    if item_m:
                        triggers.add(item_m.group(1).lower())
                i += 1
            continue
        i += 1
    return triggers


def _extract_step_blocks(lines):
    """Yield lists of lines belonging to each YAML sequence item (`- ...`)."""
    total = len(lines)
    i = 0
    while i < total:
        line = lines[i]
        m = re.match(r"^(\s*)-\s+(.*)$", line)
        if not m:
            i += 1
            continue
        dash_indent = len(m.group(1))
        block = [line]
        j = i + 1
        while j < total:
            nxt = lines[j]
            if nxt.strip() and _indent(nxt) <= dash_indent:
                break
            block.append(nxt)
            j += 1
        yield block
        i += 1


def _has_pwn_request_checkout(lines):
    """Return matched untrusted ref expression if an actions/checkout step checks out untrusted PR head."""
    for block in _extract_step_blocks(lines):
        has_checkout = any(
            re.match(r"""^\s*(?:-\s+)?uses\s*:\s*['"]?actions/checkout@[^\s'"]+""", ln)
            for ln in block
        )
        if not has_checkout:
            continue
        in_with = False
        with_indent = 0
        for ln in block:
            s = ln.strip()
            if not s:
                continue
            ind = _indent(ln)
            if re.match(r"^(?:-\s+)?with\s*:\s*$", s):
                in_with = True
                with_indent = ind
                continue
            if in_with:
                if ind <= with_indent:
                    in_with = False
                    continue
                ref_m = re.match(r"^ref\s*:\s*(.+)$", s)
                if ref_m:
                    expr_m = UNTRUSTED_CHECKOUT_REF.search(ref_m.group(1))
                    if expr_m:
                        return expr_m.group(0)
    return None


def _has_self_hosted_runner(lines):
    """Return True if any `runs-on:` directive references `self-hosted`."""
    total = len(lines)
    i = 0
    while i < total:
        line = lines[i]
        m = re.match(r"^(\s*)runs-on\s*:\s*(.*)$", line)
        if not m:
            i += 1
            continue
        key_indent = len(m.group(1))
        rest = m.group(2).strip()
        if rest:
            if re.search(r"\bself-hosted\b", rest, re.IGNORECASE):
                return True
            i += 1
            continue
        i += 1
        while i < total:
            sub = lines[i]
            if sub.strip():
                if _indent(sub) <= key_indent:
                    break
                if re.search(r"\bself-hosted\b", sub, re.IGNORECASE):
                    return True
            i += 1
    return False


def _extract_run_blocks(lines):
    """Yield text bodies of every `run:` block (single-line and multi-line block scalars)."""
    total = len(lines)
    i = 0
    while i < total:
        line = lines[i]
        m = re.match(r"^(\s*(?:-\s+)?)run\s*:\s*(.*)$", line)
        if not m:
            i += 1
            continue
        prefix = m.group(1)
        is_dash = "-" in prefix
        line_indent = _indent(line)
        run_col = len(prefix)
        rest = m.group(2).strip()

        if re.fullmatch(r"[|>][+-]?\d*", rest):
            body_lines = []
            body_indent = None
            i += 1
            while i < total:
                sub = lines[i]
                sub_s = sub.strip()
                if not sub_s:
                    body_lines.append("")
                    i += 1
                    continue
                sub_ind = _indent(sub)
                if sub_ind <= line_indent:
                    break
                if is_dash and sub_ind == run_col and (STEP_SIBLING_KEY.match(sub_s) or sub_s.startswith("- ")):
                    break
                if body_indent is None:
                    body_indent = sub_ind
                elif sub_ind < body_indent:
                    break
                body_lines.append(sub)
                i += 1
            if body_lines:
                yield "\n".join(body_lines)
            continue

        body_lines = [rest] if rest else []
        i += 1
        while i < total:
            sub = lines[i]
            sub_s = sub.strip()
            if not sub_s:
                break
            sub_ind = _indent(sub)
            if sub_ind <= run_col:
                break
            if STEP_SIBLING_KEY.match(sub_s) or sub_s.startswith("- "):
                break
            body_lines.append(sub_s)
            i += 1
        if body_lines:
            yield "\n".join(body_lines)


def _check_permissions(lines, triggers):
    """Detect `permissions: write-all` or `id-token: write` combined with PR triggers."""
    findings = []
    pr_triggered = bool(triggers & {"pull_request_target", "pull_request"})
    total = len(lines)
    i = 0
    while i < total:
        line = lines[i]
        m = re.match(r"^(\s*)permissions\s*:\s*(.*)$", line)
        if not m:
            i += 1
            continue
        key_indent = len(m.group(1))
        rest = m.group(2).strip().strip("'\"").lower()
        if rest == "write-all":
            findings.append("permissions: write-all grants unrestricted GITHUB_TOKEN write scopes")
            i += 1
            continue
        if rest:
            i += 1
            continue
        i += 1
        while i < total:
            sub = lines[i]
            sub_s = sub.strip()
            if sub_s:
                if _indent(sub) <= key_indent:
                    break
                if pr_triggered and re.match(r"""^['"]?id-token['"]?\s*:\s*['"]?write['"]?\s*$""", sub_s, re.IGNORECASE):
                    findings.append("permissions grants id-token: write on a pull_request / pull_request_target workflow")
            i += 1
    return list(dict.fromkeys(findings))


def _find_unpinned_actions(lines):
    """Return sorted unique third-party `owner/repo@ref` uses not pinned to a 40-char SHA."""
    unpinned = set()
    for line in lines:
        m = re.match(r"""^\s*(?:-\s+)?uses\s*:\s*['"]?([^'"\s]+)['"]?\s*$""", line)
        if not m:
            continue
        spec = m.group(1)
        if spec.startswith(("./", "../", "docker://")) or "@" not in spec:
            continue
        action_path, ref = spec.rsplit("@", 1)
        if "/" not in action_path or not ref:
            continue
        owner = action_path.split("/", 1)[0].lower()
        if owner in FIRST_PARTY_OWNERS:
            continue
        if SHA40.fullmatch(ref):
            continue
        unpinned.add(f"{action_path}@{ref}"[:160])
    return sorted(unpinned)


def analyze_workflow(repo, path, yaml_text):
    """Run deterministic static CI/CD security checks on one GitHub Actions workflow YAML."""
    lines = _clean_lines(yaml_text)
    triggers = _extract_triggers(lines)
    risks = []

    if triggers & {"pull_request_target", "workflow_run"}:
        ref_match = _has_pwn_request_checkout(lines)
        if ref_match:
            trigger_label = ", ".join(sorted(triggers & {"pull_request_target", "workflow_run"}))
            risks.append({
                "kind": "pwn_request",
                "severity": "critical",
                "repo": repo,
                "workflow": path,
                "detail": f"Workflow triggers on {trigger_label} and runs actions/checkout with untrusted ref ({ref_match}).",
            })

    if _has_self_hosted_runner(lines):
        risks.append({
            "kind": "public_self_hosted_runner",
            "severity": "high",
            "repo": repo,
            "workflow": path,
            "detail": "Public repository workflow targets a self-hosted runner (runs-on: self-hosted).",
        })

    injected = []
    for run_body in _extract_run_blocks(lines):
        for full_expr, inner in _extract_expressions(run_body):
            if UNTRUSTED_RUN_PROP.search(inner):
                expr = full_expr.strip()[:120]
                if expr not in injected:
                    injected.append(expr)
    if injected:
        risks.append({
            "kind": "workflow_script_injection",
            "severity": "high",
            "repo": repo,
            "workflow": path,
            "expressions": injected[:10],
            "detail": f"Untrusted GitHub event expression interpolated directly inside run: ({', '.join(injected[:5])}).",
        })

    for perm_detail in _check_permissions(lines, triggers):
        risks.append({
            "kind": "overprivileged_oidc_or_write_all",
            "severity": "high",
            "repo": repo,
            "workflow": path,
            "detail": perm_detail,
        })

    unpinned = _find_unpinned_actions(lines)
    if unpinned:
        preview = ", ".join(unpinned[:5])
        extra = f" (+{len(unpinned) - 5} more)" if len(unpinned) > 5 else ""
        risks.append({
            "kind": "unpinned_third_party_action",
            "severity": "medium",
            "repo": repo,
            "workflow": path,
            "actions": unpinned[:10],
            "detail": f"Third-party action(s) not pinned to a 40-char commit SHA: {preview}{extra}.",
        })

    return risks


def _fetch_repos(network, address, org, credential):
    """Fetch public repos for an org, falling back to /users/{org}/repos on 404."""
    org_query = urlencode({"type": "public", "per_page": 20, "sort": "updated"})
    user_query = urlencode({"per_page": 20, "sort": "updated"})
    raw_bodies = []
    for route in (f"/orgs/{org}/repos?{org_query}", f"/users/{org}/repos?{user_query}"):
        try:
            exchange = network.fetch(HOST, address, "GET", route, provider_credential=credential)
        except ProviderHTTPError as error:
            if error.status == 404 and route.startswith("/orgs/"):
                continue
            raise
        raw_bodies.append(exchange[2])
        if exchange[0] == 404 and route.startswith("/orgs/"):
            continue
        payload = json_response(exchange, HOST)
        if not isinstance(payload, list):
            raise ValueError("Invalid GitHub repository listing response")
        return payload, raw_bodies
    return [], raw_bodies


def collect(network, org, *, max_repos=8, max_workflows_per_repo=8):
    """Audit public GitHub Actions workflows for a GitHub organization or user (passive read-only)."""
    if network.mode != "passive" or not HANDLE.fullmatch(org):
        raise ValueError("Expected a valid GitHub handle in passive mode")
    if org.lower() in VENDOR_ORGS:
        raise ValueError(f"{org} is a common third-party vendor, not the target's organization")
    if not 1 <= max_repos <= 30:
        raise ValueError("max_repos must be between 1 and 30")
    if not 1 <= max_workflows_per_repo <= 25:
        raise ValueError("max_workflows_per_repo must be between 1 and 25")

    subject = "github.com" if org.lower() == "github" else org
    address = network.provider_address(HOST, subject)
    credential = github_credential()

    repos_payload, raw_bodies = _fetch_repos(network, address, org, credential)
    eligible_repos = []
    for item in repos_payload:
        if not isinstance(item, dict):
            continue
        if item.get("private") is not False or item.get("fork") or item.get("archived"):
            continue
        full_name = str(item.get("full_name") or "")
        if not REPO_NAME.fullmatch(full_name) or ".." in full_name:
            continue
        repo_segment = full_name.split("/", 1)[1] if "/" in full_name else ""
        if repo_segment in {".", ".."}:
            continue
        if full_name not in eligible_repos:
            eligible_repos.append(full_name)
        if len(eligible_repos) >= max_repos:
            break

    all_risks = []
    credential_rows = []
    all_secrets = []
    workflows_scanned = 0

    for full_name in eligible_repos:
        dir_path = f"/repos/{full_name}/contents/.github/workflows"
        try:
            dir_exchange = network.fetch(HOST, address, "GET", dir_path, provider_credential=credential)
        except ProviderHTTPError as error:
            if error.status in {403, 404, 409, 422}:
                continue
            raise
        if dir_exchange[0] in {403, 404, 409, 422}:
            continue
        try:
            entries = json_response(dir_exchange, HOST)
        except (ProviderHTTPError, ValueError):
            continue
        if not isinstance(entries, list):
            continue
        raw_bodies.append(dir_exchange[2])

        wf_files = []
        for entry in entries:
            if not isinstance(entry, dict) or entry.get("type") != "file":
                continue
            name = str(entry.get("name") or "")
            wf_path = str(entry.get("path") or "")
            size = entry.get("size")
            if not name.lower().endswith((".yml", ".yaml")):
                continue
            if not WORKFLOW_PATH.fullmatch(wf_path) or ".." in wf_path:
                continue
            if isinstance(size, int) and (size <= 0 or size > MAX_WORKFLOW_BYTES):
                continue
            wf_files.append(wf_path)
            if len(wf_files) >= max_workflows_per_repo:
                break

        for wf_path in wf_files:
            file_api_path = f"/repos/{full_name}/contents/{quote(wf_path, safe='/')}"
            try:
                file_exchange = network.fetch(HOST, address, "GET", file_api_path, provider_credential=credential)
            except ProviderHTTPError as error:
                if error.status in {403, 404, 409, 422}:
                    continue
                raise
            if file_exchange[0] != 200:
                continue
            try:
                file_meta = json_response(file_exchange, HOST)
            except (ProviderHTTPError, ValueError):
                continue
            if not isinstance(file_meta, dict) or file_meta.get("encoding") != "base64":
                continue
            encoded_content = file_meta.get("content")
            if not isinstance(encoded_content, str) or not encoded_content.strip():
                continue
            try:
                raw_yaml = base64.b64decode(encoded_content, validate=False)
            except (binascii.Error, ValueError):
                continue
            if not raw_yaml or len(raw_yaml) > MAX_WORKFLOW_BYTES:
                continue

            workflows_scanned += 1
            raw_bodies.append(digest(raw_yaml).encode("ascii"))
            yaml_text = raw_yaml.decode("utf-8", errors="replace")

            all_risks.extend(analyze_workflow(full_name, wf_path, yaml_text))

            found = list(detect(yaml_text))
            if found:
                all_secrets.extend(val for _, val in found)
                locator = f"https://github.com/{full_name}/blob/HEAD/{wf_path}"
                credential_rows.extend(
                    project_credentials(
                        [(kind, val, {"File": wf_path}) for kind, val in found],
                        "github-actions",
                        locator,
                        context=yaml_text,
                    )
                )

    all_risks.sort(key=lambda item: (SEVERITY_RANK.get(item.get("severity"), 9), item.get("repo", ""), item.get("workflow", "")))
    high_risk_count = sum(1 for item in all_risks if item.get("severity") in {"critical", "high"})

    facts = clean_facts({
        "org": org,
        "repos_checked": len(eligible_repos),
        "workflows_scanned": workflows_scanned,
        "risks": all_risks[:MAX_RISKS],
        "high_risk_count": high_risk_count,
        "secret_hits": len(credential_rows),
        "ci_cd_risk": high_risk_count > 0,
    }, all_secrets)
    evidence = b"\n".join(raw_bodies) if raw_bodies else org.encode("ascii")
    return facts, digest(evidence), credential_rows, HOST
