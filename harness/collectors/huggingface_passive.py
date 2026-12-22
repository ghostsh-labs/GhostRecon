"""Passive HuggingFace Hub recon: public models, datasets and Spaces of an organization or author.

Checks repository file listings (``siblings``) for accidentally published `.env`, key, database and
credential files, fetches small exposed text config/env/Space files in memory to catch hardcoded tokens,
and scans public Space/Model card metadata.
"""

import json
import re
from urllib.parse import quote, urlencode

from ..orgs import HF_VENDOR_ORGS
from ..recon import ProviderHTTPError, clean_facts, json_response
from ..secrets import detect, digest, project_credentials

HOST = "huggingface.co"
HANDLE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9_-]{0,37}[A-Za-z0-9])?")
LEAK_FILENAME = re.compile(
    r"(?i)(?:^|/)(?:\.env(?:\.[a-z0-9_-]+)?|\.npmrc|\.pypirc|id_(?:rsa|ed25519|ecdsa)|.*\.(?:pem|key|pfx|p12)"
    r"|credentials\.json|service[-_]?account.*\.json|kubeconfig|secrets?\.(?:ya?ml|json|toml)"
    r"|.*\.(?:sqlite3?|sql|bak|dump))$"
)
RAW_FETCHABLE = re.compile(
    r"(?i)(?:^|/)(?:\.env(?:\.[a-z0-9_-]+)?|\.npmrc|\.pypirc|credentials\.json|secrets?\.(?:ya?ml|json|toml)|app\.py)$"
)
MAX_RAW_FETCHES = 5
MAX_RAW_TEXT = 131_072
KINDS = (("models", "/api/models"), ("datasets", "/api/datasets"), ("spaces", "/api/spaces"))


def _raw_path(kind, repo_id, rfilename):
    encoded_repo = "/".join(quote(part, safe="") for part in repo_id.split("/", 1))
    encoded_file = "/".join(quote(part, safe="") for part in rfilename.split("/"))
    prefix = "/spaces/" if kind == "spaces" else "/datasets/" if kind == "datasets" else "/"
    return f"{prefix}{encoded_repo}/raw/main/{encoded_file}"


def collect(network, author, *, limit=20, fetch_raw=True):
    """Inventory public HuggingFace models, datasets and Spaces for ``author`` and flag exposed files/tokens."""
    if network.mode != "passive" or not HANDLE.fullmatch(author):
        raise ValueError("Expected a valid HuggingFace organization or author handle in passive mode")
    if author.lower() in {item.lower() for item in HF_VENDOR_ORGS}:
        raise ValueError(f"{author} is a common vendor or Hub route, not an investigation target")
    size = max(1, min(int(limit), 25))
    address = network.provider_address(HOST, author)

    inventories = {}
    exposed_files = []
    raw_candidates = []
    credential_rows = []
    all_secrets = []
    raw_bodies = []

    for label, endpoint in KINDS:
        path = f"{endpoint}?{urlencode({'author': author, 'full': 'true', 'limit': size})}"
        exchange = network.fetch(HOST, address, "GET", path)
        raw_bodies.append(exchange[2])
        rows = json_response(exchange, HOST)
        if not isinstance(rows, list):
            raise ValueError(f"Invalid HuggingFace {label} response")
        names = []
        for item in rows[:size]:
            if not isinstance(item, dict) or item.get("private") is True:
                continue
            repo_id = str(item.get("id") or item.get("modelId") or "")[:160]
            if not repo_id or "/" not in repo_id:
                if repo_id:
                    names.append(repo_id)
            else:
                names.append(repo_id)
            siblings = item.get("siblings") if isinstance(item.get("siblings"), list) else []
            for sibling in siblings[:200]:
                rfile = str((sibling or {}).get("rfilename") or "")[:240]
                if not rfile:
                    continue
                if LEAK_FILENAME.search(rfile):
                    exposed_files.append({"kind": label, "repo": repo_id, "file": rfile})
                if fetch_raw and "/" in repo_id and RAW_FETCHABLE.search(rfile):
                    # Prioritize .env / secrets files ahead of app.py
                    priority = 0 if not rfile.lower().endswith("app.py") else 1
                    raw_candidates.append((priority, label, repo_id, rfile))
            meta_blob = json.dumps({
                "cardData": item.get("cardData"),
                "tags": item.get("tags"),
                "description": item.get("description"),
            }, ensure_ascii=False)
            found = list(detect(meta_blob))
            if found:
                all_secrets.extend(val for _, val in found)
                locator = f"https://huggingface.co/{'spaces/' if label == 'spaces' else 'datasets/' if label == 'datasets' else ''}{repo_id}"
                credential_rows.extend(
                    project_credentials([(k, v, {}) for k, v in found], HOST, locator, context=meta_blob)
                )
        inventories[label] = names

    raw_candidates.sort(key=lambda item: item[0])
    raw_inspected = []
    for _, label, repo_id, rfile in raw_candidates[:MAX_RAW_FETCHES]:
        try:
            file_exchange = network.fetch(HOST, address, "GET", _raw_path(label, repo_id, rfile))
        except (ProviderHTTPError, ValueError):
            continue
        if file_exchange[0] != 200 or not file_exchange[2]:
            continue
        raw_bodies.append(file_exchange[2][:MAX_RAW_TEXT])
        raw_inspected.append(f"{repo_id}:{rfile}")
        text = file_exchange[2][:MAX_RAW_TEXT].decode("utf-8", errors="replace")
        found = list(detect(text))
        if found:
            all_secrets.extend(val for _, val in found)
            locator = f"https://huggingface.co/{'spaces/' if label == 'spaces' else 'datasets/' if label == 'datasets' else ''}{repo_id}"
            credential_rows.extend(
                project_credentials(
                    [(k, v, {"File": rfile}) for k, v in found],
                    HOST,
                    locator,
                    context=text,
                )
            )

    facts = clean_facts({
        "author": author,
        "models": inventories.get("models", []),
        "datasets": inventories.get("datasets", []),
        "spaces": inventories.get("spaces", []),
        "exposed_files": exposed_files[:40],
        "raw_files_inspected": raw_inspected,
        "secret_hits": len(credential_rows),
    }, all_secrets)
    return facts, digest(b"\n".join(raw_bodies)), credential_rows, HOST
