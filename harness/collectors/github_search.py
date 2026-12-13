"""Passive GitHub cross-repository & code-fragment search for off-org leaks mentioning a root domain.

Always searches public repositories mentioning the target domain (works unauthenticated). When
``GITHUB_TOKEN`` is set in the environment, also searches public code fragments for `.env`, config
and deployment files mentioning the domain and scans matching text fragments for leaked credentials.
"""

import json
import re
from urllib.parse import urlencode

from ..orgs import VENDOR_ORGS
from ..recon import ProviderHTTPError, clean_facts, json_response
from ..scope import domain
from ..secrets import detect, digest, project_credentials
from .github_events import HOST, github_credential

HANDLE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?")


def collect(network, root_domain, *, limit=15):
    """Search GitHub for public repositories and code leaks referencing ``root_domain``."""
    if network.mode != "passive":
        raise ValueError("github-search runs in passive mode only")
    target = domain(root_domain)
    size = max(1, min(int(limit), 25))
    address = network.provider_address(HOST, target)
    credential = github_credential()

    repo_path = "/search/repositories?" + urlencode({"q": f'"{target}"', "per_page": size})
    repo_exchange = network.fetch(HOST, address, "GET", repo_path, provider_credential=credential)
    repo_payload = json_response(repo_exchange, HOST)
    items = repo_payload.get("items") if isinstance(repo_payload, dict) else None
    if not isinstance(items, list):
        raise ValueError("Invalid GitHub repository search response")

    repositories = []
    discovered_orgs = set()
    credential_rows = []
    all_secrets = []
    raw_bodies = [repo_exchange[2]]

    for item in items[:size]:
        if not isinstance(item, dict) or item.get("private") is True:
            continue
        full_name = str(item.get("full_name") or "")[:140]
        owner = item.get("owner") if isinstance(item.get("owner"), dict) else {}
        login = str(owner.get("login") or "")
        owner_type = str(owner.get("type") or "")
        desc = str(item.get("description") or "")[:300]
        if full_name:
            repositories.append({"full_name": full_name, "owner_type": owner_type, "description": desc})
        if owner_type == "Organization" and HANDLE.fullmatch(login) and login.lower() not in VENDOR_ORGS:
            discovered_orgs.add(login)
        for kind, val in detect(desc):
            all_secrets.append(val)
            credential_rows.extend(
                project_credentials([(kind, val, {})], "github", f"https://github.com/{full_name}", context=desc)
            )

    code_matches = []
    code_search_note = ""
    if credential:
        query = f'"{target}" (filename:.env OR filename:config OR filename:docker-compose OR filename:.npmrc)'
        code_path = "/search/code?" + urlencode({"q": query, "per_page": size})
        try:
            code_exchange = network.fetch(HOST, address, "GET", code_path, provider_credential=credential)
            raw_bodies.append(code_exchange[2])
            code_payload = json_response(code_exchange, HOST)
            for hit in (code_payload.get("items") or [])[:size] if isinstance(code_payload, dict) else []:
                if not isinstance(hit, dict):
                    continue
                repo_info = hit.get("repository") if isinstance(hit.get("repository"), dict) else {}
                repo_name = str(repo_info.get("full_name") or "")[:140]
                file_path = str(hit.get("path") or "")[:240]
                if repo_name and file_path:
                    code_matches.append({"repo": repo_name, "path": file_path})
                blob = json.dumps(hit.get("text_matches") or [], ensure_ascii=False)
                for kind, val in detect(blob):
                    all_secrets.append(val)
                    credential_rows.extend(
                        project_credentials(
                            [(kind, val, {"File": file_path})],
                            "github",
                            f"https://github.com/{repo_name}",
                            context=blob,
                        )
                    )
        except ProviderHTTPError as error:
            code_search_note = f"code search skipped ({error})"
    else:
        code_search_note = "set GITHUB_TOKEN to enable GitHub /search/code fragment scanning"

    facts = clean_facts({
        "domain": target,
        "repositories": repositories,
        "github_orgs": sorted(discovered_orgs)[:20],
        "code_matches": code_matches,
        "secret_hits": len(credential_rows),
        **({"note": code_search_note} if code_search_note else {}),
    }, all_secrets)
    return facts, digest(b"\n".join(raw_bodies)), credential_rows, HOST
