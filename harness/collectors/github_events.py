"""Passive GitHub public event and commit-diff secret monitor.

Catches newly open-sourced repositories (PublicEvent), recent pushes, and force-pushed / orphaned
commits (checking both ``head`` and ``before`` SHAs on force pushes, where panicked developers try
to overwrite accidentally committed secrets). Pure passive GETs to api.github.com; raw secrets are
masked before entering case state and retained only in the local case vault.
"""

import json
import os
import re
from urllib.parse import urlencode

from ..recon import ProviderHTTPError, clean_facts, json_response
from ..secrets import detect, digest, project_credentials, scrub

HOST = "api.github.com"
HANDLE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?")
REPO_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?/[A-Za-z0-9_.-]{1,100}")
COMMIT_SHA = re.compile(r"[0-9a-f]{40}")
ZERO_SHA = "0" * 40
SUSPICIOUS_FILE = re.compile(
    r"(?i)(?:^|/)(?:\.env(?:\.[a-z0-9_-]+)?|\.npmrc|\.pypirc|\.dockercfg|id_(?:rsa|ed25519|ecdsa)"
    r"|credentials\.json|service[-_]?account.*\.json|kubeconfig|secrets?\.(?:ya?ml|json|toml)"
    r"|terraform\.tfvars|\.htpasswd|wp-config\.php)$"
)


def github_credential():
    token = os.getenv("GITHUB_TOKEN", "").strip()
    if token and re.fullmatch(r"[A-Za-z0-9_.-]{16,200}", token):
        return f"Bearer {token}"
    return None


def _header(headers, name):
    return next((value for key, value in headers if key.lower() == name.lower()), "")


def collect(network, account, *, organization=True, max_commits=8, etag=None, seen_commits=()):
    """Poll public GitHub events for an organization or user and inspect unseen commit patches for secrets.

    Returns (observations, new_etag, latest_event_id, inspected_shas, summary).
    Each observation is (facts, sha256, credential_rows, platform).
    """
    if network.mode != "passive" or not HANDLE.fullmatch(account):
        raise ValueError("Expected a valid GitHub handle in passive mode")
    if not 1 <= max_commits <= 25:
        raise ValueError("max_commits must be between 1 and 25")
    subject = "github.com" if account.lower() == "github" else account
    address = network.provider_address(HOST, subject)
    credential = github_credential()
    route = f"/orgs/{account}/events" if organization else f"/users/{account}/events/public"
    path = f"{route}?{urlencode({'per_page': 30})}"
    exchange = network.fetch(HOST, address, "GET", path, provider_credential=credential, etag=etag)
    status, headers, body = exchange
    response_etag = _header(headers, "etag").strip() or etag or ""
    if status == 304:
        summary = {"account": account, "not_modified": True, "events_checked": 0, "commits_inspected": 0,
                   "newly_public_repos": [], "force_pushes": [], "suspicious_files": [], "secret_hits": 0}
        return [], response_etag, "", [], summary
    events = json_response(exchange, HOST)
    if not isinstance(events, list):
        raise ValueError("Invalid GitHub events response")

    latest_event_id = str(events[0].get("id", ""))[:40] if events and isinstance(events[0], dict) else ""
    known_shas = set(seen_commits or ())
    commit_queue = []  # [(repo, sha, forced)]
    newly_public = []
    created_repos = []
    force_pushes = []

    def enqueue(repo, sha, forced=False):
        if (REPO_NAME.fullmatch(repo) and isinstance(sha, str) and COMMIT_SHA.fullmatch(sha)
                and sha != ZERO_SHA and sha not in known_shas
                and not any(existing_sha == sha for _, existing_sha, _ in commit_queue)):
            commit_queue.append((repo, sha, forced))

    for event in events:
        if not isinstance(event, dict):
            continue
        kind = event.get("type")
        repo = str((event.get("repo") or {}).get("name") or "")
        payload = event.get("payload") if isinstance(event.get("payload"), dict) else {}
        if not REPO_NAME.fullmatch(repo):
            continue
        if kind == "PublicEvent":
            if repo not in newly_public:
                newly_public.append(repo)
        elif kind == "CreateEvent" and payload.get("ref_type") == "repository":
            if repo not in created_repos:
                created_repos.append(repo)
        elif kind == "PushEvent":
            head = str(payload.get("head") or "")
            before = str(payload.get("before") or "")
            forced = payload.get("forced") is True
            commits = payload.get("commits") if isinstance(payload.get("commits"), list) else []
            # If the push was force-pushed (or commits array omitted), inspect `before` first:
            # an overwritten commit is where panicked developers try to hide leaked credentials.
            if forced and COMMIT_SHA.fullmatch(before) and before != ZERO_SHA:
                force_pushes.append({"repo": repo, "overwritten_sha": before, "new_head": head[:40]})
                enqueue(repo, before, forced=True)
            for item in commits[:10]:
                if isinstance(item, dict):
                    enqueue(repo, str(item.get("sha") or ""), forced=forced)
            enqueue(repo, head, forced=forced)

    observations = []
    inspected = []
    suspicious_files = []
    total_secrets = 0

    for repo, sha, forced in commit_queue[:max_commits]:
        commit_path = f"/repos/{repo}/commits/{sha}"
        try:
            commit_exchange = network.fetch(HOST, address, "GET", commit_path, provider_credential=credential)
            if commit_exchange[0] == 404:
                continue
            commit_data = json_response(commit_exchange, HOST)
        except ProviderHTTPError as error:
            if error.status in {404, 409, 422}:
                continue
            raise
        if not isinstance(commit_data, dict):
            continue
        inspected.append(sha)
        commit_meta = commit_data.get("commit") if isinstance(commit_data.get("commit"), dict) else {}
        author_meta = commit_meta.get("author") if isinstance(commit_meta.get("author"), dict) else {}
        author = str((commit_data.get("author") or {}).get("login") or author_meta.get("email") or author_meta.get("name") or "")[:120]
        commit_date = str(author_meta.get("date") or "")[:40]
        files = commit_data.get("files") if isinstance(commit_data.get("files"), list) else []

        commit_rows = []
        all_secrets = []
        changed_names = []
        for file_entry in files[:40]:
            if not isinstance(file_entry, dict):
                continue
            filename = str(file_entry.get("filename") or "")[:300]
            if not filename:
                continue
            changed_names.append(filename)
            if SUSPICIOUS_FILE.search(filename):
                suspicious_files.append({"repo": repo, "commit": sha[:12], "file": filename, "forced": forced})
            patch = file_entry.get("patch")
            if not isinstance(patch, str) or not patch:
                continue
            # Scan added and removed diff lines alike: deleting a leaked secret in a later commit still leaves it exposed.
            diff_lines = "\n".join(
                line[1:] for line in patch.splitlines()
                if (line.startswith("+") and not line.startswith("+++"))
                or (line.startswith("-") and not line.startswith("---"))
            )
            found = list(detect(diff_lines))
            if not found:
                continue
            all_secrets.extend(val for _, val in found)
            locator = f"https://github.com/{repo}"
            supplied = {"File": filename, "Commit": sha, "Author": author, "Date": commit_date}
            raw_rows = [(kind, val, {}) for kind, val in found]
            commit_rows.extend(project_credentials(raw_rows, "github", locator, supplied, context=diff_lines))

        total_secrets += len(commit_rows)
        commit_evidence = json.dumps([commit_exchange[0], commit_exchange[1]], ensure_ascii=True).encode("ascii") + b"\n" + commit_exchange[2]
        commit_facts = clean_facts({
            "repo": repo,
            "commit_sha": sha,
            "forced_or_overwritten": forced,
            "files_changed": len(changed_names),
            "suspicious_files": [entry["file"] for entry in suspicious_files if entry["commit"] == sha[:12]][:20],
            "secret_matches": len(commit_rows),
        }, all_secrets)
        if commit_rows or forced or commit_facts["suspicious_files"]:
            observations.append((commit_facts, digest(commit_evidence), commit_rows, HOST))

    events_evidence = json.dumps([status, headers], ensure_ascii=True).encode("ascii") + b"\n" + body
    summary = clean_facts({
        "account": account,
        "events_checked": len(events),
        "commits_queued": len(commit_queue),
        "commits_inspected": len(inspected),
        "newly_public_repos": newly_public[:20],
        "created_repos": created_repos[:20],
        "force_pushes": force_pushes[:20],
        "suspicious_files": suspicious_files[:20],
        "secret_hits": total_secrets,
    })
    observations.insert(0, (summary, digest(events_evidence), [], HOST))
    return observations, response_etag, latest_event_id, inspected, summary
