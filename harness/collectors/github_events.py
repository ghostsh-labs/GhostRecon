"""Passive GitHub public event and commit-diff secret monitor.

Catches newly open-sourced repositories (PublicEvent), recent pushes, and force-pushed / orphaned
commits, where panicked developers try to overwrite accidentally committed secrets. GitHub's events
feed names only the ``before`` and ``head`` SHAs of a push: it says neither which commits the push
contained nor whether it was forced, so both are read from the compare endpoint. Pure passive GETs to
api.github.com; raw secrets are masked before entering case state and retained only in the local case
vault.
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
UNAVAILABLE = {404, 409, 422}
OVERSIZED = "evidence limit"  # Network.request refuses a body over its size cap with this message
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


def _compare(network, address, credential, repo, base, head):
    """(status, commit SHAs newest first) for base...head, or None when GitHub cannot compare them: no common
    history, a deleted commit, or a diff larger than the evidence limit."""
    try:
        data = json_response(network.fetch(HOST, address, "GET", f"/repos/{repo}/compare/{base}...{head}",
                                           provider_credential=credential), HOST)
    except ProviderHTTPError as error:
        if error.status in UNAVAILABLE:
            return None
        raise
    except ValueError as error:
        if OVERSIZED in str(error):
            return None
        raise
    if not isinstance(data, dict):
        return None
    commits = data.get("commits") if isinstance(data.get("commits"), list) else []
    shas = [str(item.get("sha") or "") for item in commits if isinstance(item, dict)]
    return str(data.get("status") or ""), shas[::-1]


def collect(network, account, *, organization=True, max_commits=8, etag=None, seen_commits=(), seen_events=()):
    """Poll public GitHub events for an organization or user and inspect unseen commit patches for secrets.

    Returns (observations, new_etag, latest_event_id, inspected_shas, summary, handled).
    Each observation is (facts, sha256, credential_rows, platform). ``handled`` holds keys to pass back as
    ``seen_events``. At most ``max_commits`` commits and as many pushes are looked up per call; when work is left
    over, summary["incomplete"] is true and new_etag is empty, so the next poll reads the feed again instead of
    being told that nothing changed.
    """
    if network.mode != "passive" or not HANDLE.fullmatch(account):
        raise ValueError("Expected a valid GitHub handle in passive mode")
    if not 1 <= max_commits <= 25:
        raise ValueError("max_commits must be between 1 and 25")
    subject = "github.com" if account.lower() == "github" else account
    address = network.provider_address(HOST, subject)
    credential = github_credential()
    route = f"/orgs/{account}/events" if organization else f"/users/{account}/events/public"
    path = f"{route}?{urlencode({'per_page': 100})}"
    exchange = network.fetch(HOST, address, "GET", path, provider_credential=credential, etag=etag)
    status, headers, body = exchange
    response_etag = _header(headers, "etag").strip() or etag or ""
    if status == 304:
        summary = {"account": account, "not_modified": True, "events_checked": 0, "commits_inspected": 0,
                   "newly_public_repos": [], "force_pushes": [], "suspicious_files": [], "secret_hits": 0,
                   "incomplete": False}
        return [], response_etag, "", [], summary, []
    events = json_response(exchange, HOST)
    if not isinstance(events, list):
        raise ValueError("Invalid GitHub events response")

    latest_event_id = str(events[0].get("id", ""))[:40] if events and isinstance(events[0], dict) else ""
    known_shas = set(seen_commits or ())
    seen = set(seen_events or ())
    handled = []
    pushes = []  # [(event_id, repo, before, head)], newest first
    newly_public = []
    created_repos = []
    force_pushes = []

    for event in events:
        if not isinstance(event, dict):
            continue
        kind = event.get("type")
        event_id = str(event.get("id") or "")[:40]
        repo = str((event.get("repo") or {}).get("name") or "")
        payload = event.get("payload") if isinstance(event.get("payload"), dict) else {}
        if not REPO_NAME.fullmatch(repo) or event_id in seen:
            continue
        if kind == "PublicEvent":
            handled.append(event_id)
            if repo not in newly_public:
                newly_public.append(repo)
        elif kind == "CreateEvent" and payload.get("ref_type") == "repository":
            handled.append(event_id)
            if repo not in created_repos:
                created_repos.append(repo)
        elif kind == "PushEvent":
            head, before = str(payload.get("head") or ""), str(payload.get("before") or "")
            if COMMIT_SHA.fullmatch(head) and head != ZERO_SHA:
                pushes.append((event_id, repo, before, head))

    observations = []
    inspected = []
    suspicious_files = []
    total_secrets = 0
    commits_looked_up = 0

    def inspect(repo, sha, forced):
        """Scan one commit's patch. Returns False when GitHub no longer serves it."""
        nonlocal total_secrets
        commit_path = f"/repos/{repo}/commits/{sha}"
        try:
            commit_exchange = network.fetch(HOST, address, "GET", commit_path, provider_credential=credential)
            commit_data = json_response(commit_exchange, HOST)
        except ProviderHTTPError as error:
            if error.status in UNAVAILABLE:
                return False
            raise
        except ValueError as error:
            if OVERSIZED in str(error):
                return False
            raise
        if not isinstance(commit_data, dict):
            return False
        inspected.append(sha)
        known_shas.add(sha)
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
        return True

    def report_forced(event_id, repo, before, head):
        key = f"{event_id}:forced"  # a push finished over several polls is still announced once
        if key not in seen:
            seen.add(key)
            handled.append(key)
            force_pushes.append({"repo": repo, "overwritten_sha": before, "new_head": head})

    incomplete = False
    try:
        for index, (event_id, repo, before, head) in enumerate(pushes):
            if index >= max_commits or commits_looked_up >= max_commits:
                incomplete = True
                break
            queue = [(head, False)]
            if COMMIT_SHA.fullmatch(before) and before != ZERO_SHA:
                compared = _compare(network, address, credential, repo, before, head)
                if compared is None:
                    # Whether the push was forced is unknown, so it is not reported as such; both ends are still read.
                    queue = [(before, False), (head, False)]
                else:
                    status_name, added = compared
                    queue += [(sha, False) for sha in added]
                    if status_name in {"diverged", "behind"}:
                        # The push dropped commits. Look at those first: that is where a leaked secret was "removed".
                        report_forced(event_id, repo, before, head)
                        dropped = _compare(network, address, credential, repo, head, before)
                        queue = [(sha, True) for sha in (before, *(dropped[1] if dropped else ()))] + queue
            finished = True
            for sha, forced in queue:
                if not COMMIT_SHA.fullmatch(sha) or sha in known_shas or f"{sha}:gone" in seen:
                    continue
                if commits_looked_up >= max_commits:
                    finished = False
                    break
                commits_looked_up += 1
                if not inspect(repo, sha, forced):
                    seen.add(f"{sha}:gone")
                    handled.append(f"{sha}:gone")
            if not finished:
                incomplete = True
                break
            handled.append(event_id)
    except (ProviderHTTPError, TimeoutError, ConnectionError):
        # Rate limited or cut off part-way: keep what was read and finish on a later poll.
        if not (inspected or handled):
            raise
        incomplete = True

    events_evidence = json.dumps([status, headers], ensure_ascii=True).encode("ascii") + b"\n" + body
    summary = clean_facts({
        "account": account,
        "events_checked": len(events),
        "pushes_queued": len(pushes),
        "commits_inspected": len(inspected),
        "newly_public_repos": newly_public[:100],
        "created_repos": created_repos[:20],
        "force_pushes": force_pushes[:20],
        "suspicious_files": suspicious_files[:20],
        "secret_hits": total_secrets,
        "incomplete": incomplete,
    })
    observations.insert(0, (summary, digest(events_evidence), [], HOST))
    return observations, "" if incomplete else response_etag, latest_event_id, inspected, summary, handled
