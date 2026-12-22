
"""Inventory public repository and gist metadata through the provider transport."""

import re
import time
from urllib.parse import urlencode

from ..recon import json_response, observation
from .github_events import github_credential

HOST = "api.github.com"
HANDLE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?")


def _request(network, address, path, provider_credential):
    if provider_credential is None:
        return network.request(HOST, address, "GET", path)
    try:
        return network.request(HOST, address, "GET", path, provider_credential=provider_credential)
    except TypeError as err:
        if "provider_credential" not in str(err):
            raise
        return network.request(HOST, address, "GET", path)


def fetch(network, address, path, *, provider_credential=None):
    result = _request(network, address, path, provider_credential)
    headers = {key.lower(): value for key, value in result[1]}
    throttled = result[0] == 429 or (result[0] == 403 and
                                    (headers.get("x-ratelimit-remaining") == "0" or "retry-after" in headers))
    if throttled:
        if "retry-after" in headers:
            wait = int(headers["retry-after"])
        elif "x-ratelimit-reset" in headers:
            wait = int(headers["x-ratelimit-reset"]) - time.time()
        else:
            wait = 2
        if wait > 10:
            raise ValueError("GitHub rate-limit window exceeds the retry budget")
        time.sleep(max(1, wait))
        result = _request(network, address, path, provider_credential)
    return result


def collect(network, account, organization, include_forks, limit):
    if network.mode != "passive" or not HANDLE.fullmatch(account) or not 1 <= limit <= 40:
        raise ValueError("Expected a GitHub account and a bounded inventory limit")
    address = network.provider_address(HOST, "github.com" if account.lower() == "github" else account)
    credential = github_credential()
    paths = [("repositories", f"/{'orgs' if organization else 'users'}/{account}/repos")]
    if not organization:
        paths.append(("gists", f"/users/{account}/gists"))
    for source, path in paths:
        count = 0
        size = min(limit, 20)
        for page in range(1, 4):
            query = {"per_page": size, "page": page}
            if source == "repositories":
                query["type"] = "public" if organization else "owner"
            exchange = fetch(network, address, path + "?" + urlencode(query), provider_credential=credential)
            raw = json_response(exchange)
            if not isinstance(raw, list):
                raise ValueError("Invalid GitHub inventory response")
            entries = []
            for item in raw[:size]:
                if source == "repositories":
                    if (item.get("private") is False and (include_forks or item.get("fork") is False)
                            and re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", item.get("name", ""))):
                        entries.append({"name": item["name"], "fork": item["fork"] is True})
                elif item.get("public") is True and re.fullmatch(r"[A-Fa-f0-9]{5,64}", item.get("id", "")):
                    entries.append({"id": item["id"]})
            entries = entries[:limit - count]
            yield observation(HOST, exchange, {"inventory": source, "entries": entries})
            count += len(entries)
            if len(raw) < size or count >= limit:
                break
