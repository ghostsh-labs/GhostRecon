"""Incremental Certificate Transparency issuance poller and live CT firehose stream filter.

Supports two complementary low-latency discovery paths:
1. Cursor-based incremental polling against Cert Spotter (/v1/issuances?...&after=ID) with crt.sh fallback,
   returning only newly minted certificates since the last cursor.
2. Stream filtering over CertStream-compatible JSONL lines (--ct-stdin or local stream file) to match newly
   issued leaf SANs for target root domains and brand lookalike keywords in real time.
"""

import json
import os
import re
import socket
from urllib.parse import urlencode

from ..recon import ProviderHTTPError, clean_domain, digest, json_response, observation
from ..scope import domain
from . import ct_passive

CERTSPOTTER = "api.certspotter.com"
CRTSH = ct_passive.HOST


def certspotter_credential():
    token = os.getenv("CERTSPOTTER_API_KEY", "").strip()
    if token and re.fullmatch(r"[A-Za-z0-9_.-]{16,200}", token):
        return f"Bearer {token}"
    return None


def poll_delta(network, root_domain, *, after_id=None, known_hosts=()):
    """Fetch newly issued certificates for ``root_domain`` since ``after_id``.

    Returns (facts, sha256, platform, next_cursor, fresh_hosts).
    """
    target = domain(root_domain)
    known = {clean_domain(item) for item in (known_hosts or ())}
    known.discard("")
    query = {"domain": target, "include_subdomains": "true", "expand": "dns_names"}
    if after_id and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", str(after_id)):
        query["after"] = str(after_id)
    transient = (ProviderHTTPError, TimeoutError, socket.timeout, ConnectionError)
    next_cursor = str(after_id or "")
    try:
        path = "/v1/issuances?" + urlencode(query)
        exchange = network.fetch(CERTSPOTTER, network.provider_address(CERTSPOTTER, target), "GET", path,
                                 provider_credential=certspotter_credential())
        payload = json_response(exchange, CERTSPOTTER)
        if not isinstance(payload, list):
            raise ValueError("Expected a Cert Spotter issuance list")
        candidates = []
        for item in payload:
            if not isinstance(item, dict):
                continue
            if item.get("id"):
                next_cursor = str(item["id"])[:64]
            names = item.get("dns_names")
            if isinstance(names, list):
                candidates.extend(val for val in names if isinstance(val, str))
        platform = CERTSPOTTER
    except transient:
        # Fallback to crt.sh snapshot and diff against known_hosts locally.
        path = "/?" + urlencode({"q": "%." + target, "output": "json"})
        exchange = network.fetch(CRTSH, network.provider_address(CRTSH, target), "GET", path)
        payload = json_response(exchange, CRTSH)
        candidates = list(ct_passive.names_from(payload, "name_value"))
        platform = CRTSH

    observed = sorted({
        name for raw in candidates
        if (name := clean_domain(raw)) and (name == target or name.endswith("." + target))
        and not network.scope.excluded(name)
    })
    fresh = [name for name in observed if name not in known]
    obs_facts, sha256, _, _ = observation(platform, exchange, {
        "domain": target,
        "hostnames": observed[:500],
        "new_hostnames": fresh[:200],
        "cursor": next_cursor,
    })
    return obs_facts, sha256, platform, next_cursor, fresh


def filter_stream_lines(lines, watched_domains=(), brand_keywords=(), scope=None):
    """Filter CertStream-compatible JSONL messages for newly issued target subdomains and brand lookalikes.

    Accepts either CertStream ``certificate_update`` payloads (``data.leaf_cert.all_domains``) or simple
    ``{"dns_names": [...]}`` JSON lines. Returns (matched_subdomains, lookalike_domains, digest_hex).
    """
    roots = [domain(item) for item in watched_domains]
    keywords = [re.sub(r"[^a-z0-9-]", "", kw.lower()) for kw in brand_keywords if kw and len(kw.strip()) >= 3]
    keywords = [kw for kw in keywords if len(kw) >= 3]

    matched_subdomains = set()
    lookalikes = set()
    raw_chunks = []

    for raw_line in lines:
        text = raw_line.decode("utf-8", errors="replace") if isinstance(raw_line, (bytes, bytearray)) else str(raw_line)
        stripped = text.strip()
        if not stripped:
            continue
        raw_chunks.append(stripped.encode("utf-8"))
        try:
            row = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if not isinstance(row, dict):
            continue
        names = []
        if isinstance(row.get("dns_names"), list):
            names.extend(val for val in row["dns_names"] if isinstance(val, str))
        data = row.get("data") if isinstance(row.get("data"), dict) else {}
        leaf = data.get("leaf_cert") if isinstance(data.get("leaf_cert"), dict) else {}
        if isinstance(leaf.get("all_domains"), list):
            names.extend(val for val in leaf["all_domains"] if isinstance(val, str))

        for candidate in names:
            name = clean_domain(candidate)
            if not name or (scope is not None and scope.excluded(name)):
                continue
            in_root = any(name == root or name.endswith("." + root) for root in roots)
            if in_root:
                matched_subdomains.add(name)
            elif keywords and any(kw in name.split(".")[0] or f"{kw}-" in name or f"-{kw}" in name for kw in keywords):
                lookalikes.add(name)

    evidence_sha = digest(b"\n".join(raw_chunks)) if raw_chunks else digest(b"")
    return sorted(matched_subdomains)[:500], sorted(lookalikes)[:200], evidence_sha
