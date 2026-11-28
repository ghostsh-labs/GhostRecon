
"""Collect historical certificate names without resolving the seed."""

import http.client
from urllib.parse import urlencode

from ..scope import domain

HOST = "crt.sh"
RETRYABLE = {408, 429, 500, 502, 503, 504}


def collect(network, value):
    from ..recon import clean_domain, json_response, observation

    value = domain(value)
    address = network.provider_address(HOST, value)
    path = "/?" + urlencode({"q": "%." + value, "output": "json"})
    for attempt in range(2):
        try:
            exchange = network.request(HOST, address, "GET", path)
        except (TimeoutError, ConnectionError, http.client.RemoteDisconnected):
            if attempt:
                raise
            continue
        if exchange[0] not in RETRYABLE or attempt:
            break
        if any(key.lower() == "retry-after" for key, _ in exchange[1]):
            # Let the operator retry later when the provider supplies its own window.
            break

    payload = json_response(exchange)
    if not isinstance(payload, list):
        raise ValueError("Expected a certificate transparency result list")
    names = {name for item in payload for line in item["name_value"].splitlines()
             if (name := clean_domain(line)) and (name == value or name.endswith("." + value))}
    return observation(HOST, exchange, sorted(names)[:500])
