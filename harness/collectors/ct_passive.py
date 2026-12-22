"""Collect historical certificate names without resolving the seed."""

import socket
from urllib.parse import urlencode

from ..scope import domain

HOST = "crt.sh"
# Cert Spotter indexes the same CT logs and answers when crt.sh is overloaded (frequent 502/503).
FALLBACK = "api.certspotter.com"


def names_from(payload, field):
    if not isinstance(payload, list):
        raise ValueError("Expected a certificate transparency result list")
    for item in payload:
        values = item.get(field, []) if isinstance(item, dict) else []
        if isinstance(values, str):
            values = values.splitlines()
        yield from (value for value in values if isinstance(value, str))


def collect(network, value):
    from ..recon import ProviderHTTPError, clean_domain, json_response, observation

    value = domain(value)
    transient = (ProviderHTTPError, TimeoutError, socket.timeout, ConnectionError)
    try:
        path = "/?" + urlencode({"q": "%." + value, "output": "json"})
        exchange = network.fetch(HOST, network.provider_address(HOST, value), "GET", path)
        host, candidates = HOST, list(names_from(json_response(exchange, HOST), "name_value"))
    except transient as primary:
        path = "/v1/issuances?" + urlencode({"domain": value, "include_subdomains": "true", "expand": "dns_names"})
        try:
            exchange = network.fetch(FALLBACK, network.provider_address(FALLBACK, value), "GET", path)
            host, candidates = FALLBACK, list(names_from(json_response(exchange, FALLBACK), "dns_names"))
        except transient as secondary:
            raise ValueError(f"Certificate transparency lookup failed. crt.sh: {str(primary) or 'timed out'}; "
                             f"Cert Spotter: {str(secondary) or 'timed out'}") from secondary
    names = {name for line in candidates
             if (name := clean_domain(line)) and (name == value or name.endswith("." + value))}
    return observation(host, exchange, sorted(names)[:500])
