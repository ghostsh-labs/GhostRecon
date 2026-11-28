"""Scope guard: decides whether a URL may be touched. Deny by default.

A program file (programs/<name>.yaml) lists in-scope and out-of-scope entries.
Entries are host patterns with an optional path prefix:
    example.com            exact host
    *.example.com          any subdomain (NOT the apex)
    api.example.com/v2     host + path prefix
Out-of-scope always wins over in-scope.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import yaml

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


class ScopeError(Exception):
    """Raised when a request would leave the authorized scope."""


@dataclass(frozen=True)
class Rule:
    host: str          # lowercased; may start with "*."
    path: str = "/"    # path prefix

    @classmethod
    def parse(cls, entry: str) -> "Rule":
        entry = entry.strip().lower()
        if "://" in entry:
            entry = entry.split("://", 1)[1]
        host, _, path = entry.partition("/")
        if not host:
            raise ValueError(f"empty host in scope entry: {entry!r}")
        return cls(host=host.rstrip("."), path="/" + path)

    def matches(self, host: str, path: str) -> bool:
        if self.host.startswith("*."):
            base = self.host[2:]
            host_ok = host.endswith("." + base)
        else:
            host_ok = host == self.host
        if not host_ok:
            return False
        prefix = self.path.rstrip("/")
        return not prefix or path == prefix or path.startswith(prefix + "/")


@dataclass
class Scope:
    name: str
    in_scope: list[Rule]
    out_of_scope: list[Rule] = field(default_factory=list)
    allowed_ports: set[int] = field(default_factory=lambda: {80, 443})
    rate_limit_rps: float = 1.0
    automation_allowed: bool = False
    required_headers: dict[str, str] = field(default_factory=dict)

    @classmethod
    def load(cls, path: str | Path) -> "Scope":
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        if not data.get("in_scope"):
            raise ValueError("program file must list at least one in_scope entry")
        return cls(
            name=data["name"],
            in_scope=[Rule.parse(e) for e in data["in_scope"]],
            out_of_scope=[Rule.parse(e) for e in data.get("out_of_scope", [])],
            allowed_ports=set(data.get("allowed_ports", [80, 443])),
            rate_limit_rps=float(data.get("rate_limit_rps", 1.0)),
            automation_allowed=bool(data.get("automation_allowed", False)),
            required_headers=dict(data.get("required_headers", {})),
        )

    def check(self, url: str) -> None:
        """Raise ScopeError unless the URL is in scope."""
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https"):
            raise ScopeError(f"scheme not allowed: {parts.scheme!r}")
        if parts.username or parts.password:
            raise ScopeError("URLs with credentials are not allowed")
        host = (parts.hostname or "").rstrip(".")
        if not host:
            raise ScopeError("missing host")
        port = parts.port or (443 if parts.scheme == "https" else 80)
        if port not in self.allowed_ports:
            raise ScopeError(f"port {port} not allowed")
        path = parts.path or "/"

        if _is_ip(host) and not any(r.host == host for r in self.in_scope):
            raise ScopeError(f"raw IP not explicitly in scope: {host}")
        for rule in self.out_of_scope:
            if rule.matches(host, path):
                raise ScopeError(f"out of scope: {host}{path} (rule {rule.host}{rule.path})")
        if not any(rule.matches(host, path) for rule in self.in_scope):
            raise ScopeError(f"not in scope: {host}{path}")

    def allows(self, url: str) -> bool:
        try:
            self.check(url)
            return True
        except ScopeError:
            return False


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False
