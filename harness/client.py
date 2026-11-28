"""Guarded HTTP client. Every request passes the scope guard, the rate limiter
and the method gate, and is logged (blocked attempts too).

Redirects are followed manually so each hop is re-checked against scope.
State-changing methods (POST/PUT/PATCH/DELETE) need approved=True.
"""
from __future__ import annotations

import hashlib
import random
import threading
import time
from urllib.parse import urljoin

import httpx

from . import db
from .scope import SAFE_METHODS, Scope, ScopeError

USER_AGENT = "bugbounty-harness/0.1 (authorized testing)"


class RateLimiter:
    """Paced requester with an adaptive noise governor: a fixed base interval,
    plus small jitter (so traffic isn't a metronome) and exponential backoff when
    the target pushes back (429/503/connection errors), decaying back on success.
    Keeps us from hammering a target into rate-limits or a ban during live testing."""

    def __init__(self, rps: float, max_backoff: float = 10.0):
        self.base = 1.0 / rps if rps > 0 else 0.0
        self.interval = self.base
        self.max_backoff = max_backoff
        self._next = 0.0
        self._lock = threading.Lock()

    def wait(self) -> None:
        with self._lock:
            now = time.monotonic()
            # up to +25% jitter so requests aren't perfectly periodic
            iv = self.interval * (1.0 + random.random() * 0.25) if self.interval else 0.0
            delay = self._next - now
            self._next = max(now, self._next) + iv
        if delay > 0:
            time.sleep(delay)

    def penalize(self) -> None:
        """Target pushed back (429/503/error) — back off future requests."""
        with self._lock:
            self.interval = min((self.interval * 2) or 1.0, self.max_backoff)

    def relax(self) -> None:
        """Clean response — ease the interval back toward the base rate."""
        with self._lock:
            if self.interval > self.base:
                self.interval = max(self.base, self.interval * 0.8)


class GuardedClient:
    def __init__(self, scope: Scope, conn, transport: httpx.BaseTransport | None = None,
                 max_redirects: int = 5, timeout: float = 15.0):
        self.scope = scope
        self.conn = conn
        self.limiter = RateLimiter(scope.rate_limit_rps)
        self.max_redirects = max_redirects
        headers = {"User-Agent": USER_AGENT, **scope.required_headers}
        self.http = httpx.Client(headers=headers, timeout=timeout,
                                 follow_redirects=False, transport=transport)

    def request(self, method: str, url: str, *, identity: str | None = None,
                headers: dict | None = None, approved: bool = False,
                follow: bool = True, **kwargs) -> httpx.Response:
        method = method.upper()
        if method not in SAFE_METHODS and not approved:
            self._block(method, url, identity, f"{method} requires approved=True")
        for _ in range(self.max_redirects + 1):
            try:
                self.scope.check(url)
            except ScopeError as e:
                self._block(method, url, identity, str(e))
            self.limiter.wait()
            try:
                resp = self.http.request(method, url, headers=headers, **kwargs)
            except (httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadTimeout):
                self.limiter.penalize()   # target struggling - back off before next
                raise
            # adaptive noise governor: back off on push-back, ease up on clean responses
            if resp.status_code in (429, 503):
                self.limiter.penalize()
            else:
                self.limiter.relax()
            body = resp.content
            db.log_request(self.conn, self.scope.name, method, url, identity,
                           status=resp.status_code,
                           response_hash=hashlib.sha256(body).hexdigest(),
                           response_len=len(body))
            # follow=False: return the first response as-is (e.g. to inspect a
            # redirect's Location for open-redirect detection) without chasing it.
            if not resp.is_redirect or not follow:
                return resp
            url = urljoin(url, resp.headers["location"])
            if resp.status_code in (301, 302, 303) and method not in ("GET", "HEAD"):
                method, kwargs = "GET", {}
        raise ScopeError(f"too many redirects (>{self.max_redirects})")

    def get(self, url: str, **kwargs) -> httpx.Response:
        return self.request("GET", url, **kwargs)

    def _block(self, method, url, identity, reason):
        db.log_request(self.conn, self.scope.name, method, url, identity, blocked_reason=reason)
        raise ScopeError(reason)

    def close(self) -> None:
        self.http.close()
