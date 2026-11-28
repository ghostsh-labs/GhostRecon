"""Authorization differ.

Replays each captured request under several identities you control (two test
accounts plus logged-out) and compares the responses. The question it answers:
can account B reach something that should belong only to account A?

All requests go through GuardedClient, so scope and rate limits still apply.
Requests are replayed as-is (safe methods by default); the auth header set is
swapped per identity. State-changing methods are only sent with approved=True.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from .client import GuardedClient
from .importer import CapturedRequest
from .scope import SAFE_METHODS

# Identity = a label plus the auth headers that authenticate it. Build these
# from your own test accounts (copy the Cookie/Authorization you were issued).
@dataclass
class Identity:
    label: str
    headers: dict[str, str]        # e.g. {"Cookie": "...B's session..."}


ANON = Identity("anon", {})

# Volatile fields zeroed before comparing, so timestamps/nonces aren't "diffs".
_NOISE = re.compile(
    r'("(?:csrf|xsrf|nonce|timestamp|updated_at|created_at|expires|date|etag|request_id)"'
    r'\s*:\s*)("[^"]*"|\d+)',
    re.IGNORECASE,
)


def normalize(body: bytes) -> str:
    text = body.decode("utf-8", "replace")
    return _NOISE.sub(r'\1"_"', text)


def find_markers(body: bytes, markers: list[str]) -> list[str]:
    """Which of account A's identifiers appear in this response body.

    A leak the digest check misses: B's response differs from A's (different
    shape, extra fields) yet still contains A's user id / object id / email.
    """
    text = body.decode("utf-8", "replace")
    return [m for m in (markers or []) if m and len(m) >= 6 and m in text]


def digest(body: bytes) -> str:
    return hashlib.sha256(normalize(body).encode()).hexdigest()


@dataclass
class AuthzResult:
    request: CapturedRequest
    status: dict[str, int]          # label -> status code
    digest: dict[str, str]          # label -> normalized body digest
    verdict: str                    # see classify()
    note: str = ""

    @property
    def interesting(self) -> bool:
        return self.verdict not in ("properly_denied", "public", "error")


def classify(owner: str, others: dict[str, "tuple[int, str]"],
             owner_status: int, owner_digest: str) -> tuple[str, str]:
    """owner = the account that legitimately owns the resource (identity A).
    others = {label: (status, digest)} for B and anon."""
    if owner_status >= 400:
        return "error", f"owner got {owner_status}; nothing to compare"

    leaks = []
    for label, (status, dg) in others.items():
        if status < 400 and dg == owner_digest:
            leaks.append(label)
    if leaks:
        if "anon" in leaks:
            return "public_or_leak", "identical body served to logged-out user"
        return "cross_account_leak", f"identical body served to: {', '.join(leaks)}"

    partial = [l for l, (s, _) in others.items() if s < 400]
    if partial:
        return "review", f"{', '.join(partial)} got 2xx/3xx with a different body"
    return "properly_denied", "other identities were denied"


class AuthzDiffer:
    def __init__(self, client: GuardedClient, owner: Identity,
                 others: list[Identity], approve_writes: bool = False,
                 owner_markers: list[str] | None = None):
        self.client = client
        self.owner = owner
        self.others = others
        self.approve_writes = approve_writes
        # Account A's identifiers (user id, object ids, email). If any show up in
        # another identity's 2xx response, that's a leak even if bodies differ.
        self.owner_markers = owner_markers or []

    def _send(self, req: CapturedRequest, ident: Identity):
        if req.method not in SAFE_METHODS and not self.approve_writes:
            return None  # skip writes unless explicitly approved
        headers = {**req.safe_headers, **ident.headers}
        content = req.body.encode() if req.body else None
        resp = self.client.request(req.method, req.url, identity=ident.label,
                                   headers=headers, content=content,
                                   approved=self.approve_writes)
        return resp

    def run_one(self, req: CapturedRequest) -> AuthzResult | None:
        owner_resp = self._send(req, self.owner)
        if owner_resp is None:
            return None
        status = {self.owner.label: owner_resp.status_code}
        dgst = {self.owner.label: digest(owner_resp.content)}
        others = {}
        leaks = {}  # label -> list of A's markers found in that identity's body
        for ident in self.others:
            r = self._send(req, ident)
            if r is None:
                continue
            status[ident.label] = r.status_code
            dgst[ident.label] = digest(r.content)
            others[ident.label] = (r.status_code, dgst[ident.label])
            if r.status_code < 400:
                found = find_markers(r.content, self.owner_markers)
                if found:
                    leaks[ident.label] = found
        verdict, note = classify(self.owner.label, others,
                                 status[self.owner.label], dgst[self.owner.label])
        # Semantic leak overrides a benign digest verdict: B's 2xx body carries
        # A's identifiers even though it isn't byte-identical to A's response.
        if leaks and verdict not in ("cross_account_leak", "public_or_leak"):
            who = ", ".join(f"{k} leaked {v}" for k, v in leaks.items())
            verdict = "public_or_leak" if "anon" in leaks else "cross_account_leak"
            note = f"A's identifiers present in another identity's response: {who}"
        return AuthzResult(req, status, dgst, verdict, note)

    def run(self, requests: list[CapturedRequest]) -> list[AuthzResult]:
        results = []
        for req in requests:
            r = self.run_one(req)
            if r is not None:
                results.append(r)
        results.sort(key=lambda r: (not r.interesting, r.verdict))
        return results
