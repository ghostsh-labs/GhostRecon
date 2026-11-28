
"""Credential projections. Raw evidence is held only in process memory."""

import hashlib
import re
from urllib.parse import quote, quote_plus


PATTERNS = {
    "private_key": re.compile(r"(?is)-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----.*?(?:-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|\Z)"),
    "connection_string": re.compile(r"""(?i)\b[a-z][a-z0-9+.-]*://[^/\s"'<>]+:[^/\s"'<>]+@[^\s"'<>]+"""),
    "github_token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{12,}|github_pat_[A-Za-z0-9_]{12,})"),
    "service_token": re.compile(
        r"\b(?:AIza[A-Za-z0-9_-]{35}|xox[baprs]-[A-Za-z0-9-]{12,}|npm_[A-Za-z0-9]{24,}"
        r"|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{12,})"
    ),
    "gitlab_token": re.compile(r"\bglpat-[A-Za-z0-9_-]{12,}"),
    "aws_access_key": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    "authorization": re.compile(r"(?i)\b(?:Bearer|Basic)\s+([A-Za-z0-9+/_.=-]{4,})"),
    "credential_assignment": re.compile(
        r"""(?ix)\b[a-z0-9_-]*(?:api[_-]?key|token|password|passwd|secret|connection[_-]?string|database[_-]?url)"""
        r"""[a-z0-9_-]*["']?\s*[:=]\s*["']?([^\s"'<>;,]+)"""
    ),
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def mask(value, kind=""):
    if kind in {"private_key", "connection_string"} or len(value) < 12:
        return "********"
    return value[:4] + "********" + value[-2:]


def detect(text):
    for kind, pattern in PATTERNS.items():
        for match in pattern.finditer(text):
            value = match[1] if match.lastindex else match[0]
            yield kind, value


def scrub(value, secrets=()):
    """Remove known values, their URL encodings, and detectable credentials."""
    for secret in sorted(set(secrets), key=len, reverse=True):
        for version in {secret, quote(secret, safe=""), quote_plus(secret)}:
            if version:
                value = value.replace(version, "[redacted]")
    for pattern in PATTERNS.values():
        value = pattern.sub("[redacted]", value)
    return value


def credential_rows(text, gitleaks=None):
    if gitleaks is None:
        return [(kind, value, {}) for kind, value in detect(text)]
    if not isinstance(gitleaks, list):
        raise ValueError("Expected a Gitleaks JSON array")
    rows = []
    for item in gitleaks:
        if not isinstance(item, dict) or not isinstance(item.get("Secret"), str):
            raise ValueError("Invalid Gitleaks evidence row")
        if item["Secret"]:
            rows.append((str(item.get("RuleID", "credential")), item["Secret"], item))
    return rows


def project_credentials(rows, platform, locator, supplied=None, *, known=()):
    all_values = [value for _, value, _ in rows] + list(known)
    for kind, value, item in rows:
        item = {**(supplied or {}), **item}
        fields = {}
        for name, key in (("file_path", "File"), ("commit_sha", "Commit"),
                          ("author_handle", "Author"), ("commit_date", "Date")):
            fields[name] = scrub(str(item.get(key) or ""), all_values)[:400]
        if not re.fullmatch(r"[a-fA-F0-9]{7,64}", fields["commit_sha"]):
            fields["commit_sha"] = ""
        preview = mask(value, kind)
        if any(secret and secret in preview for secret in all_values):
            preview = "********"
        yield {
            "secret_type": scrub(kind, all_values)[:80],
            "source_platform": platform,
            "repo_or_url": scrub(locator, all_values)[:400],
            **fields,
            "masked_preview": preview,
        }
