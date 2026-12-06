
"""Credential projections. Raw evidence is held only in process memory."""

import hashlib
import math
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

# Fixed application salt: dedup is deterministic across runs and the raw value is never stored,
# while a bare SHA-256 of a short/low-entropy secret stays off a rainbow table.
SECRET_SALT = b"ghostrecon.secret.v1\0"

# Generic credential_assignment catches page noise. These regions and values are dropped for that
# rule only; the high-precision patterns (AIza, AKIA, private keys...) still scan the whole text.
NOISE_REGIONS = re.compile(r"(?is)<svg\b.*?</svg>|<style\b.*?</style>|data:[a-z0-9.+-]+/[a-z0-9.+-]+;base64,[A-Za-z0-9+/=]+")
PLACEHOLDER = re.compile(r"(?i)^(?:x+|0+|none|null|nil|undefined|true|false|changeme|change[_-]?me|example|"
                         r"your[_-]?\w*|my[_-]?\w*|some[_-]?\w*|enter[_-]?\w*|todo|tbd|dummy|sample|test|testing|"
                         r"placeholder|redacted|secret|password|passwd|apikey|api[_-]?key|token|value|string)$")

# Keys that are published in client-side code by design. Classified low, with key-restriction guidance
# instead of "leaked credential".
PUBLISHABLE = (
    ("google_api_key", re.compile(r"AIza[0-9A-Za-z_-]{35}")),
    ("stripe_publishable_key", re.compile(r"pk_(?:live|test)_[0-9A-Za-z]{10,}")),
    ("sentry_dsn", re.compile(r"https://[0-9a-f]{16,}@[A-Za-z0-9.-]+/[0-9]+")),
)
# Public services whose API keys are meant to be called from the browser; identified by nearby URL.
PUBLIC_CONTEXT = re.compile(r"(?i)ipgeolocation\.io|maps\.googleapis\.com|\.firebaseio\.com|\.firebaseapp\.com|"
                            r"api\.mapbox\.com|algolia(?:net)?\.com|cdn\.segment\.com")
PUBLIC_REMEDIATION = ("Published in client-side code by design. Confirm HTTP referrer, origin or IP "
                      "restrictions and quota limits are enforced on this key rather than treating it as a "
                      "private secret; rotate it only if it was meant to be server-side.")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def mask(value, kind=""):
    if kind in {"private_key", "connection_string"} or len(value) < 12:
        return "********"
    return value[:4] + "********" + value[-2:]


def value_hash(value):
    """Stable, non-reversible id for a raw secret value, used to dedup findings without storing it."""
    return hashlib.sha256(SECRET_SALT + value.encode("utf-8", "replace")).hexdigest()


def shannon_entropy(value):
    if not value:
        return 0.0
    counts = {char: value.count(char) for char in set(value)}
    return -sum((n / len(value)) * math.log2(n / len(value)) for n in counts.values())


def assignment_noise(value):
    """A generic key=value match that is not worth reporting as a credential."""
    return (re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", value) is not None  # pure numeric / version-like
            or len(set(value)) < 4                                    # 0000, aaaa, ----
            or PLACEHOLDER.fullmatch(value) is not None
            or (len(value) >= 16 and shannon_entropy(value) < 2.0))   # long but almost no variety


def classify(kind, value, window=""):
    """Return (classification, severity, remediation) for a detected secret."""
    if kind == "session_cookie":
        # A cookie set on an ordinary response is issued to every visitor; it is not a leaked secret.
        return "issued_session", "info", ""
    for _, pattern in PUBLISHABLE:
        if pattern.fullmatch(value):
            return "public_client_key", "low", PUBLIC_REMEDIATION
    if PUBLIC_CONTEXT.search(window) and re.fullmatch(r"[0-9a-fA-F]{20,64}", value):
        return "public_client_key", "low", PUBLIC_REMEDIATION
    return "private_credential", "medium", ""


def _spans(text):
    return [match.span() for match in NOISE_REGIONS.finditer(text)]


def _in(spans, position):
    return any(start <= position < end for start, end in spans)


def detect(text, *, code=False):
    """Yield (kind, value). credential_assignment matches inside SVG/CSS/data-URI regions, and
    numeric/placeholder/low-entropy values, are dropped; precise patterns are unaffected.

    code=True suppresses the generic credential_assignment rule entirely: in minified JavaScript
    its key=value shape matches minifier syntax (catch(e){}, {maxAge:...}) far more often than a
    real secret, so only the precise typed patterns (API keys, tokens, JWTs) are kept there."""
    noise = None
    for kind, pattern in PATTERNS.items():
        if code and kind == "credential_assignment":
            continue
        for match in pattern.finditer(text):
            value = match[1] if match.lastindex else match[0]
            if kind == "credential_assignment":
                if assignment_noise(value):
                    continue
                if noise is None:
                    noise = _spans(text)
                if _in(noise, match.start()):
                    continue
            yield kind, value


def detect_findings(text):
    """detect() plus a classification window, for building credential rows."""
    for kind, value in detect(text):
        position = text.find(value)
        window = text[max(0, position - 80):position + len(value) + 20] if position >= 0 else ""
        yield kind, value, classify(kind, value, window)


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


def project_credentials(rows, platform, locator, supplied=None, *, known=(), context=""):
    """Masked, classified credential rows. ``context`` is the source text, used only to classify keys
    whose public nature shows in the surrounding URL (it is never stored)."""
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
        position = context.find(value) if context else -1
        window = context[max(0, position - 80):position + len(value) + 20] if position >= 0 else ""
        classification, severity, remediation = classify(kind, value, window)
        row = {
            "secret_type": scrub(kind, all_values)[:80],
            "source_platform": platform,
            "repo_or_url": scrub(locator, all_values)[:400],
            **fields,
            "masked_preview": preview,
            "secret_value_hash": value_hash(value),
            "classification": classification,
            "severity": severity,
        }
        if remediation:
            row["remediation"] = remediation
        yield row
