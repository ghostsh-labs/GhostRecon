
"""Credential projections. The masked projection is what goes into the graph; the real value rides along on a
transient ``_reveal`` key that the recording layer writes to the local case vault (harness/vault.py) and strips
before the artifact is stored, so planner.json and every export stay masked."""

import base64
import hashlib
import json
import math
import re
from urllib.parse import quote, quote_plus

from . import vault


PATTERNS = {
    "private_key": re.compile(r"(?is)-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----.*?(?:-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|\Z)"),
    "connection_string": re.compile(r"""(?i)\b[a-z][a-z0-9+.-]*://[^/\s"'<>]+:[^/\s"'<>]+@[^\s"'<>]+"""),
    "github_token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{12,}|github_pat_[A-Za-z0-9_]{12,})"),
    "ai_api_key": re.compile(
        r"\b(?:sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}"
        r"|sk-ant-(?:api03|admin01)-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{30,}|gsk_[A-Za-z0-9]{24,}"
        r"|sk-or-v1-[0-9a-f]{48,}|r8_[A-Za-z0-9]{30,}|pplx-[A-Za-z0-9]{30,}"
        r"|lsv2_(?:pt|sk)_[0-9a-f]{32}_[0-9a-f]{8,}|fw_[A-Za-z0-9]{24,})"
    ),
    "cloud_baas_token": re.compile(
        r"\b(?:sbp_(?:oauth_)?[0-9a-f]{32,}|sb_secret_[A-Za-z0-9_-]{20,}|sb_publishable_[A-Za-z0-9_-]{20,}"
        r"|vercel_[A-Za-z0-9_-]{20,}|vcp_[A-Za-z0-9]{24,}|pscale_(?:tkn|pw|oauth)_[A-Za-z0-9_-]{20,}"
        r"|napi_[A-Za-z0-9]{32,}|do[po]_v1_[0-9a-f]{64}|cfut_[A-Za-z0-9_-]{30,}|dapi[0-9a-f]{32}\b"
        r"|pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{30,}|dckr_pat_[A-Za-z0-9_-]{20,}|AGE-SECRET-KEY-1[A-Z0-9]{58})"
    ),
    "saas_api_token": re.compile(
        r"\b(?:SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{20,}|re_[A-Za-z0-9_]{24,}|glsa_[A-Za-z0-9_]{24,}"
        r"|lin_api_[A-Za-z0-9]{30,}|(?:ntn|secret)_[A-Za-z0-9]{38,}|PMAK-[0-9a-f]{24}-[0-9a-f]{34}"
        r"|shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}|SK[0-9a-f]{32}\b|[0-9]{8,10}:AA[A-Za-z0-9_-]{33})"
    ),
    "webhook_url": re.compile(
        r"https://(?:hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{16,}"
        r"|(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]{15,22}/[A-Za-z0-9_-]{50,})"
    ),
    "azure_sas_url": re.compile(
        r"""https://[a-z0-9-]{3,24}\.(?:blob|file|queue|table)\.core\.windows\.net/[^\s"'<>?]*\?[^\s"'<>]*\bsig=[A-Za-z0-9%/+=]{20,}[^\s"'<>]*"""
    ),
    "service_token": re.compile(
        r"\b(?:AIza[A-Za-z0-9_-]{35}|xox[baprs]-[A-Za-z0-9-]{12,}|npm_[A-Za-z0-9]{24,}"
        r"|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{12,})"
    ),
    "gitlab_token": re.compile(r"\bglpat-[A-Za-z0-9_-]{12,}"),
    "aws_access_key": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    "authorization": re.compile(r"(?i)\b(?:Bearer|Basic)\s+([A-Za-z0-9+/_.=-]{4,})"),
    "bundled_env_secret": re.compile(
        r"""(?:process\.env\.|["'])(?:NEXT_PUBLIC_|VITE_|REACT_APP_|NUXT_)?[A-Z][A-Z0-9_]{1,48}_"""
        r"""(?:SECRET|SECRET_KEY|PRIVATE_KEY|SERVICE_ROLE_KEY|API_KEY|API_SECRET|ACCESS_TOKEN|AUTH_TOKEN|ADMIN_KEY|PASSWORD)"""
        r"""["']?\s*[:=]\s*["']([^"'\s<>]{16,240})["']"""
    ),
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
    ("supabase_publishable_key", re.compile(r"sb_publishable_[A-Za-z0-9_-]{20,}")),
    ("sentry_dsn", re.compile(r"https://[0-9a-f]{16,}@[A-Za-z0-9.-]+/[0-9]+")),
)
# Public services whose API keys are meant to be called from the browser; identified by nearby URL.
PUBLIC_CONTEXT = re.compile(r"(?i)ipgeolocation\.io|maps\.googleapis\.com|\.firebaseio\.com|\.firebaseapp\.com|"
                            r"api\.mapbox\.com|algolia(?:net)?\.com|cdn\.segment\.com")
PUBLIC_REMEDIATION = ("Published in client-side code by design. Confirm HTTP referrer, origin or IP "
                      "restrictions and quota limits are enforced on this key rather than treating it as a "
                      "private secret; rotate it only if it was meant to be server-side.")
SUPABASE_ANON_REMEDIATION = ("Published in client-side code by design (Supabase anon JWT). Confirm Row Level "
                             "Security (RLS) policies and table restrictions are enforced on every exposed table.")
SUPABASE_SERVICE_REMEDIATION = ("Privileged service_role JWT bypasses Row Level Security (RLS); rotate immediately "
                                "and move to server-only storage.")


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


def jwt_claims(value):
    """Decode non-sensitive JWT payload claims in memory (never validates or contacts an issuer)."""
    parts = value.split(".") if isinstance(value, str) else []
    if len(parts) != 3 or not parts[0].startswith("eyJ"):
        return {}
    segment = parts[1]
    try:
        padded = segment + "=" * (-len(segment) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except Exception:
        return {}
    if not isinstance(payload, dict):
        return {}
    claims = {}
    if isinstance(payload.get("role"), str) and re.fullmatch(r"[A-Za-z0-9_:-]{1,40}", payload["role"]):
        claims["role"] = payload["role"]
    if isinstance(payload.get("iss"), str) and re.fullmatch(r"[A-Za-z0-9_.:/-]{1,80}", payload["iss"]):
        claims["iss"] = payload["iss"]
    if isinstance(payload.get("ref"), str) and re.fullmatch(r"[a-z0-9]{12,32}", payload["ref"]):
        claims["ref"] = payload["ref"]
    if isinstance(payload.get("exp"), int) and not isinstance(payload.get("exp"), bool):
        claims["exp"] = payload["exp"]
    return claims


def classify(kind, value, window=""):
    """Return (classification, severity, remediation) for a detected secret."""
    if kind == "session_cookie":
        # A cookie set on an ordinary response is issued to every visitor; it is not a leaked secret.
        return "issued_session", "info", ""
    for _, pattern in PUBLISHABLE:
        if pattern.fullmatch(value):
            return "public_client_key", "low", PUBLIC_REMEDIATION
    if kind == "jwt" or PATTERNS["jwt"].fullmatch(value):
        claims = jwt_claims(value)
        role = claims.get("role", "").lower()
        issuer = claims.get("iss", "").lower()
        if role in {"service_role", "supabase_admin"}:
            return "private_credential", "critical", SUPABASE_SERVICE_REMEDIATION
        if role == "anon" and ("supabase" in issuer or "ref" in claims):
            return "public_client_key", "low", SUPABASE_ANON_REMEDIATION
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
    real secret, while keeping precise typed patterns and high-entropy UPPER_SNAKE_CASE bundled env secrets."""
    noise = None
    precise_values = set()
    bundled_spans = []
    for kind, pattern in PATTERNS.items():
        if code and kind == "credential_assignment":
            continue
        for match in pattern.finditer(text):
            value = match[1] if match.lastindex else match[0]
            if kind == "bundled_env_secret":
                if (value in precise_values or assignment_noise(value) or shannon_entropy(value) < 3.2
                        or value.startswith(("http://", "https://", "/", "{", "["))):
                    continue
                bundled_spans.append(match.span())
            elif kind == "credential_assignment":
                if value in precise_values or assignment_noise(value) or _in(bundled_spans, match.start()):
                    continue
                if noise is None:
                    noise = _spans(text)
                if _in(noise, match.start()):
                    continue
            else:
                precise_values.add(value)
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
        if kind == "jwt" or PATTERNS["jwt"].fullmatch(value):
            claims = jwt_claims(value)
            if claims:
                row["jwt_claims"] = {key: scrub(str(val), all_values)[:80] if isinstance(val, str) else val
                                     for key, val in claims.items()}
        # The real value + its surrounding text, for the operator to reveal during triage. Carried on a transient
        # key the recording layer strips before the artifact is saved, so planner.json stays masked; it is written
        # only to the local case vault (harness/vault.py). Visitor session cookies are never stored in the vault.
        if kind != "session_cookie" and classification != "issued_session":
            row["_reveal"] = {"value": value, "context": vault.window(context, value),
                              "secret_type": kind, "locator": locator, "source_platform": platform}
        yield row
