"""What a response GhostRecon already fetched says about a site, read without any extra request.

Framework debug pages and stack traces (often on the 404 or 500 page), open directory listings, missing security
headers, cookies without protective flags and CORS headers. Only debug pages and directory listings open a finding;
the hygiene items are recorded as facts for the analyst and the operator. Nothing here sends a request.
"""

import re

from .secrets import scrub

# label, severity, signature. Each signature is text the framework itself prints on its debug or error page.
DEBUG_PAGES = (
    # The Werkzeug debugger offers a Python console on the error page (PIN-locked in current versions).
    ("werkzeug_debugger", "high", re.compile(r"Werkzeug Debugger|The debugger caught an exception in your WSGI")),
    ("django_debug", "medium", re.compile(r"You(?:'|&#39;|&#x27;)re seeing this error because you have "
                                           r"<code>DEBUG = True</code>")),
    ("laravel_debug", "medium", re.compile(r"Whoops! There was an error|Illuminate\\(?:Foundation|Database|Routing)\\"
                                            r"|ignition-(?:ui|exception)")),
    ("symfony_debug", "medium", re.compile(r"Symfony\\Component\\[A-Za-z]+\\|class=\"sf-dump\"|Symfony Exception")),
    ("rails_debug", "medium", re.compile(r"Action Controller: Exception caught|Rails\.root: /")),
    ("aspnet_error_details", "medium", re.compile(r"Server Error in '/[^']*' Application|ASP\.NET is configured to "
                                                   r"show verbose error messages")),
    ("php_error", "low", re.compile(r"<b>(?:Fatal error|Parse error|Warning|Notice)</b>:\s.{0,300}? on line <b>\d+</b>",
                                    re.S)),
    ("python_traceback", "low", re.compile(r"Traceback \(most recent call last\):")),
    ("java_stack_trace", "low", re.compile(r"(?m)^\s*at [A-Za-z_$][\w$]*(?:\.[\w$<>]+)+\([\w$]+\.java:\d+\)")),
    ("spring_whitelabel", "info", re.compile(r"Whitelabel Error Page")),
)
# A bare traceback also appears in articles and documentation pages; it only counts on an error response.
ERROR_ONLY = {"python_traceback", "java_stack_trace"}
LISTING = re.compile(r"<title>\s*Index of /", re.I)
SECURITY_HEADERS = (("hsts", "strict-transport-security"), ("csp", "content-security-policy"),
                    ("x_content_type_options", "x-content-type-options"))
RANK = {"info": 0, "low": 1, "medium": 2, "high": 3}
SEVERITY = {label: severity for label, severity, _ in DEBUG_PAGES} | {"directory_listing": "low"}
SCAN = 200_000


def debug_pages(status, text):
    """Labels of the framework debug or stack-trace signatures in a response body."""
    return [label for label, _, pattern in DEBUG_PAGES
            if (status >= 400 or label not in ERROR_ONLY) and pattern.search(text[:SCAN])]


def cookie_flags(value):
    name, _, rest = value.partition("=")
    attributes = [part.strip().lower() for part in rest.split(";")[1:]]
    missing = [flag for flag in ("secure", "httponly") if flag not in attributes]
    if not any(part.startswith("samesite=") for part in attributes):
        missing.append("samesite")
    return scrub(name.strip())[:40], missing


def inspect(status, headers, body):
    """Compact facts about one response: only what is present or notably missing."""
    text = body.decode("utf-8", errors="replace") if isinstance(body, bytes) else str(body)
    names = {key.lower(): value for key, value in headers}
    facts = {}
    found = debug_pages(status, text)
    if found:
        facts["debug_page"] = found
    if 200 <= status < 300 and LISTING.search(text[:SCAN]):
        facts["directory_listing"] = True
    if 200 <= status < 300:
        missing = [label for label, header in SECURITY_HEADERS if header not in names]
        csp = names.get("content-security-policy", "").lower()
        if "x-frame-options" not in names and "frame-ancestors" not in csp:
            missing.append("frame_protection")
        if missing:
            facts["missing_headers"] = missing
    weak = []
    for key, value in headers:
        if key.lower() == "set-cookie":
            name, missing = cookie_flags(value)
            if name and missing:
                weak.append({"name": name, "missing": missing})
    if weak:
        facts["weak_cookies"] = weak[:10]
    origin = names.get("access-control-allow-origin")
    if origin:
        facts["cors"] = {"allow_origin": scrub(origin.strip())[:100],
                         "allow_credentials": names.get("access-control-allow-credentials", "").strip().lower() == "true"}
    return facts


def reportable(posture):
    """(severity, note) when a response shows a debug page or a directory listing; None otherwise."""
    if not isinstance(posture, dict):
        return None
    labels = [label for label in posture.get("debug_page", []) if RANK.get(SEVERITY.get(label), 0) >= RANK["low"]]
    if posture.get("directory_listing"):
        labels.append("directory_listing")
    if not labels:
        return None
    severity = max((SEVERITY[label] for label in labels), key=RANK.get)
    shown = ", ".join(label.replace("_", " ") for label in labels)
    return severity, f"The response shows {shown}: server internals an outsider should not see."


def flag(facts, severity, note):
    """Mark evidence as showing a disclosure GhostRecon verified in code; the finding opened on it shows this
    severity and note."""
    if RANK.get(severity, 0) > RANK.get(facts.get("severity"), -1):
        facts["severity"] = severity
    facts["note"] = f"{facts['note']} {note}" if facts.get("note") else note
    facts["disclosure"] = True
    return facts


def annotate(facts, status, headers, body):
    """Attach the posture of a response to its facts, flagging a debug page or listing."""
    posture = inspect(status, headers, body)
    if posture:
        facts["posture"] = posture
        found = reportable(posture)
        if found:
            flag(facts, *found)
    return facts
