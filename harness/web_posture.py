"""What a response GhostRecon already fetched says about a site, read without any extra request.

Framework debug pages and stack traces (often on the 404 or 500 page), open directory listings, missing security
headers, cookies without protective flags and CORS headers. Only debug pages and directory listings open a finding;
the hygiene items are recorded as facts for the analyst and the operator. Nothing here sends a request.
"""

from datetime import datetime, timezone
import re
import ssl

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
    ("nextjs_dev_error", "medium", re.compile(r"__NEXT_DATA__[^\n]{0,2000}\"err\"\s*:\s*\{\"name\"")),
    ("spring_whitelabel", "info", re.compile(r"Whitelabel Error Page")),
)
# A bare traceback also appears in articles and documentation pages; it only counts on an error response.
ERROR_ONLY = {"python_traceback", "java_stack_trace"}
LISTING = re.compile(r"<title>\s*Index of /", re.I)
BUCKET_LISTING = re.compile(r"<ListBucketResult\b|<EnumerationResults\b[^>]{0,240}ServiceEndpoint=", re.I)
# Exposed AI/ML workbenches served directly without an auth gate.
AI_WORKBENCHES = (
    ("mlflow_ui", "medium", re.compile(r"<title>\s*MLflow\s*</title>", re.I)),
    ("ray_dashboard", "high", re.compile(r"<title>\s*Ray Dashboard\s*</title>", re.I)),
    ("jupyter_server", "medium", re.compile(r"jupyter-config-data|Jupyter Notebook|JupyterLab", re.I)),
    ("langflow_ui", "medium", re.compile(r"<title>\s*Langflow\s*</title>", re.I)),
    ("comfyui", "medium", re.compile(r"<title>\s*ComfyUI\s*</title>", re.I)),
    ("gradio_app", "low", re.compile(r"window\.gradio_config\s*=|<gradio-app\b", re.I)),
    ("open_webui", "medium", re.compile(r"<title>\s*Open WebUI\s*</title>|window\.WEBUI_SETTINGS|open-webui-splash", re.I)),
    ("dify_ui", "medium", re.compile(r"<title>\s*Dify(?:\s*[-|][^<]{0,40})?\s*</title>|dify-console-api|NEXT_PUBLIC_API_PREFIX[^>]{0,120}console/api", re.I)),
    ("n8n_ui", "high", re.compile(r"<title>\s*n8n(?:\.io)?\s*(?:[-|][^<]{0,60})?</title>|n8n:config:|<div\s+id=[\"']n8n-app[\"']", re.I)),
    ("litellm_proxy", "high", re.compile(r"<title>\s*LiteLLM(?:\s+(?:API|Proxy|Admin|UI))?\s*(?:[-|][^<]{0,60})?</title>|litellm_ui|LiteLLM Proxy Server", re.I)),
    ("langfuse_ui", "medium", re.compile(r"<title>\s*Langfuse(?:\s*[-|][^<]{0,40})?\s*</title>|NEXT_PUBLIC_LANGFUSE", re.I)),
    ("flowise_ui", "high", re.compile(r"<title>\s*Flowise(?:\s*[-|][^<]{0,60})?\s*</title>|/api/v1/chatflows", re.I)),
    ("anythingllm_ui", "medium", re.compile(r"<title>\s*AnythingLLM(?:\s*[-|][^<]{0,60})?\s*</title>|anythingllm-theme", re.I)),
    ("chainlit_ui", "low", re.compile(r"<title>\s*Chainlit(?:\s*[-|][^<]{0,40})?\s*</title>|chainlit-app|window\.CHAINLIT_", re.I)),
    ("streamlit_app", "low", re.compile(r"<title>[^<]{0,60}\bStreamlit\s*</title>|streamlit-container|data-testid=[\"']stApp[\"']", re.I)),
    ("tensorboard_ui", "medium", re.compile(r"<title>\s*TensorBoard\s*</title>|<tf-tensorboard\b|tb-webapp", re.I)),
    ("kubeflow_ui", "medium", re.compile(r"<title>\s*Kubeflow(?:\s+Central\s+Dashboard)?\s*</title>|kubeflow-centraldashboard|<main-page\b[^>]{0,120}kubeflow", re.I)),
)
# Zero-extra-request edge VPN/gateway appliance & CMS/web-stack signatures.
# Appliance entries are (label, header/cookie needles matched only on headers, portal path/title needles matched on headers + body).
APPLIANCE_SIGS = (
    ("PAN-OS / GlobalProtect", ("pan-os", "gpsslvpn"), ("globalprotect", "/global-protect/")),
    ("Ivanti Connect Secure", ("dsid=", "dshost="), ("/dana-na/", "/dana-cached/")),
    ("Citrix ADC / Gateway", ("ns_af=", "nsc_tmas", "citrix_ns_id"), ("netscaler", "/vpn/index.html", "/logon/logonpoint/")),
    ("F5 BIG-IP", ("bigipserver", "f5-trafficshield", "mrhsession", "server:bigip"), ("/my.policy",)),
    ("FortiGate / FortiOS", ("svpn_cookie",), ("fortigate", "fortios", "svpn_csrf_token", "/remote/login")),
    ("SonicWall SSL-VPN", ("server:sonicwall",), ("netextender", "sonicwall ssl-vpn", "sonicwall_ssl")),
)
STACK_SIGS = (
    ("Next.js", ("/_next/static", "__next_data__")),
    ("Nuxt", ("/_nuxt/", "__nuxt")),
    ("Shopify", ("cdn.shopify.com", "x-shopify", "/cdn/shop/")),
    ("WordPress", ("wp-content", "wp-json", "wp-includes")),
    ("Drupal", ("/sites/default/files", "drupal-settings-json", "x-drupal")),
    ("Laravel", ("laravel_session", "xsrf-token")),
    ("Magento", ("/skin/frontend/", "mage/cookies", "x-magento")),
    ("Adobe Experience Manager", ("/etc.clientlibs/", "/content/dam/")),
    ("Salesforce Commerce", ("/on/demandware.store", "demandware.static")),
)
# High-risk database, admin, cloud-native, AI, vector-DB, and unencrypted service ports on non-CDN IPs.
RISKY_PORTS = {
    2375: ("Docker API (unencrypted)", "critical"),
    2379: ("etcd API", "critical"),
    10250: ("Kubelet API", "critical"),
    6379: ("Redis", "high"),
    9200: ("Elasticsearch", "high"),
    27017: ("MongoDB", "high"),
    11211: ("Memcached", "high"),
    445: ("SMB", "high"),
    23: ("Telnet", "high"),
    11434: ("Ollama LLM API", "high"),
    6333: ("Qdrant HTTP API", "high"),
    6334: ("Qdrant gRPC", "high"),
    19530: ("Milvus Vector DB", "high"),
    8265: ("Ray Dashboard", "high"),
    8888: ("Jupyter Server", "high"),
    8200: ("HashiCorp Vault", "high"),
    8500: ("Consul API", "high"),
    5984: ("CouchDB", "high"),
    8123: ("ClickHouse HTTP", "high"),
    5432: ("PostgreSQL", "medium"),
    3306: ("MySQL", "medium"),
    1433: ("MSSQL", "medium"),
    3389: ("RDP", "medium"),
    5900: ("VNC", "medium"),
    5985: ("WinRM", "medium"),
    5986: ("WinRM-TLS", "medium"),
    161: ("SNMP", "medium"),
    389: ("LDAP", "medium"),
    9000: ("MinIO / ClickHouse", "medium"),
    9090: ("Prometheus", "medium"),
    5000: ("MLflow / Registry", "medium"),
    5672: ("RabbitMQ", "medium"),
    9092: ("Kafka", "medium"),
    4222: ("NATS", "medium"),
    7474: ("Neo4j HTTP", "medium"),
    7687: ("Neo4j Bolt", "medium"),
    21: ("FTP", "low"),
    636: ("LDAPS", "low"),
}
WEAK_TLS_VERSIONS = frozenset({"sslv2", "sslv3", "tlsv1", "tlsv1.0", "tlsv1.1", "tls 1.0", "tls 1.1", "ssl 2.0", "ssl 3.0"})
SECURITY_HEADERS = (("hsts", "strict-transport-security"), ("csp", "content-security-policy"),
                    ("x_content_type_options", "x-content-type-options"))
RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SEVERITY = ({label: severity for label, severity, _ in DEBUG_PAGES}
            | {label: severity for label, severity, _ in AI_WORKBENCHES}
            | {"directory_listing": "low", "open_bucket_listing": "high"})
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
    if 200 <= status < 300 and BUCKET_LISTING.search(text[:SCAN]):
        facts["open_bucket_listing"] = True
    if 200 <= status < 300:
        ai_found = [label for label, _, pattern in AI_WORKBENCHES if pattern.search(text[:SCAN])]
        if ai_found:
            facts["ai_workbench"] = ai_found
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
    header_blob = " ".join(f"{k}:{v}" for k, v in headers).lower()
    combined = header_blob + "\n" + text[:60_000].lower()
    appliances = [
        label for label, header_needles, body_needles in APPLIANCE_SIGS
        if any(n in header_blob for n in header_needles) or any(n in combined for n in body_needles)
    ]
    if appliances:
        facts["appliances"] = appliances
    stacks = [label for label, needles in STACK_SIGS if any(n in combined for n in needles)]
    if stacks:
        facts["detected_stacks"] = stacks
    return facts


def reportable(posture):
    """(severity, note) when a response shows a debug page, open bucket, AI workbench or directory listing."""
    if not isinstance(posture, dict):
        return None
    labels = [label for label in posture.get("debug_page", []) if RANK.get(SEVERITY.get(label), 0) >= RANK["low"]]
    if posture.get("open_bucket_listing"):
        labels.append("open_bucket_listing")
    if posture.get("directory_listing"):
        labels.append("directory_listing")
    for label in posture.get("ai_workbench", []):
        if RANK.get(SEVERITY.get(label), 0) >= RANK["medium"]:
            labels.append(label)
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


def flag_risky_ports(facts):
    """Identify high-risk exposed DB/admin/unencrypted ports from InternetDB or Nmap facts.
    Returns True if any risky port was flagged on the facts dict."""
    if not isinstance(facts, dict):
        return False
    tags = {str(t).lower() for t in (facts.get("tags") or [])}
    if "cdn" in tags:
        return False
    ports = set()
    for item in facts.get("ports") or ():
        if isinstance(item, int):
            ports.add(item)
    for svc in facts.get("services") or ():
        if isinstance(svc, dict) and isinstance(svc.get("port"), int):
            ports.add(svc["port"])
    hits = sorted(
        ({"port": p, "service": RISKY_PORTS[p][0], "severity": RISKY_PORTS[p][1]}
         for p in ports if p in RISKY_PORTS),
        key=lambda row: (-RANK[row["severity"]], row["port"]),
    )
    if not hits:
        return False
    facts["risky_ports"] = hits
    worst = hits[0]["severity"]
    summary = ", ".join(f"{h['port']}/{h['service']}" for h in hits[:8])
    flag(facts, worst, f"Exposed high-risk service port(s) on non-CDN host: {summary}.")
    return True


def _parse_not_after(value):
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return parsed.astimezone(timezone.utc) if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        pass
    try:
        return datetime.fromtimestamp(ssl.cert_time_to_seconds(text), tz=timezone.utc)
    except (ValueError, OverflowError, OSError):
        pass
    for fmt in ("%b %d %H:%M:%S %Y GMT", "%b %d %H:%M:%S %Y UTC", "%b %d %H:%M:%S %Y"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def tls_posture(tls_version, not_after="", chain_complete=True, *, now_dt=None):
    """Compact TLS posture from an observed handshake version, certificate expiry, and chain completeness."""
    version_norm = str(tls_version or "").strip().lower()
    weak_tls = version_norm in WEAK_TLS_VERSIONS
    now = now_dt or datetime.now(timezone.utc)
    now = now.astimezone(timezone.utc) if now.tzinfo else now.replace(tzinfo=timezone.utc)
    expiry = _parse_not_after(not_after)
    cert_expired = False
    cert_expiring_soon = False
    days_remaining = None
    if expiry is not None:
        delta = expiry - now
        days_remaining = delta.days
        cert_expired = delta.total_seconds() < 0
        cert_expiring_soon = (not cert_expired) and (delta.total_seconds() < 14 * 86400)
    return {
        "weak_tls": weak_tls,
        "cert_expired": cert_expired,
        "cert_expiring_soon": cert_expiring_soon,
        "days_remaining": days_remaining,
        "incomplete_chain": not bool(chain_complete),
    }


def reportable_tls(posture):
    """(severity, note) for deprecated TLS (<1.2 -> medium), expired cert (medium), or expiring <14d (low)."""
    if not isinstance(posture, dict):
        return None
    issues = []
    if posture.get("weak_tls"):
        issues.append(("medium", "deprecated TLS protocol (< TLS 1.2)"))
    if posture.get("cert_expired"):
        issues.append(("medium", "expired TLS certificate"))
    elif posture.get("cert_expiring_soon"):
        days = posture.get("days_remaining")
        label = (f"TLS certificate expiring soon ({days}d remaining)"
                 if isinstance(days, int) else "TLS certificate expiring soon (< 14 days)")
        issues.append(("low", label))
    if not issues:
        return None
    severity = max((sev for sev, _ in issues), key=RANK.get)
    note = "TLS posture issue: " + ", ".join(msg for _, msg in issues) + "."
    return severity, note
