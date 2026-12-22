
"""A bounded HTTPS observation of one operator-approved host."""

from html.parser import HTMLParser
import json
import re
from urllib.parse import urljoin, urlsplit
from xml.etree import ElementTree

from .. import web_posture
from ..orgs import github_orgs, huggingface_orgs
from ..pivots import certificate_pivots, mmh3_favicon_hash
from ..recon import clean_facts, http_technologies, observation
from ..scope import domain, endpoint, ip
from ..secrets import detect, digest, scrub

METADATA = ("/robots.txt", "/sitemap.xml", "/.well-known/security.txt")
ROOT_HEADERS = frozenset({"server", "x-powered-by", "x-aspnet-version", "x-generator",
                          "x-jenkins", "x-grafana-version", "via"})
REVIEW = {"admin", "administrator", "debug", "swagger", "swagger-ui", "swagger.json", "openapi", "openapi.json"}
INTEREST = REVIEW | {"api", "graphql", "stage", "staging"}
SAFE_PATH = re.compile(r"/[A-Za-z0-9_./-]{0,240}")
# A script src may carry a cache-busting query (main.9f3a.js?v=2); keep it when fetching the asset.
SAFE_TARGET = re.compile(r"/[A-Za-z0-9_./~%-]{0,240}(?:\?[A-Za-z0-9_.~%=&/-]{0,240})?")
JS_ASSET = re.compile(r"\.m?js($|\?)")
# Absolute https endpoints embedded in a bundle (API bases, callback URLs).
JS_URL = re.compile(r"https://[A-Za-z0-9.-]{1,253}(?:/[A-Za-z0-9_./~%-]{0,240})?")
MAX_SCRIPTS = 20
MAX_CROSS_SCRIPTS = 5
INLINE_SCRIPT_CAP = 256_000
# Next.js, Vite, Nuxt and Webpack chunk references embedded inside inline hydration/manifest scripts.
INLINE_CHUNK = re.compile(
    r"""["']((?:/_next/static/(?:chunks|development)/|/assets/|/build/|/static/js/)[A-Za-z0-9_./~%-]{1,200}\.m?js"""
    r"""(?:\?[A-Za-z0-9_.~%=&/-]{1,120})?)["']"""
)
BOILERPLATE_CHUNK = re.compile(r"(?i)(?:^|[/_.-])(?:polyfills?|vendors?|framework|webpack(?:-runtime)?|turbopack)[0-9a-f_.-]*\.m?js")
SCOPED_NPM_PACKAGE = re.compile(r"(?:^|/|\\)node_modules/(?:\.pnpm/[^/]+/node_modules/)?(@[a-z0-9-~][a-z0-9-._~]*/[a-z0-9-~][a-z0-9-._~]*)(?:/|\\)")
PUBLIC_NPM_SCOPES = {
    "@angular", "@apollo", "@astro", "@auth0", "@aws-amplify", "@aws-crypto", "@aws-sdk", "@azure", "@babel",
    "@capacitor", "@clerk", "@cloudflare", "@codemirror", "@d3", "@datadog", "@dnd-kit", "@emotion", "@esbuild",
    "@firebase", "@floating-ui", "@fortawesome", "@google-cloud", "@graphql", "@graphql-input", "@graphql-typed-document-node",
    "@headlessui", "@heroicons", "@hookform", "@ionic", "@lit", "@mapbox", "@microsoft", "@mui", "@nestjs",
    "@newrelic", "@next", "@nuxt", "@octokit", "@open-wc", "@opentelemetry", "@playwright", "@polymer", "@popperjs",
    "@prisma", "@radix-ui", "@react", "@react-aria", "@react-native", "@react-navigation", "@react-spring",
    "@react-three", "@reduxjs", "@remix-run", "@rollup", "@sentry", "@shopify", "@socket.io", "@stencil", "@stripe",
    "@stylistic", "@supabase", "@sveltejs", "@swc", "@tailwindcss", "@tanstack", "@testing-library", "@trpc",
    "@turf", "@types", "@typescript-eslint", "@vercel", "@visx", "@vitejs", "@vue", "@vueuse", "@workos", "@zod",
}
# robots.txt Disallow lines are the site naming areas it keeps out of search engines. Every concrete one is a
# lead worth one GET; sitemap entries are ordinary content pages, so only the INTEREST ones are kept there.
MAX_DISALLOWED = 20
# A bundle that names its source map ("//# sourceMappingURL=app.js.map", or a SourceMap header) publishes it:
# fetching that one file follows the site's own link. Maps are never guessed from a bundle's name.
SOURCE_MAP = re.compile(r"(?m)^[ \t]*//[#@][ \t]*sourceMappingURL=([^\s'\"]{1,300})[ \t]*$")
MAX_MAPS = 3
# Same-origin API routes the code names as string literals ("/api/v1/orders"), possibly JSON-escaped in a map.
ROUTE_LITERAL = re.compile(r"[\"'`](/[A-Za-z0-9_./-]{1,200}?)\\?[\"'`]")
ROUTE_SEGMENTS = {"api", "graphql"}
STATIC = (".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".woff", ".woff2",
          ".ttf", ".eot", ".mp4", ".webm", ".html")
# A route named like an action is never offered for a GET, even though GET should not change anything.
ACTION = re.compile(r"(?i)(?:^|[/_.-])(?:delete|remove|destroy|drop|reset|logout|log-out|signout|sign-out|purge|"
                    r"truncate|wipe|kill|shutdown|restart|reboot|cancel|unsubscribe|revoke|disable|deactivate)"
                    r"(?:$|[/_.-])")
MAX_ROUTES = 15
# Pure-text extractors for third-party cloud storage, BaaS endpoints, WebSockets, and internal hosts in code.
EXT_S3_VHOST = re.compile(r"https?://([a-z0-9][a-z0-9.-]{1,61}[a-z0-9]\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com)(?![A-Za-z0-9.-])", re.I)
EXT_S3_PATH = re.compile(r"https?://(s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com)/([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])(?![A-Za-z0-9.-])", re.I)
EXT_GCS_PATH = re.compile(r"https?://storage\.googleapis\.com/([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])(?![A-Za-z0-9._-])", re.I)
EXT_GCS_VHOST = re.compile(r"https?://([a-z0-9][a-z0-9._-]{1,61}[a-z0-9]\.storage\.googleapis\.com)(?![A-Za-z0-9.-])", re.I)
EXT_AZURE_BLOB = re.compile(r"https?://([a-z0-9]{3,24}\.blob\.core\.windows\.net)(?![A-Za-z0-9.-])", re.I)
EXT_R2 = re.compile(r"https?://([a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:r2\.dev|r2\.cloudflarestorage\.com))(?![A-Za-z0-9.-])", re.I)
EXT_FIREBASE_STORAGE = re.compile(r"https?://firebasestorage\.googleapis\.com(?:/v0/b/([A-Za-z0-9._-]{3,128}))?", re.I)
EXT_BAAS = re.compile(
    r"(?<![A-Za-z0-9_.-])((?:[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:supabase\.co|firebaseio\.com|auth0\.com|okta\.com)"
    r"|(?:[a-z0-9-]+\.)*cognito-idp\.[a-z0-9-]+\.amazonaws\.com"
    r"|[a-z0-9-]+(?:\.[a-z0-9-]+)*\.execute-api\.[a-z0-9-]+\.amazonaws\.com))(?![A-Za-z0-9_.-])",
    re.I,
)
EXT_WSS = re.compile(r"wss://([A-Za-z0-9.-]{1,253}(?::\d{1,5})?(?:/[A-Za-z0-9_./~%-]{0,200})?)")
EXT_INTERNAL_URL = re.compile(
    r"(?:https?|wss?|grpcs?|postgres(?:ql)?|redis|amqp|mongodb)://([a-z0-9-]+(?:\.[a-z0-9-]+)*\."
    r"(?:cluster\.local|internal|local|corp|lan|svc))(?![A-Za-z0-9_.-])",
    re.I,
)
EXT_INTERNAL_QUOTED = re.compile(
    r"""["'`]([a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:cluster\.local|internal|local|corp|lan|svc))(?::\d{1,5})?(?:/[^"'`\\\s]*)?\\?["'`]""",
    re.I,
)
EXT_INTERNAL_CLUSTER = re.compile(r"(?<![A-Za-z0-9_.-])([a-z0-9-]+(?:\.[a-z0-9-]+)*\.cluster\.local)(?![A-Za-z0-9_.-])", re.I)
INTERNAL_HOST_NOISE = frozenset({"chrome.storage.local", "browser.storage.local", "window.local",
                                 "this.internal", "self.local", "storage.local"})
# The same verbs at the start of a CamelCase or camelCase segment: UploadFiles, removeImage, ExecuteWorkflow.
ACTION_WORDS = {"delete", "remove", "destroy", "drop", "reset", "logout", "signout", "purge", "truncate", "wipe",
                "kill", "shutdown", "restart", "reboot", "cancel", "unsubscribe", "revoke", "disable", "deactivate",
                "add", "create", "insert", "update", "edit", "modify", "save", "submit", "send", "post", "put",
                "upload", "import", "execute", "exec", "run", "start", "stop", "trigger", "approve", "reject",
                "register", "assign", "unassign", "link", "unlink", "move", "rename", "set", "change", "enable",
                "activate", "archive", "restore", "publish", "unpublish", "invite", "transfer", "pay", "charge",
                "refund", "process", "generate", "sync", "clear", "flush", "lock", "unlock", "close"}
CAMEL_WORD = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+")


def action_named(path):
    """True for a path that names an action rather than a resource: /users/delete, /api/DeleteItemRequest,
    /api/v1/sign-out. GhostRecon only reads; it never sends a request whose name says it changes something."""
    if ACTION.search(path):
        return True
    for token in re.split(r"[/_.\-]+", path):
        words = CAMEL_WORD.findall(token)
        if token and (token.lower() in ACTION_WORDS or (words and words[0].lower() in ACTION_WORDS)):
            return True
    return False


class Title(HTMLParser):
    def __init__(self):
        super().__init__()
        self.text = []
        self.open = False
        self.done = False

    def handle_starttag(self, tag, attrs):
        if tag == "title" and not self.done:
            self.open = True

    def handle_endtag(self, tag):
        if tag == "title" and self.open:
            self.open = False
            self.done = True

    def handle_data(self, data):
        if self.open:
            self.text.append(data)


class MetaGenerator(HTMLParser):
    """Extract the first <meta name="generator" content="..."> value from an HTML document."""

    def __init__(self):
        super().__init__()
        self.value = ""

    def handle_starttag(self, tag, attrs):
        if tag == "meta" and not self.value:
            pairs = {k.lower(): (v or "").strip() for k, v in attrs if k}
            if pairs.get("name", "").lower() == "generator" and pairs.get("content"):
                self.value = pairs["content"]


def parse_security_txt(text):
    """Parse RFC 9116 /.well-known/security.txt into structured, scrubbed, bounded fields."""
    contacts, policy, encryption, canonical = [], [], [], []
    expires = ""
    in_sig = False
    for raw_line in text[:65536].splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("-----BEGIN PGP SIGNATURE-----"):
            in_sig = True
            continue
        if line.startswith("-----END PGP SIGNATURE-----"):
            in_sig = False
            continue
        if in_sig or line.startswith("#") or line.startswith("-----BEGIN PGP SIGNED MESSAGE-----"):
            continue
        key, sep, value = line.partition(":")
        if not sep:
            continue
        field = key.strip().lower()
        val = " ".join(scrub(value.strip()).split())
        if not val:
            continue
        if field == "contact" and len(contacts) < 10:
            v = val[:200]
            if v not in contacts:
                contacts.append(v)
        elif field == "policy" and len(policy) < 5:
            v = val[:240]
            if v not in policy:
                policy.append(v)
        elif field == "expires" and not expires:
            expires = val[:80]
        elif field == "encryption" and len(encryption) < 5:
            v = val[:240]
            if v not in encryption:
                encryption.append(v)
        elif field == "canonical" and len(canonical) < 5:
            v = val[:240]
            if v not in canonical:
                canonical.append(v)
    result = {}
    if contacts:
        result["contacts"] = contacts
    if policy:
        result["policy"] = policy
    if expires:
        result["expires"] = expires
    if encryption:
        result["encryption"] = encryption
    if canonical:
        result["canonical"] = canonical
    return result


def external_surface_references(text):
    """Pure text extraction of third-party cloud storage URLs, BaaS endpoints, WebSocket endpoints,
    and internal/private hostnames referenced in JS/HTML/source-map code (zero network requests)."""
    if not text:
        return {"cloud_urls": [], "baas_endpoints": [], "websocket_endpoints": [], "internal_hosts": []}
    cloud_urls = set()
    baas_endpoints = set()
    websocket_endpoints = set()
    internal_hosts = set()

    def _clean(value, limit=200):
        cleaned = scrub(value).strip()
        if not cleaned or "[redacted]" in cleaned:
            return ""
        return cleaned[:limit]

    for host in EXT_S3_VHOST.findall(text):
        u = _clean(f"https://{host.lower()}")
        if u:
            cloud_urls.add(u)
    for host, bucket in EXT_S3_PATH.findall(text):
        u = _clean(f"https://{host.lower()}/{bucket.lower()}")
        if u:
            cloud_urls.add(u)
    for bucket in EXT_GCS_PATH.findall(text):
        u = _clean(f"https://storage.googleapis.com/{bucket.lower()}")
        if u:
            cloud_urls.add(u)
    for host in EXT_GCS_VHOST.findall(text):
        u = _clean(f"https://{host.lower()}")
        if u:
            cloud_urls.add(u)
    for host in EXT_AZURE_BLOB.findall(text):
        u = _clean(f"https://{host.lower()}")
        if u:
            cloud_urls.add(u)
    for host in EXT_R2.findall(text):
        u = _clean(f"https://{host.lower()}")
        if u:
            cloud_urls.add(u)
    for bucket in EXT_FIREBASE_STORAGE.findall(text):
        base = f"https://firebasestorage.googleapis.com/v0/b/{bucket}" if bucket else "https://firebasestorage.googleapis.com"
        u = _clean(base)
        if u:
            cloud_urls.add(u)

    for host in EXT_BAAS.findall(text):
        u = _clean(f"https://{host.lower()}")
        if u:
            baas_endpoints.add(u)

    for raw in EXT_WSS.findall(text):
        candidate = "wss://" + raw
        try:
            parts = urlsplit(candidate)
            ws_host = (parts.hostname or "").strip().lower()
            ws_port = parts.port
        except ValueError:
            continue
        if not ws_host or "." not in ws_host or parts.username or parts.password:
            continue
        port_part = f":{ws_port}" if ws_port else ""
        ws_path = parts.path or ""
        u = _clean(f"wss://{ws_host}{port_part}{ws_path}")
        if u:
            websocket_endpoints.add(u)

    for pattern in (EXT_INTERNAL_URL, EXT_INTERNAL_QUOTED, EXT_INTERNAL_CLUSTER):
        for host in pattern.findall(text):
            norm = host.strip().lower()
            if not norm or norm in INTERNAL_HOST_NOISE:
                continue
            h = _clean(norm, 160)
            if h:
                internal_hosts.add(h)

    return {
        "cloud_urls": sorted(cloud_urls)[:25],
        "baas_endpoints": sorted(baas_endpoints)[:25],
        "websocket_endpoints": sorted(websocket_endpoints)[:20],
        "internal_hosts": sorted(internal_hosts)[:20],
    }


def _attach_external_surface(facts, text):
    extracted = external_surface_references(text)
    mapping = (
        ("cloud_urls", "external_cloud_urls", 25),
        ("baas_endpoints", "baas_endpoints", 25),
        ("websocket_endpoints", "websocket_endpoints", 20),
        ("internal_hosts", "internal_hosts", 20),
    )
    for src_key, dst_key, cap in mapping:
        values = extracted.get(src_key)
        if values:
            merged = sorted(set(facts.get(dst_key, [])) | set(values))[:cap]
            facts[dst_key] = merged


class ScriptSources(HTMLParser):
    """Collect external script references, modulepreload links, and inline script bodies from a page."""

    def __init__(self):
        super().__init__()
        self.sources = []
        self.inline = []
        self._in_inline = False
        self._inline_bytes = 0

    def handle_starttag(self, tag, attrs):
        pairs = dict(attrs)
        if tag == "script":
            src = pairs.get("src")
            if src and len(self.sources) < 200:
                self.sources.append(src)
            elif not src and self._inline_bytes < INLINE_SCRIPT_CAP:
                self._in_inline = True
        elif tag == "link":
            rel = {token.lower() for token in (pairs.get("rel") or "").split()}
            href = pairs.get("href")
            as_attr = (pairs.get("as") or "").strip().lower()
            if href and len(self.sources) < 200 and ("modulepreload" in rel or ("preload" in rel and as_attr == "script")):
                self.sources.append(href)

    def handle_endtag(self, tag):
        if tag == "script":
            self._in_inline = False

    def handle_data(self, data):
        if self._in_inline and data and self._inline_bytes < INLINE_SCRIPT_CAP:
            chunk = data[:INLINE_SCRIPT_CAP - self._inline_bytes]
            self.inline.append(chunk)
            self._inline_bytes += len(chunk)


class PageTargets(HTMLParser):
    """Deterministically extract <a href>, <link href>, and <form action> targets (with field names)
    from an already-fetched HTML page without any external dependencies."""

    def __init__(self):
        super().__init__()
        self.links = []
        self.forms = []
        self._form = None

    def handle_starttag(self, tag, attrs):
        pairs = {k.lower(): (v or "").strip() for k, v in attrs if k}
        if tag in ("a", "link"):
            href = pairs.get("href", "")
            if href and len(self.links) < 120:
                self.links.append(href)
        elif tag == "form":
            if len(self.forms) < 30:
                method = (pairs.get("method") or "GET").upper()
                if method not in {"GET", "POST"}:
                    method = "GET"
                self._form = {"action": pairs.get("action", ""), "method": method, "fields": []}
                self.forms.append(self._form)
        elif tag in ("input", "textarea", "select", "button") and self._form is not None:
            name = pairs.get("name", "")
            if name and name not in self._form["fields"] and len(self._form["fields"]) < 20:
                self._form["fields"].append(name[:64])

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None


def extract_page_targets(network, host, html_text):
    """Return (in_scope_hosts, url_references, form_summaries) from a fetched HTML document."""
    if "<" not in html_text:
        return [], [], []
    parser = PageTargets()
    parser.feed(html_text[:INLINE_SCRIPT_CAP])
    base = f"https://{host}/"
    hosts, urls, form_summaries = set(), [], []
    seen_urls = set()

    def accept(raw_url):
        raw_url = (raw_url or "").strip()
        if not raw_url:
            return None
        low = raw_url.lower()
        if low.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
            return None
        resolved = urljoin(base, raw_url)
        parts = urlsplit(resolved)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            return None
        try:
            target_host = domain(parts.hostname)
        except ValueError:
            return None
        if not network.scope.includes(target_host) or network.scope.excluded(target_host):
            return None
        path = parts.path or "/"
        if not SAFE_PATH.fullmatch(path) or "/../" in path + "/":
            return None
        if path.lower().endswith(STATIC) or action_named(path):
            return None
        hosts.add(target_host)
        clean = f"https://{target_host}{path}"
        return clean

    for form in parser.forms:
        target = accept(form["action"] or "/")
        if not target:
            continue
        if len(form_summaries) < 10:
            form_summaries.append({"method": form["method"], "url": target, "fields": form["fields"]})
        if target not in seen_urls and len(urls) < 25 and urlsplit(target).path != "/":
            seen_urls.add(target)
            urls.append(target)

    for href in parser.links:
        target = accept(href)
        if not target or target in seen_urls:
            continue
        path = urlsplit(target).path
        if path == "/" or len(urls) >= 25:
            continue
        seen_urls.add(target)
        urls.append(target)

    return sorted(hosts)[:100], urls, form_summaries


def metadata_values(path, text):
    for _, value in metadata_entries(path, text):
        yield value


def metadata_entries(path, text):
    """(directive, value) pairs: robots.txt allow/disallow/sitemap lines, or ("loc", url) from a sitemap."""
    if path == "/robots.txt":
        for line in text.splitlines():
            key, sep, value = line.split("#", 1)[0].partition(":")
            if sep and key.strip().lower() in {"allow", "disallow", "sitemap"}:
                yield key.strip().lower(), value.strip()
    elif path == "/sitemap.xml" and "<!" not in text:
        try:
            root = ElementTree.fromstring(text)
        except ElementTree.ParseError:
            return
        if root.tag.rsplit("}", 1)[-1] in {"urlset", "sitemapindex"}:
            for item in root:
                for field in item:
                    if field.tag.rsplit("}", 1)[-1] == "loc" and field.text:
                        yield "loc", field.text.strip()


def disallowed(value):
    """A robots.txt Disallow value that names one concrete path (no wildcard, pattern or bare root)."""
    return (value not in ("", "/") and not any(char in value for char in "*$?#")
            and SAFE_PATH.fullmatch(value) is not None)


def references(network, host, path, body):
    origin = f"https://[{host}]" if ":" in host else f"https://{host}"
    names, urls, hidden = set(), set(), 0
    for directive, value in metadata_entries(path, body.decode("utf-8", errors="replace")):
        if not value or any(ord(char) < 32 for char in value) or "\\" in value:
            continue
        concrete = directive == "disallow" and disallowed(value)
        try:
            url = urlsplit(urljoin(origin, value))
            name = endpoint(url.hostname or "")
            port = url.port
        except ValueError:
            continue
        if (url.scheme != "https" or url.username is not None or url.password is not None
                or port not in (None, 443) or not network.scope.includes(name) or network.scope.excluded(name)):
            continue
        if name != host:
            names.add(name)
        if url.query or url.fragment or not SAFE_PATH.fullmatch(url.path):
            continue
        if concrete and hidden < MAX_DISALLOWED:
            hidden += 1
        elif not INTEREST.intersection(url.path.lower().split("/")):
            continue
        authority = f"[{name}]" if ":" in name else name
        urls.add(f"https://{authority}{url.path}")
    return sorted(names)[:100], sorted(urls)[:100]


def _script_priority(path):
    return 1 if BOILERPLATE_CHUNK.search(urlsplit(path).path) else 0


def script_plan(network, host, body):
    """Discover same-origin JS chunks (including modulepreload and dynamic Next.js/Vite manifest chunks),
    in-scope cross-origin JS bundle URLs, in-scope bundle hostnames, and inline hydration script text."""
    origin = f"https://[{host}]" if ":" in host else f"https://{host}"
    parser = ScriptSources()
    try:
        parser.feed(body.decode("utf-8", errors="replace"))
    except Exception:
        return [], [], [], ""
    inline_text = "\n".join(parser.inline)
    candidates = list(parser.sources)
    if inline_text:
        for chunk in INLINE_CHUNK.findall(inline_text):
            if len(candidates) >= 250:
                break
            candidates.append(chunk)
    paths, names, cross, seen, seen_cross = [], set(), [], set(), set()
    for value in candidates:
        if not value or any(ord(char) < 32 for char in value) or "\\" in value:
            continue
        try:
            url = urlsplit(urljoin(origin, value))
            name = endpoint(url.hostname or "")
            port = url.port
        except ValueError:
            continue
        if (url.scheme != "https" or url.username is not None or url.password is not None
                or port not in (None, 443) or not network.scope.includes(name) or network.scope.excluded(name)):
            continue
        target = url.path + (f"?{url.query}" if url.query else "")
        valid_js = JS_ASSET.search(url.path) and SAFE_TARGET.fullmatch(target) and not url.fragment
        if name != host:
            names.add(name)
            if valid_js and (name, target) not in seen_cross:
                seen_cross.add((name, target))
                cross.append((name, target))
            continue
        if not valid_js:
            continue
        if target not in seen:
            seen.add(target)
            paths.append(target)
    paths.sort(key=_script_priority)
    cross.sort(key=lambda pair: _script_priority(pair[1]))
    return paths[:MAX_SCRIPTS], sorted(names)[:100], cross[:MAX_CROSS_SCRIPTS], inline_text


def script_targets(network, host, address, body):
    """Script URLs worth scanning: same-origin .js paths to fetch, plus in-scope
    cross-origin bundle hosts to flag as leads."""
    paths, names, _, _ = script_plan(network, host, body)
    return paths, names


def javascript_references(network, host, text):
    """Absolute https endpoints embedded in a bundle: new in-scope hosts, and API-ish URLs."""
    names, urls = set(), set()
    for raw in set(JS_URL.findall(text)):
        try:
            url = urlsplit(raw)
            name = endpoint(url.hostname or "")
            port = url.port
        except ValueError:
            continue
        if port not in (None, 443) or not network.scope.includes(name) or network.scope.excluded(name):
            continue
        if name != host:
            names.add(name)
        if not SAFE_PATH.fullmatch(url.path) or not INTEREST.intersection(url.path.lower().split("/")):
            continue
        authority = f"[{name}]" if ":" in name else name
        urls.add(f"https://{authority}{url.path}")
    return sorted(names)[:100], sorted(urls)[:100]


def api_routes(host, text):
    """Same-origin API routes named as string literals in code, as https URLs on this host. Static assets and
    routes named like actions (delete, logout, reset...) are left out."""
    authority = f"[{host}]" if ":" in host else host
    routes = set()
    for path in ROUTE_LITERAL.findall(text):
        segments = path.lower().split("/")
        if ("//" in path or "/../" in path + "/" or not ROUTE_SEGMENTS.intersection(segments[1:4])
                or path.lower().endswith(STATIC) or action_named(path) or not SAFE_PATH.fullmatch(path)):
            continue
        routes.add(f"https://{authority}{path}")
        if len(routes) == MAX_ROUTES:
            break
    return sorted(routes)


def source_map_target(network, host, script, headers, text):
    """The same-origin path of the source map a bundle names, or None. data: URIs and other hosts are ignored."""
    named = next((value for key, value in headers if key.lower() in {"sourcemap", "x-sourcemap"}), "")
    if not named:
        found = SOURCE_MAP.findall(text[-4096:])
        named = found[-1] if found else ""
    if not named or named.startswith("data:") or any(ord(char) < 33 for char in named) or "\\" in named:
        return None
    origin = f"https://[{host}]" if ":" in host else f"https://{host}"
    try:
        url = urlsplit(urljoin(origin + script, named))
        name = endpoint(url.hostname or "")
        port = url.port
    except ValueError:
        return None
    target = url.path + (f"?{url.query}" if url.query else "")
    if (url.scheme != "https" or name != host or port not in (None, 443) or url.username is not None
            or url.password is not None or url.fragment or not url.path.endswith(".map")
            or not SAFE_TARGET.fullmatch(target) or "/../" in url.path):
        return None
    return target


def source_map_files(body):
    """The source file names a served source map lists, or None if the body is not a source map."""
    try:
        data = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("sources"), list) or "mappings" not in data:
        return None
    return [value for value in data["sources"] if isinstance(value, str)]


def scoped_packages(sources):
    """Custom @scope/pkg npm names referenced in a source map (candidates for unclaimed dependency confusion checks)."""
    found = set()
    for value in sources:
        for pkg in SCOPED_NPM_PACKAGE.findall(value):
            scope_name = pkg.split("/", 1)[0].lower()
            if scope_name not in PUBLIC_NPM_SCOPES:
                found.add(pkg.lower())
    return sorted(found)[:20]


def source_sample(sources):
    """First-party source paths, without bundler prefixes or third-party packages."""
    sample = set()
    for value in sources:
        if "node_modules" in value or value.startswith(("webpack/", "(webpack)")):
            continue
        cleaned = re.sub(r"^[A-Za-z]+://[^/]*/", "", value).lstrip("./")
        cleaned = re.sub(r"[^A-Za-z0-9_./@+-]", "", cleaned)[:120]
        if cleaned:
            sample.add(cleaned)
    return sorted(sample)[:30]


def tls_observation(network, host, address):
    cert, der, version = network.tls_certificate(host, address)
    sans = []
    for kind, value in cert.get("subjectAltName", []):
        try:
            if kind == "DNS":
                sans.append(("*." if value.startswith("*.") else "") + domain(value.removeprefix("*.")))
            elif kind == "IP Address":
                sans.append(str(ip(value)))
        except ValueError:
            continue
    names = sorted({name for name in sans if not name.startswith("*.") and name != host
                    and network.scope.includes(name) and not network.scope.excluded(name)})
    sha256 = digest(der)
    fields = {"host": host, "address": str(address), "tls_version": version,
              "sans": sorted(set(sans))[:100], "hostnames": names[:100], "not_after": cert.get("notAfter", ""),
              "subject": list(cert.get("subject", ())), "issuer": list(cert.get("issuer", ()))}
    fields.update(certificate_pivots(der))
    chain = network.chain_facts(host)
    fields.update(chain)
    tls_post = web_posture.tls_posture(version, cert.get("notAfter", ""), chain_complete=not bool(chain))
    if tls_post:
        fields["tls_posture"] = tls_post
        tls_issue = web_posture.reportable_tls(tls_post)
        if tls_issue:
            web_posture.flag(fields, *tls_issue)
    identities = [value for key in ("subject", "issuer") for group in fields[key] for _, value in group]
    known = [value for _, value in detect("\n".join(identities))]
    return clean_facts(fields, known), sha256, [], host


def collect(network, host):
    network.require_active(host)
    address = network.address(host)
    if not address.is_global:
        raise ValueError("Probe requires a public destination IP")
    yield tls_observation(network, host, address)
    script_paths, cross_scripts = [], []
    for path in ("/", *METADATA, "/favicon.ico"):
        network.scope.require_address(host, address)
        exchange = network.request(host, address, "GET", path)
        status, headers, body = exchange
        facts = {"host": host, "address": str(address), "http_status": status, "metadata_path": path}
        if path == "/":
            facts["technologies"] = http_technologies(headers)
            facts["headers"] = {key.lower(): value for key, value in headers
                                if key.lower() in ROOT_HEADERS}
            web_posture.annotate(facts, status, headers, body)
            if 200 <= status < 300:
                text = body.decode("utf-8", errors="replace")
                title = Title()
                title.feed(text)
                facts["title"] = "".join(title.text)
                meta_gen = MetaGenerator()
                meta_gen.feed(text[:200000])
                if meta_gen.value:
                    facts["meta_generator"] = " ".join(scrub(meta_gen.value).split())[:120]
                linked = github_orgs(text)
                if linked:
                    facts["github_orgs"] = linked
                hf_linked = huggingface_orgs(text)
                if hf_linked:
                    facts["huggingface_orgs"] = hf_linked
                script_paths, script_hosts, cross_scripts, inline_text = script_plan(network, host, body)
                if inline_text:
                    inline_hosts, inline_urls = javascript_references(network, host, inline_text)
                    inline_urls = sorted(set(inline_urls) | set(api_routes(host, inline_text)))[:100]
                    script_hosts = sorted(set(script_hosts) | set(inline_hosts))[:100]
                    if inline_urls:
                        facts["url_references"] = inline_urls
                    _attach_external_surface(facts, inline_text)
                page_hosts, page_urls, page_forms = extract_page_targets(network, host, text)
                if page_hosts:
                    script_hosts = sorted(set(script_hosts) | set(page_hosts))[:100]
                if page_urls:
                    facts["url_references"] = sorted(set(facts.get("url_references", [])) | set(page_urls))[:100]
                if page_forms:
                    facts["discovered_forms"] = page_forms
                if script_hosts:
                    facts["hostnames"] = sorted(set(facts.get("hostnames", [])) | set(script_hosts))[:100]
        elif path == "/favicon.ico":
            image = any(key.lower() == "content-type" and value.lower().startswith("image/") for key, value in headers)
            icon_format = body.startswith((b"\x00\x00\x01\x00", b"\x89PNG\r\n\x1a\n"))
            if 200 <= status < 300 and body and (image or icon_format):
                facts["favicon_mmh3"] = mmh3_favicon_hash(body)
        elif 200 <= status < 300:
            facts["hostnames"], facts["url_references"] = references(network, host, path, body)
            if path == "/.well-known/security.txt":
                sec_txt = parse_security_txt(body.decode("utf-8", errors="replace"))
                if sec_txt:
                    facts["security_txt"] = sec_txt
        masked, digest_value, rows, source = observation(host, exchange, facts)
        if "title" in masked:
            masked["title"] = " ".join(masked["title"].split())[:200]
        if "headers" in masked:
            masked["headers"] = {key: value[:200] for key, value in masked["headers"].items()}
        yield masked, digest_value, rows, source
    map_paths = []
    for path in script_paths:
        network.scope.require_address(host, address)
        try:
            exchange = network.request(host, address, "GET", path)
        except ValueError:
            # Oversize bundle or transport error on one asset never aborts the probe.
            continue
        status, headers, body = exchange
        content_type = next((value for key, value in headers if key.lower() == "content-type"), "")
        media = content_type.split(";")[0].strip().lower()
        is_code = JS_ASSET.search(urlsplit(path).path) is not None or "javascript" in media or "ecmascript" in media
        text = body.decode("utf-8", errors="replace")
        names, urls = javascript_references(network, host, text)
        facts = {"host": host, "address": str(address), "http_status": status, "script_path": path,
                 "content_type": media[:100]}
        if 200 <= status < 300 and is_code:
            urls = sorted(set(urls) | set(api_routes(host, text)))[:100]
            _attach_external_surface(facts, text)
            named = source_map_target(network, host, path, headers, text)
            if named:
                facts["source_map"] = named
                if named not in map_paths and len(map_paths) < MAX_MAPS:
                    map_paths.append(named)
        if names:
            facts["hostnames"] = names
        if urls:
            facts["url_references"] = urls
        # observation(code=True) scans the bundle with the typed secret patterns only: the generic
        # key=value rule matches minifier syntax far more than real secrets in minified JavaScript.
        yield observation(host, exchange, facts, code=is_code)
    for path in map_paths:
        network.scope.require_address(host, address)
        try:
            exchange = network.request(host, address, "GET", path)
        except ValueError:
            continue  # a map over the evidence limit is skipped like an oversize bundle
        status, headers, body = exchange
        facts = {"host": host, "address": str(address), "http_status": status, "source_map_path": path,
                 "content_type": next((value for key, value in headers if key.lower() == "content-type"),
                                      "").split(";")[0].strip().lower()[:100]}
        sources = source_map_files(body) if 200 <= status < 300 else None
        if sources is not None:
            text = body.decode("utf-8", errors="replace")
            names, urls = javascript_references(network, host, text)
            urls = sorted(set(urls) | set(api_routes(host, text)))[:100]
            facts.update({"source_files": len(sources), "source_sample": source_sample(sources)})
            _attach_external_surface(facts, text)
            custom_pkgs = scoped_packages(sources)
            if custom_pkgs:
                facts["scoped_packages"] = custom_pkgs
            if names:
                facts["hostnames"] = names
            if urls:
                facts["url_references"] = urls
            web_posture.flag(facts, "low", f"The site serves the source map {path}: the original source of its "
                                           f"scripts ({len(sources)} files) is readable by anyone.")
        # The map embeds the original source (sourcesContent): scan it for typed secrets like a bundle.
        yield observation(host, exchange, facts, code=True)
    # Also scan in-scope cross-origin asset bundles (e.g., static.example.org/app.js) with full CNAME/IP scope checks.
    cross_addresses = {}
    for script_host, path in cross_scripts:
        try:
            if script_host not in cross_addresses:
                network.require_active(script_host)
                resolved = network.address(script_host)
                if not resolved.is_global:
                    continue
                network.scope.require_address(script_host, resolved)
                cross_addresses[script_host] = resolved
            script_address = cross_addresses[script_host]
            network.scope.require_address(script_host, script_address)
            exchange = network.request(script_host, script_address, "GET", path)
        except ValueError:
            continue
        status, headers, body = exchange
        content_type = next((value for key, value in headers if key.lower() == "content-type"), "")
        media = content_type.split(";")[0].strip().lower()
        is_code = JS_ASSET.search(urlsplit(path).path) is not None or "javascript" in media or "ecmascript" in media
        text = body.decode("utf-8", errors="replace")
        names, urls = javascript_references(network, script_host, text)
        facts = {"host": script_host, "referenced_from": host, "address": str(script_address),
                 "http_status": status, "script_path": path, "content_type": media[:100]}
        if 200 <= status < 300 and is_code:
            urls = sorted(set(urls) | set(api_routes(host, text)) | set(api_routes(script_host, text)))[:100]
            _attach_external_surface(facts, text)
        if names:
            facts["hostnames"] = names
        if urls:
            facts["url_references"] = urls
        yield observation(script_host, exchange, facts, code=is_code)


def exposure_references(facts):
    # robots.txt references were already narrowed to concrete Disallow paths and INTEREST paths in references().
    robots = facts.get("metadata_path") == "/robots.txt"
    return [url for url in facts.get("url_references", [])
            if "[redacted]" not in url and (robots or INTEREST.intersection(urlsplit(url).path.lower().split("/")))]
