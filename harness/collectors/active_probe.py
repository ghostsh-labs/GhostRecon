
"""A bounded HTTPS observation of one operator-approved host."""

from html.parser import HTMLParser
import json
import re
from urllib.parse import urljoin, urlsplit
from xml.etree import ElementTree

from .. import web_posture
from ..orgs import github_orgs
from ..pivots import certificate_pivots, mmh3_favicon_hash
from ..recon import clean_facts, http_technologies, observation
from ..scope import domain, endpoint, ip
from ..secrets import detect, digest

METADATA = ("/robots.txt", "/sitemap.xml", "/.well-known/security.txt")
REVIEW = {"admin", "administrator", "debug", "swagger", "swagger-ui", "swagger.json", "openapi", "openapi.json"}
INTEREST = REVIEW | {"api", "graphql", "stage", "staging"}
SAFE_PATH = re.compile(r"/[A-Za-z0-9_./-]{0,240}")
# A script src may carry a cache-busting query (main.9f3a.js?v=2); keep it when fetching the asset.
SAFE_TARGET = re.compile(r"/[A-Za-z0-9_./~%-]{0,240}(?:\?[A-Za-z0-9_.~%=&/-]{0,240})?")
JS_ASSET = re.compile(r"\.m?js($|\?)")
# Absolute https endpoints embedded in a bundle (API bases, callback URLs).
JS_URL = re.compile(r"https://[A-Za-z0-9.-]{1,253}(?:/[A-Za-z0-9_./~%-]{0,240})?")
MAX_SCRIPTS = 10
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
# The same verbs at the start of a CamelCase or camelCase segment: AddAttachments, removeImage, ExecuteWorkflow.
ACTION_WORDS = {"delete", "remove", "destroy", "drop", "reset", "logout", "signout", "purge", "truncate", "wipe",
                "kill", "shutdown", "restart", "reboot", "cancel", "unsubscribe", "revoke", "disable", "deactivate",
                "add", "create", "insert", "update", "edit", "modify", "save", "submit", "send", "post", "put",
                "upload", "import", "execute", "exec", "run", "start", "stop", "trigger", "approve", "reject",
                "register", "assign", "unassign", "link", "unlink", "move", "rename", "set", "change", "enable",
                "activate", "archive", "restore", "publish", "unpublish", "invite", "transfer", "pay", "charge",
                "refund", "process", "generate", "sync", "clear", "flush", "lock", "unlock", "close"}
CAMEL_WORD = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+")


def action_named(path):
    """True for a path that names an action rather than a resource: /users/delete, /api/RemoveImageRequest,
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


class ScriptSources(HTMLParser):
    """Collect every <script src="..."> reference from a page."""

    def __init__(self):
        super().__init__()
        self.sources = []

    def handle_starttag(self, tag, attrs):
        if tag == "script":
            for key, value in attrs:
                if key == "src" and value and len(self.sources) < 200:
                    self.sources.append(value)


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


def script_targets(network, host, address, body):
    """Script URLs worth scanning: same-origin .js paths to fetch, plus in-scope
    cross-origin bundle hosts to flag as leads (never fetched from inside this probe)."""
    origin = f"https://[{host}]" if ":" in host else f"https://{host}"
    parser = ScriptSources()
    try:
        parser.feed(body.decode("utf-8", errors="replace"))
    except Exception:
        return [], []
    paths, names, seen = [], set(), set()
    for value in parser.sources:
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
        if name != host:
            names.add(name)
            continue
        target = url.path + (f"?{url.query}" if url.query else "")
        if not JS_ASSET.search(url.path) or not SAFE_TARGET.fullmatch(target) or url.fragment:
            continue
        if target not in seen:
            seen.add(target)
            paths.append(target)
    return paths[:MAX_SCRIPTS], sorted(names)[:100]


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
    fields.update(network.chain_facts(host))
    identities = [value for key in ("subject", "issuer") for group in fields[key] for _, value in group]
    known = [value for _, value in detect("\n".join(identities))]
    return clean_facts(fields, known), sha256, [], host


def collect(network, host):
    network.require_active(host)
    address = network.address(host)
    if not address.is_global:
        raise ValueError("Probe requires a public destination IP")
    yield tls_observation(network, host, address)
    script_paths = []
    for path in ("/", *METADATA, "/favicon.ico"):
        network.scope.require_address(host, address)
        exchange = network.request(host, address, "GET", path)
        status, headers, body = exchange
        facts = {"host": host, "address": str(address), "http_status": status, "metadata_path": path}
        if path == "/":
            facts["technologies"] = http_technologies(headers)
            facts["headers"] = {key.lower(): value for key, value in headers
                                if key.lower() in {"server", "x-powered-by"}}
            web_posture.annotate(facts, status, headers, body)
            if 200 <= status < 300:
                text = body.decode("utf-8", errors="replace")
                title = Title()
                title.feed(text)
                facts["title"] = "".join(title.text)
                linked = github_orgs(text)
                if linked:
                    facts["github_orgs"] = linked
                script_paths, script_hosts = script_targets(network, host, address, body)
                if script_hosts:
                    facts["hostnames"] = sorted(set(facts.get("hostnames", [])) | set(script_hosts))[:100]
        elif path == "/favicon.ico":
            image = any(key.lower() == "content-type" and value.lower().startswith("image/") for key, value in headers)
            icon_format = body.startswith((b"\x00\x00\x01\x00", b"\x89PNG\r\n\x1a\n"))
            if 200 <= status < 300 and body and (image or icon_format):
                facts["favicon_mmh3"] = mmh3_favicon_hash(body)
        elif 200 <= status < 300:
            facts["hostnames"], facts["url_references"] = references(network, host, path, body)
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
            if names:
                facts["hostnames"] = names
            if urls:
                facts["url_references"] = urls
            web_posture.flag(facts, "low", f"The site serves the source map {path}: the original source of its "
                                           f"scripts ({len(sources)} files) is readable by anyone.")
        # The map embeds the original source (sourcesContent): scan it for typed secrets like a bundle.
        yield observation(host, exchange, facts, code=True)


def exposure_references(facts):
    # robots.txt references were already narrowed to concrete Disallow paths and INTEREST paths in references().
    robots = facts.get("metadata_path") == "/robots.txt"
    return [url for url in facts.get("url_references", [])
            if "[redacted]" not in url and (robots or INTEREST.intersection(urlsplit(url).path.lower().split("/")))]
