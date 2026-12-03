
"""A bounded HTTPS observation of one operator-approved host."""

from html.parser import HTMLParser
import re
from urllib.parse import urljoin, urlsplit
from xml.etree import ElementTree

from ..orgs import github_orgs
from ..pivots import certificate_pivots, mmh3_favicon_hash
from ..recon import clean_facts, http_technologies, observation
from ..scope import domain, endpoint, ip
from ..secrets import detect, digest

METADATA = ("/robots.txt", "/sitemap.xml", "/.well-known/security.txt")
REVIEW = {"admin", "administrator", "debug", "swagger", "swagger-ui", "swagger.json", "openapi", "openapi.json"}
INTEREST = REVIEW | {"api", "stage", "staging"}
SAFE_PATH = re.compile(r"/[A-Za-z0-9_./-]{0,240}")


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


def metadata_values(path, text):
    if path == "/robots.txt":
        for line in text.splitlines():
            key, sep, value = line.split("#", 1)[0].partition(":")
            if sep and key.strip().lower() in {"allow", "disallow", "sitemap"}:
                yield value.strip()
    elif path == "/sitemap.xml" and "<!" not in text:
        try:
            root = ElementTree.fromstring(text)
        except ElementTree.ParseError:
            return
        if root.tag.rsplit("}", 1)[-1] in {"urlset", "sitemapindex"}:
            for item in root:
                for field in item:
                    if field.tag.rsplit("}", 1)[-1] == "loc" and field.text:
                        yield field.text.strip()


def references(network, host, path, body):
    origin = f"https://[{host}]" if ":" in host else f"https://{host}"
    names, urls = set(), set()
    for value in metadata_values(path, body.decode("utf-8", errors="replace")):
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
        if (url.query or url.fragment or not SAFE_PATH.fullmatch(url.path)
                or not INTEREST.intersection(url.path.lower().split("/"))):
            continue
        authority = f"[{name}]" if ":" in name else name
        urls.add(f"https://{authority}{url.path}")
    return sorted(names)[:100], sorted(urls)[:100]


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
    identities = [value for key in ("subject", "issuer") for group in fields[key] for _, value in group]
    known = [value for _, value in detect("\n".join(identities))]
    return clean_facts(fields, known), sha256, [], host


def collect(network, host):
    network.require_active(host)
    address = network.address(host)
    if not address.is_global:
        raise ValueError("Probe requires a public destination IP")
    yield tls_observation(network, host, address)
    for path in ("/", *METADATA, "/favicon.ico"):
        network.scope.require_address(host, address)
        exchange = network.request(host, address, "GET", path)
        status, headers, body = exchange
        facts = {"host": host, "address": str(address), "http_status": status, "metadata_path": path}
        if path == "/":
            facts["technologies"] = http_technologies(headers)
            facts["headers"] = {key.lower(): value for key, value in headers
                                if key.lower() in {"server", "x-powered-by"}}
            if 200 <= status < 300:
                text = body.decode("utf-8", errors="replace")
                title = Title()
                title.feed(text)
                facts["title"] = "".join(title.text)
                linked = github_orgs(text)
                if linked:
                    facts["github_orgs"] = linked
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


def exposure_references(facts):
    return [url for url in facts.get("url_references", [])
            if "[redacted]" not in url and REVIEW.intersection(urlsplit(url).path.lower().split("/"))]
