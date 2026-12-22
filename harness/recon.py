
"""Fixed third-party collectors and scoped, read-only target operations."""

import http.client
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import time
from urllib.parse import urlencode, urlsplit

from .collectors import ct_passive
from .scope import domain, ip
from .secrets import detect, digest, project_credentials, scrub

PASSIVE = {
    "ct": ("crt.sh", "/", {"domain"}),
    "archive": ("web.archive.org", "/cdx/search/cdx", {"domain"}),
    "bgp": ("stat.ripe.net", "/data/announced-prefixes/data.json", {"asn"}),
    "routing": ("stat.ripe.net", "/data/network-info/data.json", {"ip"}),
    "github-org": ("api.github.com", "/orgs", {"organization"}),
    # DNS records come from a public resolver; the target's own servers are never contacted directly.
    "dns": ("dns.google", "/resolve", {"domain"}),
}
ACTIVE = {"tls", "headers", "robots", "sitemap", "security", "well-known"}
DNS_TYPES = {"A": 1, "AAAA": 28, "CNAME": 5, "MX": 15, "TXT": 16, "NS": 2, "CAA": 257, "SRV": 33}
METADATA = {
    "robots": "/robots.txt", "sitemap": "/sitemap.xml", "security": "/security.txt",
    "well-known": "/.well-known/security.txt",
}
MAX_BYTES = 1024 * 1024
TIMEOUT = 8
# Measured: the Wayback CDX index takes 10-50 s before its first byte (51 s on 2026-12-06 for a
# 754-capture domain), and crt.sh slows down sharply for large domains. Target hosts keep the short default.
SLOW_PROVIDERS = {ct_passive.HOST: 30, "web.archive.org": 60, "otx.alienvault.com": 20, "services.nvd.nist.gov": 30,
                  "urlscan.io": 20, "huggingface.co": 20}
RETRY_STATUS = {429, 500, 502, 503, 504}
RETRY_DELAYS = (2, 5)
RETRY_AFTER_CAP = 15
ARCHIVE_LIMIT = 1000
# Archived paths worth one later check: admin, API and pre-production areas, and files that are usually
# backups, configuration, logs, keys or data exports. Ordinary pages are left out; an archive lists thousands.
ARCHIVE_SEGMENTS = {"admin", "administrator", "api", "debug", "swagger", "swagger-ui", "openapi", "graphql",
                    "staging", "stage", "dev", "internal", "backup", "backups", "old", "config", "private",
                    "phpmyadmin", "cpanel", "console", "actuator", "export", "exports", "dump", "logs"}
ARCHIVE_FILES = (".bak", ".old", ".orig", ".save", ".swp", ".sql", ".zip", ".tar", ".gz", ".tgz", ".rar", ".7z",
                 ".env", ".ini", ".conf", ".config", ".cfg", ".log", ".yml", ".yaml", ".json", ".csv", ".xls",
                 ".xlsx", ".db", ".sqlite", ".pem", ".key")
ARCHIVE_PATH = re.compile(r"/[A-Za-z0-9_./-]{0,240}")
MAX_ARCHIVE_REFERENCES = 25
# A server that leaves its intermediate certificate out of the handshake fails strict verification with "unable to
# get local issuer certificate" (20), or 21 for a lone leaf; 2 means a certificate higher up the chain still lacks
# its issuer (a newer root reached through a cross-signed certificate). Browsers fetch the missing issuer from the URL the
# certificate names (Authority Information Access, caIssuers); GhostRecon does the same, then verifies the whole
# chain to a trusted root. That URL comes from a certificate nobody has verified yet, so only these certificate
# authority zones are ever contacted.
MISSING_ISSUER = {2, 20, 21}
CA_ISSUER_ZONES = ("amazontrust.com", "buypass.no", "certum.pl", "comodoca.com", "digicert.com", "entrust.net",
                   "geotrust.com", "globalsign.com", "godaddy.com", "identrust.com", "lencr.org", "letsencrypt.org",
                   "microsoft.com", "pki.goog", "quovadisglobal.com", "rapidssl.com", "sectigo.com", "ssl.com",
                   "starfieldtech.com", "thawte.com", "trustwave.com", "usertrust.com")
CA_ISSUERS_OID = bytes.fromhex("06082b06010505073002")  # id-ad-caIssuers
PKCS7_SIGNED_OID = bytes.fromhex("06092a864886f70d010702")
MAX_ISSUERS = 3  # issuer certificates fetched for one host, at most
MAX_ISSUER_BYTES = 16384


_VPN_CACHE = {"checked_at": 0.0, "ok": False, "detail": ""}


def require_vpn_connected():
    """Opt-in VPN egress safety gate (GHOSTRECON_REQUIRE_VPN=1). Strictly a no-op when unset.
    When enabled, refuses active target traffic unless Mullvad VPN reports Connected."""
    if os.getenv("GHOSTRECON_REQUIRE_VPN") != "1":
        return
    now = time.monotonic()
    if now - _VPN_CACHE["checked_at"] < 10.0 and _VPN_CACHE["ok"]:
        return
    binary = shutil.which("mullvad")
    if not binary:
        _VPN_CACHE.update({"checked_at": now, "ok": False, "detail": "mullvad CLI not found"})
        raise ValueError("Active recon blocked: GHOSTRECON_REQUIRE_VPN=1 but mullvad CLI is not installed")
    try:
        proc = subprocess.run([binary, "status"], stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=10, check=False)
        out = (proc.stdout or b"").decode("utf-8", errors="replace").strip()
    except (OSError, subprocess.SubprocessError) as err:
        _VPN_CACHE.update({"checked_at": now, "ok": False, "detail": str(err)})
        raise ValueError(f"Active recon blocked: GHOSTRECON_REQUIRE_VPN=1 and mullvad status failed: {err}") from None
    first_line = out.splitlines()[0].strip() if out else "unknown"
    ok = proc.returncode == 0 and first_line.lower().startswith("connected")
    _VPN_CACHE.update({"checked_at": now, "ok": ok, "detail": first_line})
    if not ok:
        raise ValueError(f"Active recon blocked: GHOSTRECON_REQUIRE_VPN=1 but Mullvad is not Connected ({scrub(first_line)[:120]})")


def request_timeout(host):
    return SLOW_PROVIDERS.get(host, TIMEOUT)


def retry_after(headers):
    for key, value in headers:
        if key.lower() == "retry-after" and value.strip().isdigit():
            return int(value.strip())
    return None


def tls_context(extra=()):
    """The default verifying context, plus fetched intermediates as path-building helpers. Partial chains are
    turned off with them, so a fetched certificate can never stand in for a trusted root."""
    context = ssl.create_default_context()
    if extra:
        context.verify_flags &= ~getattr(ssl, "VERIFY_X509_PARTIAL_CHAIN", 0)
        for der in extra:
            context.load_verify_locations(cadata=der)
    return context


def ca_issuers(der):
    """The caIssuers URLs a DER certificate names in its Authority Information Access extension."""
    urls = []
    start = 0
    while (found := der.find(CA_ISSUERS_OID, start)) != -1:
        at = start = found + len(CA_ISSUERS_OID)
        if der[at:at + 1] != b"\x86" or at + 2 > len(der):  # [6] uniformResourceIdentifier
            continue
        length, at = der[at + 1], at + 2
        if length == 0x81 and at < len(der):
            length, at = der[at], at + 1
        elif length > 0x7f:
            continue
        value = der[at:at + length]
        if len(value) == length and value.isascii():
            urls.append(value.decode("ascii"))
    return urls[:4]


def issuer_location(url):
    """(scheme, host, path) for a caIssuers URL on a known certificate authority's zone, else None."""
    try:
        parts = urlsplit(url)
        host = domain(parts.hostname or "")
        port = parts.port
    except ValueError:
        return None
    path = parts.path or "/"
    if (parts.scheme not in {"http", "https"} or parts.username or parts.password or port is not None
            or parts.query or parts.fragment or not re.fullmatch(r"/[A-Za-z0-9._~%/-]{0,200}", path)
            or not any(host == zone or host.endswith("." + zone) for zone in CA_ISSUER_ZONES)):
        return None
    return parts.scheme, host, path


class PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host, address, extra=()):
        super().__init__(host, port=443, timeout=request_timeout(host), context=tls_context(extra))
        self.address = address

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()

    def connect(self):
        connected = socket.create_connection((str(self.address), 443), timeout=self.timeout)
        try:
            self.sock = self._context.wrap_socket(connected, server_hostname=self.host)
        except BaseException:
            connected.close()
            raise


class PinnedHTTP(http.client.HTTPConnection):
    """Plain HTTP to a pinned address. Only used to fetch a public certificate authority's issuer certificate,
    which is itself verified to a trusted root before anything relies on it."""

    def __init__(self, host, address):
        super().__init__(host, port=80, timeout=request_timeout(host))
        self.address = address

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()

    def connect(self):
        self.sock = socket.create_connection((str(self.address), 80), timeout=self.timeout)


SENSITIVE_HEADERS = frozenset({"authorization", "cookie", "set-cookie", "x-api-key", "x-otx-api-key", "api-key", "apikey"})
SENSITIVE_EXCHANGE_PATHS = frozenset({
    "/.env", "/.env.production", "/.git/config", "/.git/HEAD", "/.git/logs/HEAD", "/.DS_Store",
    "/docker-compose.yml", "/actuator/env", "/actuator/heapdump", "/actuator/mappings",
    "/phpinfo.php", "/debug/vars", "/debug/pprof/", "/jolokia/version", "/server-status",
    "/runtime-config.js", "/env.js", "/.well-known/jwks.json",
})
_SENSITIVE_EXCHANGE_PATHS_LOWER = frozenset(p.lower() for p in SENSITIVE_EXCHANGE_PATHS)
GRAPHQL_INTROSPECTION_BODY = (
    b'{"query":"{ __schema { queryType { name } mutationType { name } types { name kind } } }"}'
)


def _format_masked_headers(pairs):
    lines = []
    for key, value in pairs:
        low = str(key).lower()
        val = "[redacted]" if low in SENSITIVE_HEADERS else scrub(str(value))[:200]
        lines.append(f"{key}: {val}")
    return "\n".join(lines)


class Network:
    def __init__(self, scope, mode, mark_request, *, on_exchange=None):
        self.scope = scope
        self.mode = mode
        self.mark_request = mark_request
        self.on_exchange = on_exchange
        self.chains = {}  # host -> intermediates fetched for it this run (empty: tried, nothing helped)
        self.completed = {}  # host -> issuer URLs that completed its chain
        self.issuers = {}  # issuer URL -> DER, or None when it could not be used

    def _throttle(self, host=None):
        try:
            self.mark_request(host)
        except TypeError:
            self.mark_request()

    def connection(self, host, address):
        """A connected, verified TLS connection to the pinned address. When the server leaves its intermediate out
        of the handshake, the missing issuer is fetched once per host from the URL its certificate names, and the
        handshake is verified again against the system's trusted roots."""
        try:
            return self.handshake(host, address, self.chains.get(host, ()))
        except ssl.SSLCertVerificationError as error:
            if error.verify_code not in MISSING_ISSUER or host in self.chains:
                raise
            self.chains[host] = ()
            try:
                current = self.server_certificate(host, address)
            except OSError:
                # A dropped or refused connection is not an answer about the chain: report it as the connection
                # failure it is (the sweep retries those after a cooldown) and let a later request try again.
                del self.chains[host]
                raise
            extra, used = [], []
            for _ in range(MAX_ISSUERS):
                fetched = self.issuer_of(current, host)
                if fetched is None:
                    raise
                url, der = fetched
                extra.append(der)
                used.append(url)
                try:
                    self._throttle(host)
                    connection = self.handshake(host, address, extra)
                except ssl.SSLCertVerificationError as again:
                    if again.verify_code not in MISSING_ISSUER:
                        raise
                    current = der
                    continue
                self.chains[host], self.completed[host] = tuple(extra), used
                return connection
            raise

    @staticmethod
    def handshake(host, address, extra):
        connection = PinnedHTTPS(host, address, extra) if extra else PinnedHTTPS(host, address)
        try:
            connection.connect()
        except BaseException:
            connection.close()
            raise
        return connection

    def server_certificate(self, host, address):
        """The leaf certificate the server sends, read without verification only to find its issuer URL. The
        handshake ends there: nothing is requested on this connection."""
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        self._throttle(host)
        with socket.create_connection((str(address), 443), timeout=request_timeout(host)) as raw:
            with context.wrap_socket(raw, server_hostname=host) as sock:
                return sock.getpeercert(binary_form=True) or b""

    def issuer_of(self, der, subject):
        """(URL, DER) of the first usable issuer certificate ``der`` names, else None."""
        for url in ca_issuers(der):
            if url not in self.issuers:
                self.issuers[url] = self.issuer_certificate(url, subject)
            if self.issuers[url]:
                return url, self.issuers[url]
        return None

    def issuer_certificate(self, url, subject):
        """One GET of a certificate authority's issuer certificate: DER or PEM, at most 16 KB, no redirects."""
        location = issuer_location(url)
        if location is None:
            return None
        scheme, host, path = location
        try:
            address = self.provider_address(host, subject)
            self._throttle(host)
            pinned = PinnedHTTP(host, address) if scheme == "http" else PinnedHTTPS(host, address)
            with pinned as connection:
                connection.request("GET", path, headers={"User-Agent": "GhostRecon/1", "Accept-Encoding": "identity"})
                with connection.getresponse() as response:
                    body = response.read(MAX_ISSUER_BYTES + 1) if response.status == 200 else b""
            if body.startswith(b"-----BEGIN CERTIFICATE-----"):
                body = ssl.PEM_cert_to_DER_cert(body.decode("ascii"))
            if not body.startswith(b"\x30") or len(body) > MAX_ISSUER_BYTES or PKCS7_SIGNED_OID in body[:64]:
                return None
            ssl.create_default_context().load_verify_locations(cadata=body)  # parses, or raises
            return body
        except (OSError, ValueError, http.client.HTTPException):
            return None

    def chain_facts(self, host):
        """Evidence that the server's certificate chain was incomplete and how it was completed."""
        if not self.completed.get(host):
            return {}
        return {"tls_chain": {"complete": False, "issuers_fetched": self.completed[host][:MAX_ISSUERS],
                              "note": "The server does not send its intermediate certificate, so strict clients "
                                      "fail to connect. GhostRecon fetched it from the issuer URL in the "
                                      "certificate and verified the chain to a trusted root."}}

    def provider_address(self, host, subject):
        zone = {"web.archive.org": "archive.org", "stat.ripe.net": "ripe.net",
                "api.github.com": "github.com", "internetdb.shodan.io": "shodan.io",
                "login.microsoftonline.com": "microsoftonline.com",
                "otx.alienvault.com": "alienvault.com", "search.censys.io": "censys.io",
                "api.certspotter.com": "certspotter.com", "services.nvd.nist.gov": "nist.gov",
                "urlscan.io": "urlscan.io", "huggingface.co": "huggingface.co",
                "registry.npmjs.org": "npmjs.org", "pypi.org": "pypi.org",
                "files.pythonhosted.org": "pythonhosted.org",
                "storage.googleapis.com": "googleapis.com"}.get(host, host)
        if host.endswith(".s3.amazonaws.com"):
            zone = "amazonaws.com"
        elif host.endswith(".firebaseio.com"):
            zone = "firebaseio.com"
        if (subject == zone or subject.endswith("." + zone) or self.scope.includes(host)
                or self.scope.excluded(host)):
            raise ValueError("OSINT provider overlaps investigation scope")
        for record in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM):
            address = ip(record[4][0])
            if (address.is_global and not address.is_multicast and not address.is_reserved
                    and str(address) != subject and not self.scope.includes(str(address))
                    and not self.scope.excluded(str(address))):
                return address
        raise ValueError("No independent public OSINT provider address")

    def request(self, host, address, method, path, *, provider_credential=None, etag=None,
                origin=None, graphql_introspect=False, record_body=True):
        if graphql_introspect:
            if self.mode != "active" or method != "POST":
                raise ValueError("GraphQL introspection POST is restricted to scoped active checks")
            body_bytes = GRAPHQL_INTROSPECTION_BODY
        elif method not in {"GET", "HEAD"}:
            raise ValueError("Only GET and HEAD are permitted")
        else:
            body_bytes = None
        headers = {"User-Agent": "GhostRecon/1", "Accept-Encoding": "identity"}
        if origin is not None:
            if self.mode != "active" or method != "GET" or not re.fullmatch(r"(?:null|https://[a-z0-9.-]{1,253})", origin):
                raise ValueError("Origin header is restricted to active CORS verification GETs")
            headers["Origin"] = origin
        if graphql_introspect:
            headers["Content-Type"] = "application/json"
            headers["Accept"] = "application/json"
        if etag is not None:
            if self.mode != "passive" or method != "GET" or host != "api.github.com" or not re.fullmatch(
                    r'(?:W/)?"[A-Za-z0-9._-]{1,120}"', etag):
                raise ValueError("Conditional ETag headers are restricted to passive GitHub polling")
            headers["If-None-Match"] = etag
        if provider_credential is not None:
            if self.mode != "passive" or method != "GET":
                raise ValueError("Credentials are restricted to passive provider GETs")
            if (host == "otx.alienvault.com"
                    and re.fullmatch(r"/api/v1/indicators/domain/[a-z0-9.-]+/passive_dns", path)
                    and re.fullmatch(r"[!-~]+", provider_credential)):
                headers["X-OTX-API-KEY"] = provider_credential
            elif (host == "search.censys.io" and path.startswith("/api/v2/hosts/search?")
                  and re.fullmatch(r"Basic [A-Za-z0-9+/]+={0,2}", provider_credential)):
                headers["Authorization"] = provider_credential
            elif (host == "services.nvd.nist.gov" and path.startswith("/rest/json/cves/2.0?")
                  and re.fullmatch(r"[A-Za-z0-9-]{16,64}", provider_credential)):
                headers["apiKey"] = provider_credential
            elif (host == "api.github.com"
                  and (path.startswith(("/orgs/", "/users/", "/repos/", "/search/")))
                  and re.fullmatch(r"(?:Bearer|token) [A-Za-z0-9_.-]{16,200}", provider_credential)):
                headers["Authorization"] = provider_credential
                headers["Accept"] = ("application/vnd.github.text-match+json"
                                     if path.startswith("/search/code") else "application/vnd.github+json")
            elif (host == "api.certspotter.com" and path.startswith("/v1/issuances?")
                  and re.fullmatch(r"Bearer [A-Za-z0-9_.-]{16,200}", provider_credential)):
                headers["Authorization"] = provider_credential
            elif (host == "urlscan.io" and path.startswith("/api/v1/search/?")
                  and re.fullmatch(r"[A-Za-z0-9_-]{16,120}", provider_credential)):
                headers["API-Key"] = provider_credential
            else:
                raise ValueError("Credentials are restricted to fixed provider endpoints")
        self._throttle(host)
        url = f"https://{host}{path}"
        req_hdr_text = _format_masked_headers(headers.items())
        try:
            with self.connection(host, address) as connection:
                # The reading budget starts once the connection is verified, so completing a chain never eats into it.
                deadline = time.monotonic() + request_timeout(host)
                connection.request(method, path, body=body_bytes, headers=headers)
                with connection.getresponse() as response:
                    # A redirect is an observation. The client never follows its Location.
                    chunks = bytearray()
                    while time.monotonic() < deadline:
                        chunk = response.read1(min(32768, MAX_BYTES + 1 - len(chunks)))
                        if not chunk:
                            status, resp_headers, body = response.status, response.getheaders(), bytes(chunks)
                            self._emit_exchange(method=method, url=url, status=status, request_headers=req_hdr_text,
                                                response_headers=_format_masked_headers(resp_headers), body=body,
                                                record_body=record_body)
                            return status, resp_headers, body
                        chunks.extend(chunk)
                        if len(chunks) > MAX_BYTES:
                            raise ValueError("Response exceeds GhostRecon's evidence limit")
                    raise ValueError("Evidence collection timed out")
        except Exception as err:
            self._emit_exchange(method=method, url=url, status=0, error=str(err), request_headers=req_hdr_text,
                                record_body=record_body)
            raise

    def _emit_exchange(self, *, method, url, status=0, error="", request_headers="", response_headers="",
                       body=b"", record_body=True):
        if not self.on_exchange or self.mode != "active":
            return
        try:
            try:
                url_path = urlsplit(url).path
            except ValueError:
                url_path = ""
            redact_body = (
                not record_body
                or url_path in SENSITIVE_EXCHANGE_PATHS
                or url_path.lower() in _SENSITIVE_EXCHANGE_PATHS_LOWER
            )
            if redact_body:
                body_preview = ""
                body_truncated = bool(body)
            else:
                text = body.decode("utf-8", errors="replace") if body else ""
                body_preview = text[:2048]
                body_truncated = len(text) > 2048
            self.on_exchange(
                method=method,
                url=url,
                status=status,
                error=error,
                request_headers=request_headers,
                response_headers=response_headers,
                body_preview=body_preview,
                body_truncated=body_truncated,
                response_bytes=len(body),
                response_sha256=digest(body) if body else "",
            )
        except Exception:
            pass

    def fetch(self, host, address, method, path, **options):
        """Request a fixed OSINT provider, retrying transient failures with backoff.

        Only provider endpoints use this. Direct requests to investigation targets stay single-shot.
        """
        for delay in (*RETRY_DELAYS, None):
            try:
                exchange = self.request(host, address, method, path, **options)
            except (TimeoutError, socket.timeout, ConnectionError):
                if delay is None:
                    raise
            else:
                status, headers, _ = exchange
                if status not in RETRY_STATUS or delay is None:
                    return exchange
                wait = retry_after(headers)
                if wait is not None:
                    if wait > RETRY_AFTER_CAP:
                        return exchange
                    delay = max(delay, wait)
            time.sleep(delay)

    def passive(self, source, kind, value, record="A"):
        host, path, kinds = PASSIVE[source]
        if self.mode != "passive" or kind not in kinds:
            raise ValueError("Source requires a compatible passive seed")
        if source == "dns":
            exchange, answers = self.dns(value, record)
            return observation(host, exchange, {"record_type": record, "answers": dns_facts(record, answers)})
        if source == "ct":
            return ct_passive.collect(self, value)
        if source == "archive":
            # matchType=domain covers every subdomain; "url=<domain>/*" only ever listed the domain's own pages.
            query = {"url": value, "matchType": "domain", "output": "json", "fl": "timestamp,original,statuscode",
                     "limit": ARCHIVE_LIMIT, "collapse": "urlkey"}
        elif source == "github-org":
            if (not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?", value)
                    or value.lower() == "github"):
                raise ValueError("Expected an independent GitHub organization handle")
            path += f"/{value}/repos"
            query = {"type": "public", "per_page": 20}
        else:
            query = {"resource": value}
        path += "?" + urlencode(query)
        exchange = self.fetch(host, self.provider_address(host, value), "GET", path)
        result = json_response(exchange, host)
        # Project typed facts only: host names, and the few archived paths worth checking (without query strings).
        if source == "archive":
            facts = archive_facts(result[1:], value)
        elif source == "bgp":
            facts = sorted({str(ipaddress.ip_network(item["prefix"])) for item in result["data"]["prefixes"]})[:500]
        elif source == "github-org":
            facts = [{"repository": row["name"], "fork": row["fork"] is True} for row in result[:20]
                     if row["private"] is False and re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", row["name"])]
        else:
            if not result["data"].get("prefix"):
                raise ValueError(f"RIPEstat reports no announced prefix covering {value}")
            facts = {"prefix": str(ipaddress.ip_network(result["data"]["prefix"])),
                     "asns": [int(asn) for asn in result["data"]["asns"]]}
        return observation(host, exchange, facts)

    def dns(self, host, record, *, for_connection=False):
        # Resolving for a connection must stay inside scope; a lookup alone only respects exclusions.
        if for_connection:
            self.require_active(host)
        elif self.scope.excluded(host):
            raise ValueError("Seed is excluded by investigation scope")
        path = "/resolve?" + urlencode({"name": host + ".", "type": record})
        exchange = self.fetch("dns.google", ip("8.8.8.8"), "GET", path)
        data = json_response(exchange, "dns.google")
        if data["Status"] not in (0, 3) or data.get("TC") is True:
            raise ValueError("DNS provider returned an error")
        rows = data.get("Answer", [])
        if for_connection:
            chain = self.scoped_cname_chain(host, rows)
            rows = [row for row in rows if domain(row["name"]) == chain[-1]]
        answers = [row["data"] for row in rows if row["type"] == DNS_TYPES[record]]
        return exchange, answers[:30]

    def scoped_cname_chain(self, host, rows):
        self.require_active(host)
        aliases = {}
        for row in rows:
            if row["type"] == DNS_TYPES["CNAME"]:
                owner, destination = domain(row["name"]), domain(row["data"])
                if aliases.setdefault(owner, destination) != destination:
                    raise ValueError("Conflicting DNS aliases")
        chain = [host]
        while chain[-1] in aliases:
            destination = aliases[chain[-1]]
            if destination in chain:
                raise ValueError("DNS alias cycle")
            if self.scope.excluded(destination) or not self.scope.includes(destination):
                # The requests would reach whoever runs the alias target, usually a third-party service.
                raise ValueError(f"{chain[-1]} is an alias for {destination}, which is outside investigation scope")
            chain.append(destination)
        return chain

    def require_active(self, host):
        if self.mode != "active":
            raise ValueError("Active collection requires explicit active mode")
        require_vpn_connected()
        self.scope.require(host)

    def address(self, host):
        try:
            address = ip(host)
        except ValueError:
            for record in ("A", "AAAA"):
                _, answers = self.dns(host, record, for_connection=True)
                if answers:
                    address = ip(answers[0])
                    break
            else:
                raise ValueError("No DNS address was returned")
        self.scope.require_address(host, address)
        return address

    def tls_certificate(self, host, address):
        self.require_active(host)
        self.scope.require_address(host, address)
        self.mark_request()
        with self.connection(host, address) as connection:
            sock = connection.sock
            return sock.getpeercert(), sock.getpeercert(binary_form=True), sock.version()

    def active(self, source, kind, host, record):
        if source not in ACTIVE or kind not in {"domain", "ip"}:
            raise ValueError("Active collection requires a compatible domain or IP seed")
        self.require_active(host)
        address = self.address(host)
        if source == "tls":
            cert, binary, version = self.tls_certificate(host, address)
            facts = {"sans": [value for key, value in cert.get("subjectAltName", [])
                              if key in {"DNS", "IP Address"}][:100],
                     "not_after": cert["notAfter"], "tls_version": version,
                     "certificate_sha256": digest(binary), "address": str(address)}
            return clean_facts(facts), digest(binary), [], host
        exchange = self.request(host, address, "HEAD" if source == "headers" else "GET", METADATA.get(source, "/"))
        status, headers, body = exchange
        facts = {"http_status": status, "technologies": http_technologies(headers), "address": str(address)}
        if source in METADATA:
            facts.update({"metadata_path": METADATA[source], "response_bytes": len(body)})
        return observation(host, exchange, facts)


def http_technologies(headers):
    allowed = {"apache", "nginx", "iis", "cloudflare", "caddy", "express", "kestrel", "envoy"}
    return sorted({word for key, value in headers if key.lower() in {"server", "x-powered-by"}
                   for word in allowed if word in value.lower()})


def dns_facts(record, answers):
    if record == "TXT":
        return {"count": len(answers)}
    if record in {"A", "AAAA"}:
        return [str(ip(answer)) for answer in answers]
    if record in {"CNAME", "NS"}:
        return [domain(answer) for answer in answers]
    if record == "CAA":
        facts = []
        for answer in answers:
            parts = answer.split(None, 2)
            if len(parts) != 3:
                continue
            flags = int(parts[0])
            if flags not in range(256):
                raise ValueError("Invalid CAA flags")
            facts.append({"flags": flags, "tag": parts[1].lower()[:32], "value": parts[2].strip('"')[:200]})
        return facts
    if record == "SRV":
        facts = []
        for answer in answers:
            parts = answer.split()
            if len(parts) != 4:
                continue
            priority, weight, port = int(parts[0]), int(parts[1]), int(parts[2])
            if any(num not in range(65536) for num in (priority, weight, port)):
                raise ValueError("Invalid SRV record")
            facts.append({"priority": priority, "weight": weight, "port": port,
                          "target": None if parts[3] == "." else domain(parts[3])})
        return facts
    facts = []
    for answer in answers:
        preference, host = answer.split()
        number = int(preference)
        if number not in range(65536):
            raise ValueError("Invalid MX preference")
        facts.append({"preference": number, "host": None if host == "." else domain(host)})
    return facts


def clean_domain(value):
    try:
        return domain(value.removeprefix("*."))
    except ValueError:
        return ""


def archived_reference(url, root):
    """The https URL of an archived path worth one later check, or None.

    The query string is dropped (it can carry session tokens, and verify takes a bare path); http
    captures are checked over https, the only scheme verify uses."""
    try:
        parts = urlsplit(url)
        name = clean_domain(parts.hostname or "")
        port = parts.port
    except ValueError:
        return None
    if (parts.scheme not in ("http", "https") or not name or not (name == root or name.endswith("." + root))
            or parts.username or parts.password or port not in (None, 80, 443)):
        return None
    path = parts.path
    # /.well-known/ files are standard public metadata that crawlers request on every site.
    if not ARCHIVE_PATH.fullmatch(path) or "/../" in path + "/" or path.startswith("/.well-known/"):
        return None
    low = path.lower()
    if not (low.endswith(ARCHIVE_FILES) or ARCHIVE_SEGMENTS.intersection(low.split("/"))):
        return None
    return f"https://{name}{path}"


def archive_facts(rows, root):
    """Hosts under ``root`` seen in the archive index, plus up to MAX_ARCHIVE_REFERENCES archived paths to check
    (likely files first: a backup or config file outranks an admin page).

    Rows are [timestamp, original] or [timestamp, original, statuscode]. Every capture names a host, but only a
    path the archive saw served (2xx) is worth checking; crawlers also record the 404s they provoke."""
    hosts, references = set(), set()
    for row in rows:
        if not (isinstance(row, list) and len(row) in (2, 3) and all(isinstance(item, str) for item in row)):
            continue
        date, url = row[0], row[1]
        if len(date) != 14 or not date.isascii() or not date.isdigit():
            continue
        try:
            name = clean_domain(urlsplit(url).hostname or "")
        except ValueError:
            continue
        if name and (name == root or name.endswith("." + root)):
            hosts.add(name)
        if len(row) == 3 and not row[2].startswith("2"):
            continue
        reference = archived_reference(url, root)
        if reference:
            references.add(reference)
    ranked = sorted(references, key=lambda url: (not url.lower().endswith(ARCHIVE_FILES), url))
    return {"hostnames": sorted(hosts)[:500], "url_references": ranked[:MAX_ARCHIVE_REFERENCES],
            "archived_urls": len(rows)}


class ProviderHTTPError(ValueError):
    def __init__(self, status, host=""):
        source = host or "Provider"
        hint = {429: " (rate limited; wait and retry)", 401: " (authentication required)",
                403: " (access denied)"}.get(status, " (provider unavailable; retry later)" if status >= 500 else "")
        super().__init__(f"{source} returned HTTP {status}{hint}")
        self.status = status
        self.host = host


def json_response(exchange, host=""):
    status, _, body = exchange
    if status != 200:
        raise ProviderHTTPError(status, host)
    return json.loads(body)


def observation(platform, exchange, facts, *, code=False):
    status, headers, body = exchange
    evidence = json.dumps([status, headers], ensure_ascii=True).encode("ascii") + b"\n" + body
    text = body.decode("utf-8", errors="replace")
    secrets = list(detect(text, code=code))
    for key, value in headers:
        if key.lower() == "set-cookie":
            cookie = value.partition(";")[0].partition("=")[2]
            if cookie:
                secrets.append(("session_cookie", cookie))
        else:
            secrets.extend(detect(f"{key}: {value}"))
    rows = [(kind, value, {}) for kind, value in secrets]
    return clean_facts(facts, [value for _, value in secrets]), digest(evidence), list(
        project_credentials(rows, scrub(platform, [value for _, value in secrets]), platform, context=text)), platform


def clean_facts(facts, known=()):
    if isinstance(facts, dict):
        return {key: clean_facts(value, known) for key, value in facts.items()}
    if isinstance(facts, (list, tuple)):
        return [clean_facts(item, known) for item in facts]
    return scrub(facts, known) if isinstance(facts, str) else facts
