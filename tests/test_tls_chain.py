"""A server that leaves its intermediate certificate out of the handshake still gets checked: GhostRecon fetches the
missing issuer from the URL its certificate names, as browsers do, and verifies the whole chain to a trusted root.
That URL comes from a certificate nobody has verified yet, so only certificate authority zones are contacted, and a
fetched certificate can never stand in for a trusted root."""

import json
import re
import ssl
from pathlib import Path

import pytest

from harness import recon
from harness.scope import Scope

LEAF_URL = "http://crt.sectigo.com/SectigoRSADomainValidationSecureServerCA.crt"


def aia(*urls):
    """DER bytes carrying caIssuers entries the way a certificate's AIA extension does."""
    body = b""
    for url in urls:
        value = url.encode()
        length = bytes((len(value),)) if len(value) < 0x80 else bytes((0x81, len(value)))
        body += b"\x30\x2a" + recon.CA_ISSUERS_OID + b"\x86" + length + value
    return b"\x30\x82\x01\x00" + b"\x00" * 40 + body + b"\x00" * 20


def verify_error(code):
    error = ssl.SSLCertVerificationError(1, "certificate verify failed")
    error.verify_code = code
    error.verify_message = {20: "unable to get local issuer certificate",
                            19: "self-signed certificate in certificate chain"}.get(code, "failed")
    return error


@pytest.fixture
def network(tmp_path):
    (tmp_path / "scope.json").write_text(json.dumps({"investigation": "fixture", "allow": ["*.example.test"],
                                                     "exclude": []}))
    return recon.Network(Scope(tmp_path / "scope.json"), "active", lambda: None)


def test_issuer_urls_are_read_from_the_certificate():
    long_url = "http://cacerts.digicert.com/" + "a" * 120 + ".crt"
    assert recon.ca_issuers(aia(LEAF_URL, long_url)) == [LEAF_URL, long_url]
    assert recon.ca_issuers(b"\x30\x00" + recon.CA_ISSUERS_OID + b"\x87\x04abcd") == []  # not a URI
    assert recon.ca_issuers(b"\x30\x00" + recon.CA_ISSUERS_OID + b"\x86") == []  # truncated


@pytest.mark.parametrize(("url", "allowed"), [
    (LEAF_URL, True),
    ("http://r11.i.lencr.org/", True),
    ("https://cacerts.digicert.com/DigiCertGlobalG2TLSRSASHA2562020CA1-1.crt", True),
    ("http://evil.test/intermediate.crt", False),  # a server cannot steer the fetch anywhere it likes
    ("http://sectigo.com.evil.test/x.crt", False),
    ("http://user:pw@crt.sectigo.com/x.crt", False),
    ("http://crt.sectigo.com:8080/x.crt", False),
    ("http://crt.sectigo.com/x.crt?next=1", False),
    ("ftp://crt.sectigo.com/x.crt", False),
    ("http://10.0.0.1/x.crt", False),
])
def test_only_certificate_authority_zones_are_ever_contacted(url, allowed):
    assert (recon.issuer_location(url) is not None) == allowed


def test_a_fetched_certificate_can_only_help_build_a_path_to_a_trusted_root():
    partial = getattr(ssl, "VERIFY_X509_PARTIAL_CHAIN", 0)
    assert recon.tls_context().verify_flags == ssl.create_default_context().verify_flags
    if not partial:
        pytest.skip("this OpenSSL has no partial-chain flag")
    context = recon.tls_context([system_ca()])
    assert not context.verify_flags & partial
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname


class Server:
    """Stands in for PinnedHTTPS: the handshake verifies only once the expected intermediates are supplied."""

    log = []
    needs = (b"INTERMEDIATE",)
    after = None  # the error once the chain is complete, e.g. an untrusted root

    def __init__(self, host, address, extra=()):
        self.extra = tuple(extra)
        self.sock = self

    def connect(self):
        Server.log.append(self.extra)
        if self.extra != Server.needs:
            # Part of the chain supplied: the next certificate up still lacks its issuer (2); none of it: 20.
            raise verify_error(2 if self.extra and Server.needs[:len(self.extra)] == self.extra else 20)
        if Server.after:
            raise Server.after

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass


@pytest.fixture
def server(monkeypatch, network):
    Server.log, Server.needs, Server.after = [], (b"INTERMEDIATE",), None
    fetched = []
    monkeypatch.setattr(recon, "PinnedHTTPS", Server)
    monkeypatch.setattr(recon.Network, "server_certificate", lambda self, host, address: aia(LEAF_URL))

    def issuer(self, url, subject):
        fetched.append(url)
        return {LEAF_URL: b"INTERMEDIATE"}.get(url, b"SECOND" if "second" in url else None)

    monkeypatch.setattr(recon.Network, "issuer_certificate", issuer)
    return fetched


def test_a_missing_intermediate_is_fetched_once_and_the_chain_is_verified(network, server):
    address = recon.ip("47.19.54.151")
    for _ in range(3):
        assert network.connection("gliaccess.example.test", address).extra == (b"INTERMEDIATE",)
    assert server == [LEAF_URL]  # fetched once for the run, reused for every later request
    assert Server.log == [(), (b"INTERMEDIATE",), (b"INTERMEDIATE",), (b"INTERMEDIATE",)]
    facts = network.chain_facts("gliaccess.example.test")["tls_chain"]
    assert facts["complete"] is False and facts["issuers_fetched"] == [LEAF_URL]
    assert network.chain_facts("other.example.test") == {}


def test_a_newer_root_is_reached_through_its_cross_signed_certificate(network, server, monkeypatch):
    second = "http://yr.i.lencr.org/"
    first = aia(second)  # the intermediate names the cross-signed certificate that leads to a trusted root
    Server.needs = (first, b"CROSS-SIGNED")

    def issuer(self, url, subject):
        server.append(url)
        return {LEAF_URL: first, second: b"CROSS-SIGNED"}.get(url)

    monkeypatch.setattr(recon.Network, "issuer_certificate", issuer)
    assert network.connection("es.example.test", recon.ip("47.19.54.151")).extra == (first, b"CROSS-SIGNED")
    assert server == [LEAF_URL, second] and Server.log == [(), (first,), (first, b"CROSS-SIGNED")]
    assert network.chain_facts("es.example.test")["tls_chain"]["issuers_fetched"] == [LEAF_URL, second]


def test_a_chain_that_ends_at_an_untrusted_root_still_fails(network, server):
    Server.after = verify_error(19)
    with pytest.raises(ssl.SSLCertVerificationError) as raised:
        network.connection("gliaccess.example.test", recon.ip("47.19.54.151"))
    assert raised.value.verify_code == 19 and network.chain_facts("gliaccess.example.test") == {}


def test_no_usable_issuer_keeps_the_original_error_and_is_not_retried(network, server, monkeypatch):
    monkeypatch.setattr(recon.Network, "server_certificate",
                        lambda self, host, address: aia("http://evil.test/x.crt"))
    for _ in range(2):
        with pytest.raises(ssl.SSLCertVerificationError) as raised:
            network.connection("zaftp.example.test", recon.ip("47.19.54.151"))
        assert raised.value.verify_code == 20
    assert server == ["http://evil.test/x.crt"] and len(Server.log) == 2  # one attempt per host and run


def test_a_dropped_connection_while_reading_the_certificate_is_a_connection_failure(network, server, monkeypatch):
    reads = []

    def flaky(self, host, address):
        reads.append(host)
        if len(reads) == 1:
            raise ConnectionResetError(104, "Connection reset by peer")
        return aia(LEAF_URL)

    monkeypatch.setattr(recon.Network, "server_certificate", flaky)
    with pytest.raises(ConnectionResetError):
        network.connection("gliaccess.example.test", recon.ip("47.19.54.151"))
    assert network.connection("gliaccess.example.test", recon.ip("47.19.54.151")).extra == (b"INTERMEDIATE",)
    assert len(reads) == 2 and server == [LEAF_URL]


def test_other_verification_failures_are_never_worked_around(network, server):
    Server.needs, Server.log = (), []

    def expired(self):
        Server.log.append(self.extra)
        raise verify_error(10)

    Server.connect = expired
    try:
        with pytest.raises(ssl.SSLCertVerificationError):
            network.connection("old.example.test", recon.ip("47.19.54.151"))
    finally:
        del Server.connect
    assert server == [] and Server.log == [()]


class Response:
    def __init__(self, status, body):
        self.status, self.body = status, body

    def read(self, limit):
        return self.body[:limit]

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass


@pytest.mark.parametrize(("status", "body", "accepted"), [
    (200, "der", True),
    (200, "pem", True),
    (404, "der", False),
    (200, b"<html>not a certificate</html>", False),
    (200, b"\x30\x82" + b"\x00" * 20000, False),  # over the size limit
    (200, b"\x30\x82\x01\x00\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02" + b"\x00" * 64, False),  # PKCS#7 bundle
], ids=["der", "pem", "not-found", "html", "oversized", "pkcs7"])
def test_the_issuer_download_accepts_one_certificate_and_nothing_else(network, monkeypatch, status, body, accepted):
    ca = system_ca()
    payload = {"der": ca, "pem": ssl.DER_cert_to_PEM_cert(ca).encode()}.get(body, body)
    requests = []

    class Plain:
        def __init__(self, host, address):
            requests.append((host, str(address)))

        def request(self, method, path, headers):
            assert method == "GET" and path.endswith(".crt")

        def getresponse(self):
            return Response(status, payload)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

    monkeypatch.setattr(recon, "PinnedHTTP", Plain)
    monkeypatch.setattr(recon.Network, "provider_address", lambda self, host, subject: recon.ip("203.0.113.7"))
    result = network.issuer_certificate(LEAF_URL, "gliaccess.example.test")
    assert (result == ca) if accepted else result is None
    assert requests == [("crt.sectigo.com", "203.0.113.7")]


def test_a_url_off_the_allowlist_is_never_requested(network, monkeypatch):
    monkeypatch.setattr(recon.Network, "provider_address", lambda *args: pytest.fail("contacted a non-CA host"))
    assert network.issuer_certificate("http://evil.test/x.crt", "gliaccess.example.test") is None


def system_ca():
    """Any CA certificate from this machine's trust store, as DER."""
    if hasattr(ssl, "enum_certificates"):
        for store in ("ROOT", "CA"):
            for der, encoding, _ in ssl.enum_certificates(store):
                if encoding == "x509_asn":
                    try:
                        ssl.create_default_context().load_verify_locations(cadata=der)
                    except ssl.SSLError:
                        continue
                    return der
    paths = ssl.get_default_verify_paths()
    for name in (paths.cafile, paths.openssl_cafile):
        if name and Path(name).exists():
            found = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
                              Path(name).read_text(errors="replace"), re.S)
            if found:
                return ssl.PEM_cert_to_DER_cert(found[0])
    pytest.skip("no system CA certificate to test with")
