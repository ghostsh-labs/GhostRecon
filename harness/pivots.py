
"""Derive content pivots without loading external crypto or hashing libraries."""

import base64
import re

from .secrets import digest

MASK = 0xffffffff
TENANT = re.compile(r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}")
HEX = re.compile(r"[a-fA-F0-9]{64}")
SIGNED = re.compile(r"-?[0-9]{1,10}")


def pivot_value(kind, value):
    if kind == "favicon_mmh3" and type(value) in (str, int) and SIGNED.fullmatch(str(value)):
        number = int(value)
        if -(1 << 31) <= number < (1 << 31):
            return str(number)
    if kind in {"tls_spki_sha256", "tls_certificate_sha256"} and isinstance(value, str) and HEX.fullmatch(value):
        return value.lower()
    if kind == "tenant_id" and isinstance(value, str) and TENANT.fullmatch(value):
        return value.lower()
    return None


def rotate(value, bits):
    return ((value << bits) | (value >> (32 - bits))) & MASK


def mix(word):
    return rotate((word * 0xcc9e2d51) & MASK, 15) * 0x1b873593 & MASK


def mmh3_favicon_hash(raw_bytes):
    data = base64.encodebytes(raw_bytes)
    result = 0
    bound = len(data) & ~3
    for offset in range(0, bound, 4):
        result ^= mix(int.from_bytes(data[offset:offset + 4], "little"))
        result = (rotate(result, 13) * 5 + 0xe6546b64) & MASK
    if bound != len(data):
        result ^= mix(int.from_bytes(data[bound:], "little"))
    result ^= len(data)
    result ^= result >> 16
    result = (result * 0x85ebca6b) & MASK
    result ^= result >> 13
    result = (result * 0xc2b2ae35) & MASK
    result ^= result >> 16
    return result if result < (1 << 31) else result - (1 << 32)


def tlv(data, offset, end, tag):
    """Read one definite-length DER element within its parent."""
    if offset + 2 > end or data[offset] != tag:
        raise ValueError("Unexpected certificate DER tag")
    cursor = offset + 2
    size = data[offset + 1]
    if size >= 128:
        width = size - 128
        if not 1 <= width <= 4 or cursor + width > end or data[cursor] == 0:
            raise ValueError("Invalid certificate DER length")
        size = int.from_bytes(data[cursor:cursor + width], "big")
        if size < 128:
            raise ValueError("Non-minimal certificate DER length")
        cursor += width
    stop = cursor + size
    if stop > end:
        raise ValueError("Truncated certificate DER")
    return cursor, stop


def certificate_pivots(raw):
    if raw.lstrip().startswith(b"-----BEGIN CERTIFICATE-----"):
        match = re.fullmatch(br"\s*-----BEGIN CERTIFICATE-----\s+([A-Za-z0-9+/=\s]+)"
                             br"-----END CERTIFICATE-----\s*", raw)
        if not match:
            raise ValueError("Expected one PEM certificate")
        raw = base64.b64decode(b"".join(match[1].split()), validate=True)
    certificate, limit = tlv(raw, 0, len(raw), 0x30)
    if limit != len(raw):
        raise ValueError("Trailing certificate data")
    fields, tbs_end = tlv(raw, certificate, limit, 0x30)
    if fields < tbs_end and raw[fields] == 0xa0:
        _, fields = tlv(raw, fields, tbs_end, 0xa0)
    serial, stop = tlv(raw, fields, tbs_end, 0x02)
    if serial == stop or stop - serial > 32 or raw[serial] & 0x80:
        raise ValueError("Invalid certificate serial")
    serial_value = format(int.from_bytes(raw[serial:stop], "big"), "X")
    for _ in range(4):
        _, stop = tlv(raw, stop, tbs_end, 0x30)
    spki_start = stop
    spki, spki_end = tlv(raw, spki_start, tbs_end, 0x30)
    _, algorithm_end = tlv(raw, spki, spki_end, 0x30)
    payload, bit_end = tlv(raw, algorithm_end, spki_end, 0x03)
    if bit_end != spki_end or payload == bit_end or raw[payload] > 7:
        raise ValueError("Invalid certificate SPKI")
    _, signature_algorithm = tlv(raw, tbs_end, limit, 0x30)
    _, signature = tlv(raw, signature_algorithm, limit, 0x03)
    if signature != limit:
        raise ValueError("Invalid certificate signature field")
    return {"certificate_sha256": digest(raw), "tls_spki_sha256": digest(raw[spki_start:spki_end]),
            "serial_number": serial_value}
