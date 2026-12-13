"""A local, per-case store of the real credential values GhostRecon found, encrypted at rest.

The operator doing an authorized engagement needs to present or prove the actual credential during
triage, not a mask, while ``planner.json``, transcripts, the Markdown brief, and IOC/STIX exports
must remain permanently masked. ``vault.json`` lives beside the case keyed by ``secret_value_hash``
and is encrypted at rest with zero external dependencies:

- When ``GHOSTRECON_VAULT_KEY`` is set in the environment: PBKDF2-HMAC-SHA256 (200,000 iterations)
  authenticated stream encryption + Encrypt-then-MAC HMAC-SHA256.
- Otherwise on Windows: OS-native DPAPI (``CryptProtectData`` / ``CryptUnprotectData``) bound to the
  current Windows user login.
- Otherwise on POSIX: an auto-generated 32-byte ``0600`` master key stored outside the case directory
  at ``~/.config/ghostrecon/vault.key`` (so a copied case directory never carries its own key).

Legacy plaintext ``{"version": 1, "secrets": {...}}`` files are transparently read and upgraded to
encrypted storage on the next save.
"""

import base64
import hashlib
import hmac
import json
import os
import secrets as random_secrets
import struct
import tempfile
from pathlib import Path

VERSION = 1
NAME = "vault.json"
CONTEXT_BYTES = 240
PBKDF2_ITERATIONS = 200_000
CRYPTPROTECT_UI_FORBIDDEN = 0x01
ENTROPY = b"ghostrecon.vault.dpapi.v1"


def path(directory):
    return Path(directory) / NAME


def _dpapi_available():
    return os.name == "nt"


def _dpapi_protect(plaintext: bytes) -> str:
    import ctypes
    from ctypes import wintypes

    class DataBlob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(DataBlob), wintypes.LPCWSTR, ctypes.POINTER(DataBlob),
        ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(DataBlob),
    ]
    crypt32.CryptProtectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    in_buf = ctypes.create_string_buffer(plaintext, len(plaintext))
    ent_buf = ctypes.create_string_buffer(ENTROPY, len(ENTROPY))
    in_blob = DataBlob(len(plaintext), in_buf)
    ent_blob = DataBlob(len(ENTROPY), ent_buf)
    out_blob = DataBlob()

    if not crypt32.CryptProtectData(
        ctypes.byref(in_blob), "GhostReconVault", ctypes.byref(ent_blob),
        None, None, CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(out_blob)
    ):
        raise ValueError("Windows DPAPI failed to encrypt the local credential vault")
    try:
        raw = ctypes.string_at(out_blob.pbData, out_blob.cbData)
        return base64.b64encode(raw).decode("ascii")
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(ctypes.cast(out_blob.pbData, ctypes.c_void_p))


def _dpapi_unprotect(encoded: str) -> bytes:
    import ctypes
    from ctypes import wintypes

    class DataBlob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(DataBlob), ctypes.c_void_p, ctypes.POINTER(DataBlob),
        ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(DataBlob),
    ]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    cipher = base64.b64decode(encoded.encode("ascii"))
    in_buf = ctypes.create_string_buffer(cipher, len(cipher))
    ent_buf = ctypes.create_string_buffer(ENTROPY, len(ENTROPY))
    in_blob = DataBlob(len(cipher), in_buf)
    ent_blob = DataBlob(len(ENTROPY), ent_buf)
    out_blob = DataBlob()

    if not crypt32.CryptUnprotectData(
        ctypes.byref(in_blob), None, ctypes.byref(ent_blob),
        None, None, CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(out_blob)
    ):
        raise ValueError("Windows DPAPI failed to decrypt the local credential vault (wrong OS user or corrupted vault)")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(ctypes.cast(out_blob.pbData, ctypes.c_void_p))


def _posix_keyfile_secret() -> bytes:
    cfg_root = Path(os.getenv("XDG_CONFIG_HOME") or (Path.home() / ".config")) / "ghostrecon"
    key_path = cfg_root / "vault.key"
    if key_path.is_file():
        raw = key_path.read_bytes().strip()
        if len(raw) >= 32:
            return raw
    cfg_root.mkdir(parents=True, exist_ok=True)
    generated = random_secrets.token_hex(32).encode("ascii")
    fd, tmp = tempfile.mkstemp(dir=cfg_root, prefix=".vault-key-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(generated + b"\n")
            handle.flush()
            os.fsync(handle.fileno())
        if os.name != "nt":
            os.chmod(tmp, 0o600)
        os.replace(tmp, key_path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return generated


def _keystream_xor(enc_key: bytes, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    blocks = (len(data) + 31) // 32
    for counter in range(blocks):
        block = hmac.new(enc_key, nonce + struct.pack(">Q", counter), hashlib.sha256).digest()
        start = counter * 32
        end = min(len(data), start + 32)
        for idx in range(start, end):
            out[idx] = data[idx] ^ block[idx - start]
    return bytes(out)


def _symmetric_encrypt(secret_key: bytes, plaintext: bytes) -> dict:
    salt = random_secrets.token_bytes(16)
    nonce = random_secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac("sha256", secret_key, salt, PBKDF2_ITERATIONS, dklen=64)
    enc_key, mac_key = derived[:32], derived[32:]
    ciphertext = _keystream_xor(enc_key, nonce, plaintext)
    tag = hmac.new(mac_key, b"ghostrecon.vault.v1" + salt + nonce + ciphertext, hashlib.sha256).digest()
    return {
        "version": VERSION,
        "encoding": "pbkdf2-hmac-sha256-v1",
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        "mac": base64.b64encode(tag).decode("ascii"),
    }


def _symmetric_decrypt(secret_key: bytes, envelope: dict) -> bytes:
    try:
        salt = base64.b64decode(envelope["salt"].encode("ascii"))
        nonce = base64.b64decode(envelope["nonce"].encode("ascii"))
        ciphertext = base64.b64decode(envelope["ciphertext"].encode("ascii"))
        expected_mac = base64.b64decode(envelope["mac"].encode("ascii"))
    except Exception as error:
        raise ValueError("Malformed encrypted GhostRecon vault envelope") from error
    derived = hashlib.pbkdf2_hmac("sha256", secret_key, salt, PBKDF2_ITERATIONS, dklen=64)
    enc_key, mac_key = derived[:32], derived[32:]
    actual_mac = hmac.new(mac_key, b"ghostrecon.vault.v1" + salt + nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(actual_mac, expected_mac):
        raise ValueError("Vault decryption failed: invalid GHOSTRECON_VAULT_KEY or tampered vault.json")
    return _keystream_xor(enc_key, nonce, ciphertext)


def _active_passphrase() -> bytes | None:
    env_key = os.getenv("GHOSTRECON_VAULT_KEY", "").strip()
    if env_key:
        return env_key.encode("utf-8")
    return None


def load(directory):
    file = path(directory)
    if not file.exists():
        return {"version": VERSION, "secrets": {}}
    envelope = json.loads(file.read_text(encoding="utf-8"))
    if not isinstance(envelope, dict) or envelope.get("version") != VERSION:
        raise ValueError("Incompatible GhostRecon vault schema")
    encoding = envelope.get("encoding")
    if encoding is None and isinstance(envelope.get("secrets"), dict):
        # Legacy plaintext vault.json: readable for backward compatibility, upgraded on next save().
        return envelope
    if encoding == "dpapi-v1" and isinstance(envelope.get("ciphertext"), str):
        if not _dpapi_available():
            raise ValueError("This vault.json is encrypted with Windows DPAPI and can only be opened on Windows")
        raw = _dpapi_unprotect(envelope["ciphertext"])
    elif encoding == "pbkdf2-hmac-sha256-v1":
        key = _active_passphrase() or (None if _dpapi_available() else _posix_keyfile_secret())
        if not key:
            raise ValueError("Set GHOSTRECON_VAULT_KEY to unlock this passphrase-encrypted vault.json")
        raw = _symmetric_decrypt(key, envelope)
    else:
        raise ValueError("Incompatible GhostRecon vault schema")
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or data.get("version") != VERSION or not isinstance(data.get("secrets"), dict):
        raise ValueError("Incompatible GhostRecon vault payload")
    return data


def save(directory, data):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    plaintext = json.dumps(data, ensure_ascii=True).encode("ascii")
    passphrase = _active_passphrase()
    if passphrase is not None:
        envelope = _symmetric_encrypt(passphrase, plaintext)
    elif _dpapi_available():
        envelope = {"version": VERSION, "encoding": "dpapi-v1", "ciphertext": _dpapi_protect(plaintext)}
    else:
        envelope = _symmetric_encrypt(_posix_keyfile_secret(), plaintext)

    fd, name = tempfile.mkstemp(dir=directory, prefix=".ghostrecon-vault-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(json.dumps(envelope, ensure_ascii=True).encode("ascii") + b"\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(name, path(directory))
        if os.name != "nt":
            os.chmod(path(directory), 0o600)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def window(context, value):
    """A trimmed slice of the source text around the value, so the operator can see what the value is attached to
    (a library string vs a live token). Empty when the value was not found in the context."""
    if not context or not value:
        return ""
    position = context.find(value)
    if position < 0:
        return ""
    start = max(0, position - CONTEXT_BYTES)
    end = min(len(context), position + len(value) + CONTEXT_BYTES)
    return context[start:end]


def merge(directory, updates):
    """Add revealed values to the vault. ``updates`` is {hash: {value, context, ...}}. Keeps the first-seen
    record but refreshes last_seen, so a repeated sighting never loses the original."""
    if not updates:
        return
    data = load(directory)
    secrets_map = data["secrets"]
    for key, record in updates.items():
        existing = secrets_map.get(key)
        if existing:
            existing.update({field: record[field] for field in record if field != "first_seen"})
        else:
            secrets_map[key] = record
    save(directory, data)


def get(directory, key):
    """The revealed record for one secret_value_hash, or None."""
    return load(directory)["secrets"].get(key)
