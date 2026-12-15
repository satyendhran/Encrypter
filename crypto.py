import base64
import ctypes
import gc
import hashlib
import hmac
import os
import secrets
import struct

from nacl import bindings, pwhash
from nacl.exceptions import CryptoError

if __package__:
    from .config import (
        KEY_BLOB_LEN,
        KEY_HDR,
        KEY_HDR_LEN,
        KEY_LABELS,
        KEY_LEN,
        KEY_MAGIC,
        KEY_NONCE_LEN,
        KEY_SALT_LEN,
        KEY_VERSION,
        MIN_PW_LEN,
        MIN_PW_UNIQUE,
    )
    from .files import file_lock, readfile, safe_write
else:
    from config import (
        KEY_BLOB_LEN,
        KEY_HDR,
        KEY_HDR_LEN,
        KEY_LABELS,
        KEY_LEN,
        KEY_MAGIC,
        KEY_NONCE_LEN,
        KEY_SALT_LEN,
        KEY_VERSION,
        MIN_PW_LEN,
        MIN_PW_UNIQUE,
    )
    from files import file_lock, readfile, safe_write

KDF_OPS = pwhash.argon2id.OPSLIMIT_MODERATE
KDF_MEM = pwhash.argon2id.MEMLIMIT_MODERATE


class VaultError(Exception):
    pass


def wipe(buffer):
    if isinstance(buffer, bytearray):
        if len(buffer):
            ctypes.memset(
                ctypes.addressof(ctypes.c_char.from_buffer(buffer)), 0, len(buffer)
            )
        gc.collect()


def clear(buffer):
    if isinstance(buffer, bytearray):
        wipe(buffer)
    elif isinstance(buffer, dict):
        for key in list(buffer):
            clear(buffer[key])
            del buffer[key]
    elif isinstance(buffer, list):
        for item in buffer:
            clear(item)
        buffer.clear()
    gc.collect()


def check_password(password):
    if not isinstance(password, str):
        raise VaultError("Password must be text")
    if len(password) < MIN_PW_LEN:
        raise VaultError("Password too short")
    if len(set(password)) < MIN_PW_UNIQUE:
        raise VaultError("Password not unique")
    return True


pw_constraint = check_password


def wrap_key(password, salt, ops, mem):
    return pwhash.argon2id.kdf(KEY_LEN, password, salt, opslimit=ops, memlimit=mem)


def check_kdf_cons(ops, mem):
    if not (pwhash.argon2id.OPSLIMIT_MIN <= ops <= pwhash.argon2id.OPSLIMIT_SENSITIVE):
        raise VaultError("Keyfile parameters out of range")
    if not (pwhash.argon2id.MEMLIMIT_MIN <= mem <= pwhash.argon2id.MEMLIMIT_SENSITIVE):
        raise VaultError("Keyfile parameters out of range")


def seal_key(raw, label, password):
    if label not in KEY_LABELS:
        raise VaultError("Invalid key label")
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != KEY_LEN:
        raise VaultError("Invalid key material")
    check_password(password)
    salt = secrets.token_bytes(KEY_SALT_LEN)
    nonce = secrets.token_bytes(KEY_NONCE_LEN)
    header = (
        struct.pack(KEY_HDR, KEY_MAGIC, KEY_VERSION, KDF_OPS, KDF_MEM) + salt + nonce
    )
    ct = bindings.crypto_aead_xchacha20poly1305_ietf_encrypt(
        bytes(raw),
        header + label.encode(),
        nonce,
        wrap_key(password.encode(), salt, KDF_OPS, KDF_MEM),
    )
    return header + ct


def open_key(blob, label, password):
    if label not in KEY_LABELS:
        raise VaultError("Invalid key label")
    if not isinstance(blob, (bytes, bytearray)) or len(blob) != KEY_BLOB_LEN:
        raise VaultError("Not a valid keyfile")
    if not isinstance(password, str):
        raise VaultError("Password must be text")
    magic, ver, ops, mem = struct.unpack(KEY_HDR, blob[:KEY_HDR_LEN])
    if magic != KEY_MAGIC or ver != KEY_VERSION:
        raise VaultError("Not a valid keyfile")
    check_kdf_cons(ops, mem)
    off = KEY_HDR_LEN
    salt = blob[off : off + KEY_SALT_LEN]
    nonce = blob[off + KEY_SALT_LEN : off + KEY_SALT_LEN + KEY_NONCE_LEN]
    header = blob[: off + KEY_SALT_LEN + KEY_NONCE_LEN]
    ct = blob[len(header) :]
    try:
        return bindings.crypto_aead_xchacha20poly1305_ietf_decrypt(
            ct,
            header + label.encode(),
            nonce,
            wrap_key(password.encode(), salt, ops, mem),
        )
    except CryptoError:
        raise VaultError("Wrong password or corrupted keyfile") from None


def read_key(path):
    try:
        return readfile(path, KEY_BLOB_LEN)
    except FileNotFoundError:
        raise VaultError("Key file not found") from None
    except (OSError, ValueError):
        raise VaultError("Not a valid keyfile") from None


def create_key(path, label, password, raw=None):
    if label not in KEY_LABELS:
        raise VaultError("Invalid key label")
    check_password(password)
    dirname = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(dirname):
        raise VaultError("Not a valid keyfile")
    if raw is not None and len(raw) != KEY_LEN:
        raise VaultError("Not a valid keyfile")
    with file_lock(path):
        if os.path.exists(path):
            raise VaultError("Key file already exists")
        key = bytearray(raw if raw is not None else secrets.token_bytes(KEY_LEN))
        try:
            safe_write(path, seal_key(key, label, password))
        finally:
            wipe(key)


def unlock_key(path, label, password):
    return open_key(read_key(path), label, password)


def rewrap_key(path, label, old_password, new_password):
    check_password(new_password)
    with file_lock(path):
        blob = read_key(path)
        raw = bytearray(open_key(blob, label, old_password))
        try:
            new_blob = seal_key(raw, label, new_password)
            check = bytearray(open_key(new_blob, label, new_password))
            try:
                if not hmac.compare_digest(bytes(check), bytes(raw)):
                    raise VaultError("Password not changed") from None
            finally:
                wipe(check)
            safe_write(path, new_blob)
        finally:
            wipe(raw)


def recovery_check(label, raw):
    return hashlib.sha256(b"recovery|" + label.encode() + b"|" + bytes(raw)).digest()[
        :4
    ]


def export_recovery(path, label, password):
    raw = bytearray(unlock_key(path, label, password))
    try:
        payload = bytes(raw) + recovery_check(label, raw)
    finally:
        wipe(raw)
    text = base64.b32encode(payload).decode().rstrip("=")
    return "-".join(text[i : i + 5] for i in range(0, len(text), 5))


def key_from_recovery(path, label, code, new_password):
    text = "".join(code.split()).replace("-", "").upper()
    try:
        payload = base64.b32decode(text + "=" * (-len(text) % 8))
    except ValueError:
        raise VaultError("Invalid recovery code") from None
    if len(payload) != KEY_LEN + 4:
        raise VaultError("Invalid recovery code")
    raw, checksum = payload[:KEY_LEN], payload[KEY_LEN:]
    if not hmac.compare_digest(checksum, recovery_check(label, raw)):
        raise VaultError("Invalid recovery code")
    create_key(path, label, new_password, raw=raw)
