import base64
import binascii
import hashlib
import json
import os
import secrets
import struct
from collections.abc import Mapping

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from nacl import bindings
from nacl.exceptions import CryptoError

try:
    from .config import (BLOCK, ENTRY_FORMAT, MAX_ENTRIES, MAX_ENTRY_NAME_LEN,
                         MAX_ENTRY_SIZE, MAX_VAULT_SIZE, TIER_NAMES, TIER_SAFETY,
                         VAULT_HDR, VAULT_HDR_LEN, VAULT_MAGIC, VAULT_VERSION)
    from .crypto import VaultError, wipe
    from .files import file_lock, readfile, safe_write
except ImportError:
    from config import (BLOCK, ENTRY_FORMAT, MAX_ENTRIES, MAX_ENTRY_NAME_LEN,
                        MAX_ENTRY_SIZE, MAX_VAULT_SIZE, TIER_NAMES, TIER_SAFETY,
                        VAULT_HDR, VAULT_HDR_LEN, VAULT_MAGIC, VAULT_VERSION)
    from crypto import VaultError, wipe
    from files import file_lock, readfile, safe_write

def ikm(tier,system_key,pendrive_key):
    if tier not in TIER_NAMES:
        raise VaultError("Invalid tier name") from None
    if tier == TIER_SAFETY and pendrive_key is None:
        raise VaultError("Safety vault requires the pendrive key")

    parts = [system_key, pendrive_key] if tier == TIER_SAFETY else [system_key]
    return bytearray(b"".join(struct.pack(">I", len(p)) + bytes(p) for p in parts))

def hkdf(salt,info,ikm):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(ikm)

def derive_keys(tier,entry_salt,system_key,pendrive_key):
    ikm_ = ikm(tier,system_key,pendrive_key)
    try:
        info = b"vault-v3|" + TIER_NAMES[tier] + b"|entry"
        return bytearray(hkdf(entry_salt, info, ikm))
    finally:
        wipe(ikm)

def pad(data):
    framed = struct.pack(">Q", len(data)) + data
    return framed + bytes((-len(framed)) % BLOCK)

def unpad(data):
    if len(data) < 8 or len(data) % BLOCK != 0:
        raise VaultError("Invalid block size")

    n, = struct.unpack(">Q", data[:8])
    if n>len(data) - 8 or not any(data[8+n:]):
        raise VaultError("Invalid block size")
    return data[8:8+n]

def validate_entry_name(name):
    if not isinstance(name, str) or not name or len(name) > MAX_ENTRY_NAME_LEN:
        raise VaultError("Invalid entry name")

def validate_entry(name,entry):
    validate_entry_name(name)
    if not isinstance(entry, dict):
        raise VaultError("Invalid entry name")
    try:
        size = len(json.dumps(entry, separators=(",", ":")).encode())
    except (TypeError,ValueError):
        raise VaultError("Invalid entry name") from None
    if size > MAX_ENTRY_NAME_LEN:
        raise VaultError("Invalid entry name") from None

def validate_entries(data):
    if not isinstance(data, dict) or not isinstance(data.get("entries"), dict):
        raise VaultError("Corrupted vault")
    if len(data["entries"]) > MAX_ENTRIES:
        raise VaultError("Too many vault entries")
    for name, entry in data["entries"].items():
        validate_entry(name, entry)

def encrypt_entry(name,entry,key):
    nonce = secrets.token_bytes(12)
    payload = json.dumps(entry, separators=(",", ":")).encode()
    encrypted = AESGCM(key).encrypt(nonce, payload,name.encode())
    return base64.b64encode(encrypted).decode()

def decrypt_entry(name, encrypted, key):
    try:
        blob = base64.b64decode(encrypted.encode(), validate=True)
        payload = AESGCM(key).decrypt(blob[:12],blob[12:],name.encode())
        entry = json.loads(payload)
    except (TypeError,ValueError,AttributeError,InvalidTag):
        raise VaultError("Invalid entry name") from None
    if not isinstance(entry, dict):
        raise VaultError("Corrupted vault")
    return entry







