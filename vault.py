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

class Vault:
    def __init__(self,tier,system_key,pendrive_key,entry_salt = None,blobs=None,legacy_key = None,legacy_names = ()):
        self.tier = tier
        self.entry_salt = entry_salt or secrets.token_bytes(32)
        self._key = derive_keys(tier,self.entry_salt,system_key,pendrive_key)
        self._blobs = dict(blobs or {})
        self._legacy_key = legacy_key
        self._legacy = set(legacy_names)

    def names(self):
        return sorted(self._blobs)

    def __contains__(self,name):
        return name in self._blobs

    def __len__(self):
        return len(self._blobs)

    def get(self,name):
        try:
            blob = self._blobs[name]
        except KeyError:
            raise VaultError("Invalid vault name")

    def put(self,name,entry):
        validate_entry(name,entry)
        if name not in self._blobs and len(self._blobs) >= MAX_ENTRIES:
            raise VaultError("Too many vault entries")
        blob = encrypt_entry(name, entry, self._key)
        if decrypt_entry(name, entry, self._key) != entry:
            raise VaultError("Invalid entry name")

        self._blobs[name] = blob
        self._legacy.discard(name)

    def delete(self,name):
        if name not in self._blobs:
            raise VaultError("Invalid vault name")

        del self._blobs[name]
        self._legacy.discard(name)

    def materialize(self):
        return {"entries": {n: self.get(n) for n in self.names()}}

    def rekey(self,system_key,pendrive_key):
        fresh = Vault(self.tier,system_key,pendrive_key)
        try:
            for name in self.names():
                fresh.put(name,self.get(name))
        except BaseException:
            fresh.close()
            raise
        return fresh

    def upgrade_legacy(self):
        for name in list(self._legacy):
            entry = decrypt_entry(name, self._blobs[name], self._legacy_key)
            self._blobs[name] = encrypt_entry(name, entry, self._key)
            self._legacy.discard(name)
        if self._legacy_key is not None:
            wipe(self._legacy_key)
            self._legacy_key = None

    def seal(self,system_key,pendrive_key):
        self.upgrade_legacy()
        salt = secrets.token_bytes(32)
        nonce_a = secrets.token_bytes(12)
        nonce_b = secrets.token_bytes(24)
        header = struct.pack(VAULT_HDR, VAULT_MAGIC, VAULT_VERSION, self.tier,
                             salt, nonce_a, nonce_b)
        key_a, key_b = derive_keys(self.tier, salt, system_key, pendrive_key)
        document = {
            "format": ENTRY_FORMAT,
            "entry_salt": base64.b64encode(self.entry_salt).decode(),
            "entries": self._blobs,
        }
        plaintext = json.dumps(document, separators=(",", ":")).encode()
        inner = AESGCM(key_a).encrypt(nonce_a, pad(plaintext), header)
        outer = bindings.crypto_aead_xchacha20poly1305_ietf_encrypt(
            inner, header, nonce_b, key_b)
        return header + outer

    def close(self):
        wipe(self._key)
        if self._legacy_key is not None:
            wipe(self._legacy_key)
            self._legacy_key = None

        self._blobs.clear()
        self._legacy.clear()






