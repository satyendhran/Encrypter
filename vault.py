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



if __package__:
    from .config import (BLOCK, ENTRY_FORMAT, MAX_ENTRIES, MAX_ENTRY_NAME_LEN,
                         MAX_ENTRY_SIZE, MAX_VAULT_SIZE, TIER_NAMES, TIER_SAFETY,
                         VAULT_HDR, VAULT_HDR_LEN, VAULT_MAGIC, VAULT_VERSION)
    from .crypto import VaultError, wipe
    from .files import file_lock, readfile, safe_write
else:
    from config import (BLOCK, ENTRY_FORMAT, MAX_ENTRIES, MAX_ENTRY_NAME_LEN,
                        MAX_ENTRY_SIZE, MAX_VAULT_SIZE, TIER_NAMES, TIER_SAFETY,
                        VAULT_HDR, VAULT_HDR_LEN, VAULT_MAGIC, VAULT_VERSION)
    from crypto import VaultError, wipe
    from files import file_lock, readfile, safe_write

UNKNOWNVAL = object()
MAX_BLOB_LEN = (12 + MAX_ENTRY_SIZE + 16) * 4 // 3 + 8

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
        return bytearray(hkdf(entry_salt, info, ikm_))
    finally:
        wipe(ikm_)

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
    if size > MAX_ENTRY_SIZE:
        raise VaultError("Entry is too large") from None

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
        self._closed = False

    def names(self):
        return sorted(self._blobs)

    def __contains__(self,name):
        return name in self._blobs

    def __len__(self):
        return len(self._blobs)

    def get(self,name):
        if self._closed:
            raise VaultError("Vault is closed")
        try:
            blob = self._blobs[name]
        except KeyError:
            raise VaultError("Invalid vault name")
        key = self._legacy_key if name in self._legacy else self._key
        return decrypt_entry(name, blob, key)

    def put(self,name,entry):
        validate_entry(name,entry)
        if name not in self._blobs and len(self._blobs) >= MAX_ENTRIES:
            raise VaultError("Too many vault entries")
        blob = encrypt_entry(name, entry, self._key)
        if decrypt_entry(name, blob, self._key) != entry:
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
        try:
            inner = AESGCM(key_a).encrypt(nonce_a, pad(plaintext), header)
            outer = bindings.crypto_aead_xchacha20poly1305_ietf_encrypt(
                inner, header, nonce_b, key_b)
            return header + outer
        finally:
            wipe(key_a)
            wipe(key_b)

    def close(self):
        if self._closed:
            return
        wipe(self._key)
        if self._legacy_key is not None:
            wipe(self._legacy_key)
            self._legacy_key = None

        self._blobs.clear()
        self._legacy.clear()
        self._closed = True

def check_blob_map(entries):
    if not isinstance(entries, dict) or len(entries) > MAX_ENTRIES:
        raise VaultError("Too many entries")
    for name,blob in entries.items():
        validate_entry_name(name)
        if not isinstance(blob,str) or len(blob) > MAX_BLOB_LEN:
            raise VaultError("Too many blobs")

def open_blob(blob,tier,system_key,pendrive_key):
    if len(blob) > MAX_VAULT_SIZE:
        raise VaultError("Too many blobs")
    if len(blob) < VAULT_HDR_LEN + 32:
        raise VaultError("Too few blobs")

    header = blob[:VAULT_HDR_LEN]
    magic,version,file_tier,salt,nonce_a,nonce_b = struct.unpack(VAULT_HDR,header)
    if magic != VAULT_MAGIC or version != VAULT_VERSION:
        raise VaultError("Too many blobs")
    if file_tier != tier:
        raise VaultError("Wrong Version")
    key_a, key_b = derive_keys(tier, salt, system_key, pendrive_key)
    try:
        try:
            inner = bindings.crypto_aead_xchacha20poly1305_ietf_decrypt(
                blob[VAULT_HDR_LEN:],header, nonce_b, key_b
            )
            padded = AESGCM(key_a).decrypt(nonce_a, inner, header)
        except (CryptoError,InvalidTag):
            raise VaultError("Decrypt Failed") from None

        try:
            doc = json.loads(unpad(padded))
        except (TypeError, ValueError):
            raise VaultError("Corrupted Vault") from None

        if not isinstance(doc, dict) or not isinstance(doc.get("entries"), dict):
            raise VaultError("Corrupted Vault")

        fmt = doc.get("format")
        entries = doc["entries"]

        if fmt == 3:
            check_blob_map(entries)
            try:
                entry_salt = base64.b64decode(doc["entry_salt"], validate=True)
            except (KeyError, TypeError, ValueError, binascii.Error):
                raise VaultError("Corrupted vault") from None
            if len(entry_salt) != 32:
                raise VaultError("Corrupted vault")
            return Vault(tier, system_key, pendrive_key,
                         entry_salt=entry_salt, blobs=entries)
        if fmt == 2:
            check_blob_map(entries)
            return Vault(tier, system_key, pendrive_key, blobs=entries,
                         legacy_key=bytearray(key_a), legacy_names=entries)
        if fmt is None:
            validate_entries(doc)
            sealed = Vault(tier, system_key, pendrive_key)
            for name, entry in entries.items():
                sealed.put(name, entry)
            return sealed
        raise VaultError("Unsupported vault format")
    finally:
        wipe(key_a)
        wipe(key_b)

def encrypt_vault(data,tier,system_key,pendrive_key):
    validate_entries(data)
    vault = Vault(tier, system_key, pendrive_key)
    try:
        for name,entry in data["entries"].items():
            vault.put(name, entry)
        return vault.seal(system_key,pendrive_key)
    finally:
        vault.close()

def decrypt_vault(blob,tier,system_key,pendrive_key):
    vault = open_blob(blob,tier,system_key,pendrive_key)
    try:
        return vault.materialize()
    finally:
        vault.close()

def fingerprint(blob):
    return hashlib.sha256(blob).hexdigest()

def _read(path):
    try:
        return readfile(path,MAX_VAULT_SIZE)
    except ValueError:
        raise VaultError("Corrupted vault")

def delete(path):
    try:
        os.unlink(path)
    except OSError:
        pass

def read_vault(path,tier,system_key,pendrive_key):
    try:
        blob = _read(path)
    except FileNotFoundError:
        return Vault(tier,system_key,pendrive_key),None
    except VaultError:
        raise
    return open_blob(blob,tier,system_key,pendrive_key),fingerprint(blob)

def load_vault(path,tier,system_key,pendrive_key):
    vault,_ = read_vault(path,tier,system_key,pendrive_key)
    try:
        return vault.materialize()
    finally:
        vault.close()

def save_vault(path,data,tier,system_key,pendrive_key,keep_backup = True,expected = UNKNOWNVAL):
    temporary = None
    if isinstance(data, Mapping):
        validate_entries(data)
        temporary = Vault(tier, system_key, pendrive_key)
        for name, entry in data["entries"].items():
            temporary.put(name, entry)
        sealed = temporary
    else:
        sealed = data
    try:
        with file_lock(path):
            blob = sealed.seal(system_key, pendrive_key)
            check = open_blob(blob, tier, system_key, pendrive_key)
            try:
                if (check._blobs != sealed._blobs
                        or check.entry_salt != sealed.entry_salt):
                    raise VaultError("Verification failed; vault not saved")
            finally:
                check.close()

            current = _read(path) if os.path.exists(path) else None
            if expected is not UNKNOWNVAL:
                now = fingerprint(current) if current is not None else None
                if now != expected:
                    raise VaultError(
                        "Vault changed on disk since it was loaded; reload and retry")
            if keep_backup and current is not None:
                try:
                    open_blob(current, tier, system_key, pendrive_key).close()
                except VaultError:
                    pass
                else:
                    safe_write(path + ".bak", current)
            safe_write(path, blob)
            delete(path + ".journal")
            return fingerprint(blob)
    finally:
        if temporary is not None:
            temporary.close()


def reencrypt_vault(path, tier, old_system, old_pendrive, new_system, new_pendrive):
    with file_lock(path):
        if not os.path.exists(path):
            return False
        old, _ = read_vault(path, tier, old_system, old_pendrive)
        try:
            new = old.rekey(new_system, new_pendrive)
            try:
                save_vault(path, new, tier, new_system, new_pendrive, keep_backup=False)
            finally:
                new.close()
        finally:
            old.close()
        for suffix in (".bak", ".journal", ".corrupt"):
            delete(path + suffix)
        return True


def restore_backup(path, tier, system_key, pendrive_key):
    with file_lock(path):
        bak = path + ".bak"
        if not os.path.exists(bak):
            raise VaultError("No backup found")
        blob = _read(bak)
        open_blob(blob, tier, system_key, pendrive_key).close()
        if os.path.exists(path):
            safe_write(path + ".corrupt", _read(path))
        safe_write(path, blob)
        return fingerprint(blob)


