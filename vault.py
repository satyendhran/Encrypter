import base64
import copy
import binascii
import hashlib
import json
import os
import secrets
import struct
import time
from pathlib import Path
from collections.abc import Mapping

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from nacl import bindings
from nacl.exceptions import CryptoError

if __package__:
    from .config import (
        BLOCK,
        ENTRY_FORMAT,
        KEY_LEN,
        KEY_SALT_LEN,
        MAX_ENTRIES,
        MAX_ENTRY_NAME_LEN,
        MAX_ENTRY_SIZE,
        MAX_HISTORY,
        MAX_VAULT_SIZE,
        TIER_CONFIDENTIAL,
        TIER_NAMES,
        TIER_SAFETY,
        VAULT_HDR,
        VAULT_HDR_LEN,
        VAULT_MAGIC,
        VAULT_VERSION,
    )
    from .crypto import KDF_MEM, KDF_OPS, VaultError, check_password, wipe, wrap_key
    from .files import file_lock, readfile, safe_write
else:
    from config import (
        BLOCK,
        ENTRY_FORMAT,
        KEY_LEN,
        KEY_SALT_LEN,
        MAX_ENTRIES,
        MAX_ENTRY_NAME_LEN,
        MAX_ENTRY_SIZE,
        MAX_HISTORY,
        MAX_VAULT_SIZE,
        TIER_CONFIDENTIAL,
        TIER_NAMES,
        TIER_SAFETY,
        VAULT_HDR,
        VAULT_HDR_LEN,
        VAULT_MAGIC,
        VAULT_VERSION,
    )
    from crypto import KDF_MEM, KDF_OPS, VaultError, check_password, wipe, wrap_key
    from files import file_lock, readfile, safe_write

UNKNOWNVAL = object()
MAX_BLOB_LEN = (12 + MAX_ENTRY_SIZE + 16) * 4 // 3 + 8
ENTRY_KEYS = frozenset(
    {"user", "password", "modified", "history", "totp", "totp_config", "notes"}
)
HISTORY_KEYS = frozenset({"password", "changed"})
TOTP_CONFIG_KEYS = frozenset({"digits", "period", "algorithm", "account", "issuer"})
POLICY_KEYS = frozenset(
    {
        "secret",
        "digits",
        "period",
        "algorithm",
        "last_step",
        "failed_attempts",
        "locked_until",
    }
)


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def pw_bytes(password):
    if password is None:
        return None
    if isinstance(password, str):
        if not password:
            raise VaultError("Password must not be empty")
        return bytearray(password.encode("utf-8"))
    if isinstance(password, (bytes, bytearray)):
        if not password:
            raise VaultError("Password must not be empty")
        return bytearray(password)
    raise VaultError("Password must be text")


def check_tier_pw(tier, password):
    if tier not in (TIER_SAFETY, TIER_CONFIDENTIAL):
        return
    name = "Confidential" if tier == TIER_CONFIDENTIAL else "Safety"
    if password is None:
        raise VaultError(f"{name} vault requires a password")
    if isinstance(password, (bytes, bytearray)):
        if not password:
            raise VaultError(f"{name} vault requires a password")
        try:
            text = bytes(password).decode("utf-8")
        except UnicodeDecodeError:
            raise VaultError("Password must be text") from None
    elif isinstance(password, str):
        text = password
    else:
        raise VaultError("Password must be text")
    if tier == TIER_CONFIDENTIAL:
        check_password(text)
    elif not text:
        raise VaultError(f"{name} vault requires a password")


def ikm(tier, system_key, pendrive_key, secret=None):
    if tier not in TIER_NAMES:
        raise VaultError("Invalid tier name") from None
    if tier == TIER_SAFETY and pendrive_key is None:
        raise VaultError("Safety vault requires the pendrive key")
    if tier == TIER_CONFIDENTIAL and pendrive_key is None:
        raise VaultError("Confidential vault requires the pendrive key")
    if not isinstance(system_key, (bytes, bytearray)) or len(system_key) != KEY_LEN:
        raise VaultError("Invalid system key")
    if pendrive_key is not None and (
        not isinstance(pendrive_key, (bytes, bytearray)) or len(pendrive_key) != KEY_LEN
    ):
        raise VaultError("Invalid pendrive key")

    parts = (
        [system_key, pendrive_key]
        if tier in (TIER_SAFETY, TIER_CONFIDENTIAL)
        else [system_key]
    )
    if secret is not None:
        parts.append(secret)
    return bytearray(b"".join(struct.pack(">I", len(p)) + bytes(p) for p in parts))


def hkdf(salt, info, ikm):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(ikm)


def derive_entry_key(tier, entry_salt, system_key, pendrive_key, password=None):
    check_tier_pw(tier, password)
    pw = pw_bytes(password)
    try:
        ikm_ = ikm(tier, system_key, pendrive_key, pw)
        try:
            info = b"vault-v3|" + TIER_NAMES[tier] + b"|entry"
            return bytearray(hkdf(entry_salt, info, ikm_))
        finally:
            wipe(ikm_)
    finally:
        if pw is not None:
            wipe(pw)


def derive_keys(tier, salt, system_key, pendrive_key, password=None):
    check_tier_pw(tier, password)
    pw = pw_bytes(password)
    pw_key = None
    try:
        if pw is not None:
            pw_key = bytearray(
                wrap_key(bytes(pw), salt[:KEY_SALT_LEN], KDF_OPS, KDF_MEM)
            )
        ikm_ = ikm(tier, system_key, pendrive_key, pw_key)
        try:
            prefix = b"vault-v3|" + TIER_NAMES[tier]
            return (
                bytearray(hkdf(salt, prefix + b"|aes", ikm_)),
                bytearray(hkdf(salt, prefix + b"|xchacha", ikm_)),
            )
        finally:
            wipe(ikm_)
    finally:
        if pw is not None:
            wipe(pw)
        if pw_key is not None:
            wipe(pw_key)


def pad(data, block=BLOCK):
    framed = struct.pack(">Q", len(data)) + data
    return framed + bytes((-len(framed)) % block)


def unpad(data):
    if len(data) < 8 or len(data) % BLOCK != 0:
        raise VaultError("Invalid block size")

    (n,) = struct.unpack(">Q", data[:8])
    if n > len(data) - 8 or any(data[8 + n :]):
        raise VaultError("Invalid block size")
    return data[8 : 8 + n]


def validate_entry_name(name):
    if not isinstance(name, str) or not name or len(name) > MAX_ENTRY_NAME_LEN:
        raise VaultError("Invalid entry name")


def validate_entry(name, entry):
    validate_entry_name(name)
    if not isinstance(entry, dict):
        raise VaultError("Invalid entry name")
    if name == "__safety_totp__":
        if set(entry) - POLICY_KEYS or not {
            "secret",
            "digits",
            "period",
            "algorithm",
        } <= set(entry):
            raise VaultError("Invalid Safety TOTP policy")
        if not isinstance(entry["secret"], str) or not entry["secret"]:
            raise VaultError("Invalid Safety TOTP policy")
        if not _is_int(entry["digits"]) or entry["digits"] not in (6, 8):
            raise VaultError("Invalid Safety TOTP policy")
        if not _is_int(entry["period"]) or entry["period"] <= 0:
            raise VaultError("Invalid Safety TOTP policy")
        if not isinstance(entry["algorithm"], str) or entry[
            "algorithm"
        ].upper() not in {"SHA1", "SHA256", "SHA512"}:
            raise VaultError("Invalid Safety TOTP policy")
        if entry.get("last_step") is not None and not _is_int(entry["last_step"]):
            raise VaultError("Invalid Safety TOTP policy")
        for key in ("failed_attempts", "locked_until"):
            if key in entry and (not _is_int(entry[key]) or entry[key] < 0):
                raise VaultError("Invalid Safety TOTP policy")
    else:
        if set(entry) - ENTRY_KEYS:
            raise VaultError("Invalid entry schema")
        for key in ("user", "password", "notes"):
            if key in entry and not isinstance(entry[key], str):
                raise VaultError("Invalid entry schema")
        if "totp" in entry and (
            not isinstance(entry["totp"], str) or not entry["totp"]
        ):
            raise VaultError("Invalid entry schema")
        if "totp_config" in entry:
            config = entry["totp_config"]
            if "totp" not in entry or not isinstance(config, dict):
                raise VaultError("Invalid entry schema")
            if set(config) - TOTP_CONFIG_KEYS:
                raise VaultError("Invalid entry schema")
            if not _is_int(config.get("digits")) or config["digits"] not in (6, 8):
                raise VaultError("Invalid entry schema")
            if not _is_int(config.get("period")) or config["period"] <= 0:
                raise VaultError("Invalid entry schema")
            if not isinstance(config.get("algorithm"), str) or config[
                "algorithm"
            ].upper() not in {"SHA1", "SHA256", "SHA512"}:
                raise VaultError("Invalid entry schema")
            for key in ("account", "issuer"):
                if key in config and (
                    not isinstance(config[key], str) or not config[key]
                ):
                    raise VaultError("Invalid entry schema")
        if "modified" in entry and (
            not _is_int(entry["modified"]) or entry["modified"] < 0
        ):
            raise VaultError("Invalid entry schema")
        if "history" in entry:
            history = entry["history"]
            if not isinstance(history, list) or len(history) > MAX_HISTORY:
                raise VaultError("Invalid entry schema")
            for item in history:
                if not isinstance(item, dict) or set(item) - HISTORY_KEYS:
                    raise VaultError("Invalid entry schema")
                if not isinstance(item.get("password"), str):
                    raise VaultError("Invalid entry schema")
                if item.get("changed") is not None and (
                    not _is_int(item["changed"]) or item["changed"] < 0
                ):
                    raise VaultError("Invalid entry schema")
    try:
        size = len(json.dumps(entry, separators=(",", ":")).encode())
    except (TypeError, ValueError):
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


def encrypt_entry(name, entry, key):
    nonce = secrets.token_bytes(12)
    payload = json.dumps(entry, separators=(",", ":")).encode()
    encrypted = AESGCM(key).encrypt(nonce, payload, name.encode())
    return base64.b64encode(nonce + encrypted).decode()


def decrypt_entry(name, encrypted, key):
    try:
        blob = base64.b64decode(encrypted.encode(), validate=True)
        payload = AESGCM(key).decrypt(blob[:12], blob[12:], name.encode())
        entry = json.loads(payload)
    except (TypeError, ValueError, AttributeError, InvalidTag):
        raise VaultError("Invalid entry name") from None
    validate_entry(name, entry)
    return entry


class Vault:
    def __init__(
        self,
        tier,
        system_key,
        pendrive_key,
        entry_salt=None,
        blobs=None,
        legacy_key=None,
        legacy_names=(),
        password=None,
        totp_hash=None,
    ):
        self.tier = tier
        self.entry_salt = entry_salt or secrets.token_bytes(32)
        self._key = derive_entry_key(
            tier, self.entry_salt, system_key, pendrive_key, password=password
        )
        self._blobs = dict(blobs or {})
        self._legacy_key = legacy_key
        self._legacy = set(legacy_names)
        self.totp_hash = totp_hash
        self._closed = False

    def names(self):
        return sorted(self._blobs)

    def __contains__(self, name):
        return name in self._blobs

    def __len__(self):
        return len(self._blobs)

    def get(self, name):
        if self._closed:
            raise VaultError("Vault is closed")
        try:
            blob = self._blobs[name]
        except KeyError:
            raise VaultError("Invalid vault name")
        key = self._legacy_key if name in self._legacy else self._key
        return decrypt_entry(name, blob, key)

    def put(self, name, entry):
        if self._closed:
            raise VaultError("Vault is closed")
        validate_entry(name, entry)
        if name not in self._blobs and len(self._blobs) >= MAX_ENTRIES:
            raise VaultError("Too many vault entries")
        blob = encrypt_entry(name, entry, self._key)
        if decrypt_entry(name, blob, self._key) != entry:
            raise VaultError("Invalid entry name")

        self._blobs[name] = blob
        self._legacy.discard(name)

    def delete(self, name):
        if name not in self._blobs:
            raise VaultError("Invalid vault name")

        del self._blobs[name]
        self._legacy.discard(name)

    def materialize(self):
        return {"entries": {n: self.get(n) for n in self.names()}}

    def rekey(self, system_key, pendrive_key, password=None):
        fresh = Vault(
            self.tier,
            system_key,
            pendrive_key,
            password=password,
            totp_hash=self.totp_hash,
        )
        try:
            for name in self.names():
                fresh.put(name, self.get(name))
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

    def seal(self, system_key, pendrive_key, password=None):
        self.upgrade_legacy()
        salt = secrets.token_bytes(32)
        nonce_a = secrets.token_bytes(12)
        nonce_b = secrets.token_bytes(24)
        header = struct.pack(
            VAULT_HDR, VAULT_MAGIC, VAULT_VERSION, self.tier, salt, nonce_a, nonce_b
        )
        key_a, key_b = derive_keys(
            self.tier, salt, system_key, pendrive_key, password=password
        )
        document = {
            "format": ENTRY_FORMAT,
            "entry_salt": base64.b64encode(self.entry_salt).decode(),
            "entries": self._blobs,
        }
        if self.totp_hash is not None:
            document["totp_hash"] = self.totp_hash
        plaintext = json.dumps(document, separators=(",", ":")).encode()
        block = BLOCK * 4 if self.tier == TIER_CONFIDENTIAL else BLOCK
        try:
            inner = AESGCM(key_a).encrypt(nonce_a, pad(plaintext, block=block), header)
            outer = bindings.crypto_aead_xchacha20poly1305_ietf_encrypt(
                inner, header, nonce_b, bytes(key_b)
            )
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
    for name, blob in entries.items():
        validate_entry_name(name)
        if not isinstance(blob, str) or len(blob) > MAX_BLOB_LEN:
            raise VaultError("Too many blobs")


def open_blob(blob, tier, system_key, pendrive_key, password=None):
    if len(blob) > MAX_VAULT_SIZE:
        raise VaultError("Too many blobs")
    if len(blob) < VAULT_HDR_LEN + 32:
        raise VaultError("Too few blobs")

    header = blob[:VAULT_HDR_LEN]
    magic, version, file_tier, salt, nonce_a, nonce_b = struct.unpack(VAULT_HDR, header)
    if magic != VAULT_MAGIC or version != VAULT_VERSION:
        raise VaultError("Too many blobs")
    if file_tier != tier:
        raise VaultError("Wrong Version")
    key_a, key_b = derive_keys(tier, salt, system_key, pendrive_key, password=password)
    try:
        try:
            inner = bindings.crypto_aead_xchacha20poly1305_ietf_decrypt(
                blob[VAULT_HDR_LEN:], header, nonce_b, bytes(key_b)
            )
            padded = AESGCM(key_a).decrypt(nonce_a, inner, header)
        except (CryptoError, InvalidTag):
            raise VaultError("Decrypt Failed") from None

        try:
            doc = json.loads(unpad(padded))
        except (TypeError, ValueError):
            raise VaultError("Corrupted Vault") from None

        if not isinstance(doc, dict) or not isinstance(doc.get("entries"), dict):
            raise VaultError("Corrupted Vault")

        fmt = doc.get("format")
        entries = doc["entries"]
        totp_hash = doc.get("totp_hash")
        if totp_hash is not None and not isinstance(totp_hash, str):
            raise VaultError("Corrupted vault")

        if fmt == 3:
            check_blob_map(entries)
            try:
                entry_salt = base64.b64decode(doc["entry_salt"], validate=True)
            except (KeyError, TypeError, ValueError, binascii.Error):
                raise VaultError("Corrupted vault") from None
            if len(entry_salt) != 32:
                raise VaultError("Corrupted vault")
            return Vault(
                tier,
                system_key,
                pendrive_key,
                entry_salt=entry_salt,
                blobs=entries,
                password=password,
                totp_hash=totp_hash,
            )
        if fmt == 2:
            check_blob_map(entries)
            return Vault(
                tier,
                system_key,
                pendrive_key,
                blobs=entries,
                legacy_key=bytearray(key_a),
                legacy_names=entries,
                password=password,
                totp_hash=totp_hash,
            )
        if fmt is None:
            validate_entries(doc)
            sealed = Vault(
                tier, system_key, pendrive_key, password=password, totp_hash=totp_hash
            )
            for name, entry in entries.items():
                sealed.put(name, entry)
            return sealed
        raise VaultError("Unsupported vault format")
    finally:
        wipe(key_a)
        wipe(key_b)


def encrypt_vault(data, tier, system_key, pendrive_key, password=None):
    validate_entries(data)
    vault = Vault(tier, system_key, pendrive_key, password=password)
    try:
        for name, entry in data["entries"].items():
            vault.put(name, entry)
        return vault.seal(system_key, pendrive_key, password=password)
    finally:
        vault.close()


def decrypt_vault(blob, tier, system_key, pendrive_key, password=None):
    vault = open_blob(blob, tier, system_key, pendrive_key, password=password)
    try:
        return vault.materialize()
    finally:
        vault.close()


def fingerprint(blob):
    return hashlib.sha256(blob).hexdigest()


def _read(path):
    try:
        return readfile(path, MAX_VAULT_SIZE)
    except ValueError:
        raise VaultError("Corrupted vault")


def delete(path):
    try:
        os.unlink(path)
    except OSError:
        pass


def read_vault(path, tier, system_key, pendrive_key, password=None):
    try:
        blob = _read(path)
    except FileNotFoundError:
        return Vault(tier, system_key, pendrive_key, password=password), None
    except VaultError:
        raise
    return open_blob(
        blob, tier, system_key, pendrive_key, password=password
    ), fingerprint(blob)


def load_vault(path, tier, system_key, pendrive_key, password=None):
    vault, _ = read_vault(path, tier, system_key, pendrive_key, password=password)
    try:
        return vault.materialize()
    finally:
        vault.close()


def save_vault(
    path,
    data,
    tier,
    system_key,
    pendrive_key,
    keep_backup=True,
    expected=UNKNOWNVAL,
    password=None,
):
    temporary = None
    if isinstance(data, Mapping):
        validate_entries(data)
        temporary = Vault(tier, system_key, pendrive_key, password=password)
        for name, entry in data["entries"].items():
            temporary.put(name, entry)
        sealed = temporary
    else:
        sealed = data
    try:
        with file_lock(path):
            blob = sealed.seal(system_key, pendrive_key, password=password)
            check = open_blob(blob, tier, system_key, pendrive_key, password=password)
            try:
                if (
                    check._blobs != sealed._blobs
                    or check.entry_salt != sealed.entry_salt
                ):
                    raise VaultError("Verification failed; vault not saved")
            finally:
                check.close()

            current = _read(path) if os.path.exists(path) else None
            if expected is not UNKNOWNVAL:
                now = fingerprint(current) if current is not None else None
                if now != expected:
                    raise VaultError(
                        "Vault changed on disk since it was loaded; reload and retry"
                    )
            if keep_backup and current is not None:
                try:
                    open_blob(
                        current, tier, system_key, pendrive_key, password=password
                    ).close()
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


def build_rekeyed_blob(
    path,
    tier,
    old_system,
    old_pendrive,
    new_system,
    new_pendrive,
    old_password=None,
    new_password=None,
):
    if not os.path.exists(path):
        return None
    old, _ = read_vault(path, tier, old_system, old_pendrive, password=old_password)
    try:
        new = old.rekey(new_system, new_pendrive, password=new_password)
        try:
            blob = new.seal(new_system, new_pendrive, password=new_password)
            check = open_blob(
                blob, tier, new_system, new_pendrive, password=new_password
            )
            try:
                if check._blobs != new._blobs or check.entry_salt != new.entry_salt:
                    raise VaultError("Verification failed; vault not saved")
            finally:
                check.close()
            return blob
        finally:
            new.close()
    finally:
        old.close()


def reencrypt_vault(
    path,
    tier,
    old_system,
    old_pendrive,
    new_system,
    new_pendrive,
    old_password=None,
    new_password=None,
):
    with file_lock(path):
        blob = build_rekeyed_blob(
            path,
            tier,
            old_system,
            old_pendrive,
            new_system,
            new_pendrive,
            old_password=old_password,
            new_password=new_password,
        )
        if blob is None:
            return False
        safe_write(path, blob)
        for suffix in (".bak", ".journal", ".corrupt"):
            delete(path + suffix)
        return True


def restore_backup(path, tier, system_key, pendrive_key, password=None):
    with file_lock(path):
        bak = path + ".bak"
        if not os.path.exists(bak):
            raise VaultError("No backup found")
        blob = _read(bak)
        open_blob(blob, tier, system_key, pendrive_key, password=password).close()
        if os.path.exists(path):
            safe_write(path + ".corrupt", _read(path))
        safe_write(path, blob)
        return fingerprint(blob)


if __package__:
    from .config import V2_MAGIC, V2_VERSION
    from .crypto import (AuthenticationError, FactorUnavailable, FormatError, MAX_ITEMS, MAX_RECORD, MAX_SIZE, SUITE, canonical, decode, derive_password, digest, equal, factor_keys, fields, identifier, new_kdf, pair, parse, password_check, recovery_secret, seal, unseal, validate_kdf, DeviceProvider, external_present)
else:
    from config import V2_MAGIC, V2_VERSION
    from crypto import (AuthenticationError, FactorUnavailable, FormatError, MAX_ITEMS, MAX_RECORD, MAX_SIZE, SUITE, canonical, decode, derive_password, digest, equal, factor_keys, fields, identifier, new_kdf, pair, parse, password_check, recovery_secret, seal, unseal, validate_kdf, DeviceProvider, external_present)
if __package__:
    from .files import read, remove, write
else:
    from files import read, remove, write

TIERS = {"normal": 300, "safety": 120, "confidential": 60}
MODES = {"none": (), "pendrive": ("pendrive",), "fido2": ("fido2",),
         "either": ("pendrive", "fido2"), "both": ("fido2", "pendrive")}
MAGIC = V2_MAGIC
MAX_SLOTS = 32


def _combination(tier, mode, descriptors):
    if not isinstance(tier, str) or not isinstance(mode, str) or tier not in TIERS or mode not in MODES:
        raise FormatError("Invalid vault policy")
    if tier != "normal" and mode == "none":
        raise VaultError("An external key is required")
    kinds = tuple(sorted(item["kind"] for item in descriptors))
    if mode == "either":
        valid = kinds in (("pendrive",), ("fido2",))
    else:
        valid = kinds == tuple(sorted(MODES[mode]))
    if not valid or len({item["id"] for item in descriptors}) != len(descriptors):
        raise AuthenticationError("Required external keys are missing")


def _descriptor_list(factors):
    return [factor.descriptor for factor in sorted(factors, key=lambda x: x.descriptor["kind"])]


def _external_parts(factors, descriptors):
    by_id = {factor.descriptor["id"]: factor for factor in factors}
    if len(by_id) != len(factors):
        raise AuthenticationError("Duplicate external key")
    result = []
    for descriptor in descriptors:
        factor = by_id.get(descriptor["id"])
        if factor is None or factor.descriptor != descriptor:
            raise AuthenticationError("Required external key missing")
        result.append(factor.secret)
    return result


def _base(header):
    return {key: header[key] for key in ("magic", "version", "suite", "id", "tier", "mode")}


def _slot_context(header, slot):
    return canonical({"vault": _base(header), "slot": {
        key: value for key, value in slot.items() if key != "wrapped"
    }})


def _slot_parts(header, slot, credential, device, factors):
    external = _external_parts(factors, slot["factors"])
    if slot["purpose"] == "daily":
        if device is None:
            raise AuthenticationError("Computer key required")
        secret = derive_password(credential, slot["kdf"])
        return [secret, device] + external
    expected = 2 if header["tier"] == "confidential" else 1
    if not isinstance(credential, (list, tuple)) or len(credential) != expected:
        raise AuthenticationError("Recovery materials required")
    recovery = [decode(code, 32) for code in credential]
    if len(set(recovery)) != len(recovery):
        raise AuthenticationError("Separate recovery materials required")
    return recovery + external


def _make_slot(header, purpose, factors, credential, device, roots, params=None):
    descriptors = _descriptor_list(factors)
    _combination(header["tier"], header["mode"], descriptors)
    slot = {"id": identifier(), "purpose": purpose, "factors": descriptors,
            "kdf": (params or new_kdf()) if purpose == "daily" else None}
    context = _slot_context(header, slot)
    keys = factor_keys(_slot_parts(header, slot, credential, device, factors), context)
    slot["wrapped"] = seal(b"".join(roots), keys, context)
    return slot


def _verify_slots(header, slots):
    if not isinstance(slots, list) or not 2 <= len(slots) <= MAX_SLOTS:
        raise FormatError("Invalid unlock slots")
    seen, daily, recovery = set(), set(), set()
    for slot in slots:
        fields(slot, ("id", "purpose", "factors", "kdf", "wrapped"))
        if not isinstance(slot["id"], str) or len(slot["id"]) != 32 or slot["id"] in seen:
            raise FormatError("Invalid slot ID")
        seen.add(slot["id"])
        if slot["purpose"] not in ("daily", "recovery"):
            raise FormatError("Invalid slot purpose")
        if not isinstance(slot["factors"], list) or len(slot["factors"]) > 2:
            raise FormatError("Invalid factor descriptors")
        for desc in slot["factors"]:
            if not isinstance(desc, dict) or desc.get("kind") not in ("pendrive", "fido2"):
                raise FormatError("Invalid factor")
            fields(desc, ("kind", "id") if desc["kind"] == "pendrive"
                   else ("kind", "id", "credential", "salt"))
            if not isinstance(desc["id"], str) or len(desc["id"]) != 32:
                raise FormatError("Invalid factor ID")
        _combination(header["tier"], header["mode"], slot["factors"])
        decode(slot["wrapped"], maximum=144)
        if slot["purpose"] == "daily":
            validate_kdf(slot["kdf"])
            daily.update(d["id"] for d in slot["factors"])
        else:
            if slot["kdf"] is not None:
                raise FormatError("Unexpected recovery KDF")
            recovery.update(d["id"] for d in slot["factors"])
    if {slot["purpose"] for slot in slots} != {"daily", "recovery"}:
        raise FormatError("Both daily and recovery access required")
    if daily & recovery:
        raise VaultError("Enroll independent spare external keys")
    if header["mode"] == "either":
        kinds = {d["kind"] for s in slots if s["purpose"] == "daily" for d in s["factors"]}
        if kinds != {"pendrive", "fido2"}:
            raise VaultError("Both daily alternatives must be enrolled")


def _header(doc):
    fields(doc, ("header", "slots", "records", "manifest"))
    head = doc["header"]
    fields(head, ("magic", "version", "suite", "id", "tier", "mode", "generation", "previous"))
    if head["magic"] != MAGIC or head["version"] != V2_VERSION or head["suite"] != SUITE:
        raise FormatError("Unsupported vault format")
    if not isinstance(head["id"], str) or len(head["id"]) != 32:
        raise FormatError("Invalid vault ID")
    try:
        bytes.fromhex(head["id"])
    except ValueError:
        raise FormatError("Invalid vault ID") from None
    if type(head["generation"]) is not int or head["generation"] < 1:
        raise FormatError("Invalid generation")
    if not isinstance(head["previous"], str) or len(head["previous"]) not in (0, 64):
        raise FormatError("Invalid previous digest")
    if (not isinstance(head["tier"], str) or not isinstance(head["mode"], str)
            or head["tier"] not in TIERS or head["mode"] not in MODES):
        raise FormatError("Invalid tier")
    _verify_slots(head, doc["slots"])
    if not isinstance(doc["records"], dict) or len(doc["records"]) > MAX_ITEMS:
        raise FormatError("Invalid records")
    if any(not isinstance(k, str) or len(k) != 32 or not isinstance(v, str) or not v.isascii()
           for k, v in doc["records"].items()):
        raise FormatError("Invalid record")
    return head


def _manifest_context(doc):
    return canonical({"header": doc["header"], "slots": doc["slots"],
                      "records": {name: digest(value.encode("ascii"))
                                  for name, value in doc["records"].items()}})


def _record_context(header, item_id):
    return canonical({"vault": _base(header), "record": item_id})


def _validate_item(item):
    if not isinstance(item, dict) or not isinstance(item.get("title"), str):
        raise FormatError("Item needs a title")
    if not item["title"].strip() or len(item["title"]) > 256:
        raise FormatError("Invalid item title")
    if not isinstance(item.get("type", "login"), str):
        raise FormatError("Invalid item type")
    if len(canonical(item)) > MAX_RECORD:
        raise FormatError("Item too large")
    return item


def _manifest(doc, roots):
    value = parse(unseal(doc["manifest"], roots, _manifest_context(doc)))
    fields(value, ("index",))
    index = value["index"]
    if not isinstance(index, dict) or set(index) != set(doc["records"]):
        raise FormatError("Invalid encrypted index")
    for metadata in index.values():
        fields(metadata, ("title", "type"))
        if not all(isinstance(v, str) for v in metadata.values()):
            raise FormatError("Invalid encrypted index")
    return index


def _finish(doc, index, roots):
    doc["manifest"] = seal(canonical({"index": index}), roots, _manifest_context(doc))
    _header(doc)
    _manifest(doc, roots)
    data = canonical(doc)
    if len(data) > MAX_SIZE:
        raise FormatError("Vault is too large")
    return data


def _unlock(doc, password, factors, device, purpose):
    head = _header(doc)
    relevant = [slot for slot in doc["slots"] if slot["purpose"] == purpose]
    for slot in relevant:
        try:
            context = _slot_context(head, slot)
            keys = factor_keys(_slot_parts(head, slot, password, device, factors), context)
            raw = unseal(slot["wrapped"], keys, context, 64)
            if len(raw) != 64:
                raise FormatError("Invalid root keys")
            roots = (raw[:32], raw[32:])
            index = _manifest(doc, roots)
            return roots, index
        except AuthenticationError:
            continue
    raise AuthenticationError("Wrong credentials or missing required factors")


def _interactive_unlock(doc, password, factors, device, path):
    head = _header(doc)
    vault_id = head["id"]
    with file_lock(str(path)):
        state = parse(device.get_attempts(vault_id), 4096)
        fields(state, ("failures", "until"))
        failures, until = state["failures"], state["until"]
        if (type(failures) is not int or not 0 <= failures <= 1000000
                or type(until) is not int or until < 0):
            raise FormatError("Invalid authentication state")
        now = int(time.time())
        if until > now:
            raise AuthenticationError(f"Try again in {min(until - now, 960)} seconds")
        try:
            result = _unlock(doc, password, factors, device.open(vault_id, head["tier"]), "daily")
        except AuthenticationError:
            failures = min(failures + 1, 1000000)
            until = now + 30 * (2 ** min(failures - 3, 5)) if failures >= 3 else 0
            device.set_attempts(vault_id, canonical({"failures": failures, "until": until}))
            raise
        if failures or until:
            device.set_attempts(vault_id, canonical({"failures": 0, "until": 0}))
        return result


def inspect(path):
    path = Path(path)
    source = path if path.exists() else path.with_name(path.name + ".pending")
    doc = parse(read(source))
    head = _header(doc)
    return copy.deepcopy({"tier": head["tier"], "mode": head["mode"], "slots": [
        {"purpose": slot["purpose"], "factors": slot["factors"]} for slot in doc["slots"]
    ]})


def _anchor(device, vault_id):
    value = parse(device.get_anchor(vault_id), 4096)
    fields(value, ("current", "pending"))
    if any(not isinstance(v, str) or len(v) not in (0, 64) for v in value.values()):
        raise FormatError("Invalid generation anchor")
    return value


def _load(path, device):
    path = Path(path)
    pending_path = path.with_name(path.name + ".pending")
    with file_lock(str(path)):
        data = read(path) if path.exists() else read(pending_path)
        head = _header(parse(data))
        anchor = _anchor(device, head["id"])
        current = digest(data)
        if anchor["pending"]:
            if current != anchor["pending"] or not path.exists():
                if current != anchor["current"] and path.exists():
                    raise VaultError("Vault rollback or unexpected generation")
                candidate = read(pending_path)
                if digest(candidate) != anchor["pending"]:
                    raise VaultError("Interrupted commit needs recovery")
                write(path, candidate)
                data = candidate
            device.set_anchor(head["id"], canonical({"current": digest(data), "pending": ""}))
            remove(pending_path)
        elif current != anchor["current"]:
            raise VaultError("Vault generation changed or rollback detected")
        return data


def _commit(path, device, vault_id, data, expected=""):
    path = Path(path)
    pending = path.with_name(path.name + ".pending")
    with file_lock(str(path)):
        if expected:
            previous = read(path)
            if digest(previous) != expected or _anchor(device, vault_id) != {
                "current": expected, "pending": ""
            }:
                raise VaultError("Vault changed, reopen before saving")
            write(path.with_name(path.name + ".previous"), previous)
        elif path.exists() or pending.exists():
            raise VaultError("Vault already exists or enrollment is pending")
        write(pending, data)
        device.set_anchor(vault_id, canonical({"current": expected, "pending": digest(data)}))
        write(path, data, replace=bool(expected))
        device.set_anchor(vault_id, canonical({"current": digest(data), "pending": ""}))
        remove(pending)


def create(path, tier, mode, password, daily, spares, recovery, device=None, kdf=None, items=None):
    password_check(password)
    path = Path(path)
    if path.exists() or path.with_name(path.name + ".pending").exists():
        raise VaultError("Vault already exists")
    if not daily or not spares:
        raise VaultError("Daily and recovery enrollment required")
    for group in (*daily, *spares):
        _combination(tier, mode, _descriptor_list(group))
    device = device or DeviceProvider()
    head = {"magic": MAGIC, "version": V2_VERSION, "suite": SUITE, "id": identifier(),
            "tier": tier, "mode": mode, "generation": 1, "previous": ""}
    computer = device.create(head["id"], tier)
    roots = pair()
    doc = {"header": head, "slots": [], "records": {}, "manifest": ""}
    for group in daily:
        doc["slots"].append(_make_slot(head, "daily", group, password, computer, roots, kdf))
    for group in spares:
        doc["slots"].append(_make_slot(head, "recovery", group, recovery, None, roots))
    _verify_slots(head, doc["slots"])
    index = {}
    if items:
        if len(items) > MAX_ITEMS:
            raise FormatError("Too many items")
        for item in items:
            item = _validate_item(item)
            item_id = identifier()
            doc["records"][item_id] = seal(canonical(item), roots, _record_context(head, item_id))
            index[item_id] = {"title": item["title"], "type": item.get("type", "login")}
    data = _finish(doc, index, roots)
    for group in daily:
        _unlock(doc, password, group, computer, "daily")
    for group in spares:
        _unlock(doc, recovery, group, None, "recovery")
    _commit(path, device, head["id"], data)
    return Session(path, device, doc, roots, index, digest(data))


def open_vault(path, password, factors=(), device=None):
    device = device or DeviceProvider()
    data = _load(path, device)
    doc = parse(data)
    roots, index = _interactive_unlock(doc, password, factors, device, path)
    return Session(path, device, doc, roots, index, digest(data), factors)


def new_recovery(tier):
    if tier not in TIERS:
        raise VaultError("Unknown tier")
    return [recovery_secret() for _ in range(2 if tier == "confidential" else 1)]


def recover(source, destination, recovery, old_factors, password, daily, spares,
            new_recovery_codes, device=None, kdf=None):
    doc = parse(read(source))
    head = _header(doc)
    roots, index = _unlock(doc, recovery, old_factors, None, "recovery")
    items = [_validate_item(parse(unseal(doc["records"][item_id], roots,
             _record_context(head, item_id), MAX_RECORD))) for item_id in index]
    return create(destination, head["tier"], head["mode"], password, daily, spares,
                  new_recovery_codes, device, kdf, items)


class Session:
    def __init__(self, path, device, doc, roots, index, fingerprint, factors=()):
        self.path, self._device = Path(path), device
        self._doc, self._index, self._fingerprint = doc, index, fingerprint
        self._roots = tuple(bytearray(key) for key in roots)
        self._last = time.monotonic()
        self._closed = False
        self._external = tuple((factor.descriptor["kind"], factor.source) for factor in factors
                               if factor.source is not None)
        self._presence_checked = 0.0

    @property
    def tier(self):
        return self._doc["header"]["tier"]

    def _require(self):
        if self.expired():
            self.close()
            raise AuthenticationError("Vault is locked")
        self._last = time.monotonic()

    def expired(self):
        now = time.monotonic()
        if self._closed or now - self._last >= TIERS[self.tier]:
            return True
        if self._external and now - self._presence_checked >= 0.5:
            self._presence_checked = now
            if not all(external_present(kind, source) for kind, source in self._external):
                self.close()
                return True
        return False

    def _keys(self):
        return tuple(bytes(key) for key in self._roots)

    def _fresh(self, password, factors):
        self._require()
        roots, _ = _interactive_unlock(self._doc, password, factors, self._device, self.path)
        if not equal(b"".join(roots), b"".join(self._keys())):
            raise AuthenticationError("Fresh authentication failed")

    def list(self, query=""):
        self._require()
        return {key: dict(value) for key, value in self._index.items()
                if query.casefold() in value["title"].casefold()}

    def _item(self, item_id):
        self._require()
        if item_id not in self._index:
            raise VaultError("Item not found")
        return _validate_item(parse(unseal(self._doc["records"][item_id], self._keys(),
            _record_context(self._doc["header"], item_id), MAX_RECORD)))

    def reveal(self, item_id, password=None, factors=()):
        if self.tier == "confidential":
            self._fresh(password, factors)
        return self._item(item_id)

    def put(self, item, item_id=None, password=None, factors=()):
        self._require()
        if item_id is not None and self.tier == "confidential":
            self._fresh(password, factors)
        item = _validate_item(copy.deepcopy(item))
        if item_id is not None and item_id not in self._index:
            raise VaultError("Item not found")
        if item_id is not None:
            previous = self._item(item_id)
            history = list(previous.get("history", []))
            if previous.get("password") not in (None, item.get("password")):
                history.insert(0, {"password": previous["password"],
                                   "changed": previous.get("modified")})
            item["history"] = history[:5]
        item["modified"] = int(time.time())
        _validate_item(item)
        if item_id is None:
            if len(self._index) >= MAX_ITEMS:
                raise VaultError("Too many items")
            item_id = identifier()
        records = dict(self._doc["records"])
        index = copy.deepcopy(self._index)
        records[item_id] = seal(canonical(item), self._keys(),
                                _record_context(self._doc["header"], item_id))
        index[item_id] = {"title": item["title"], "type": item.get("type", "login")}
        self._save(records, index)
        return item_id

    def purge_history(self, item_id, password, factors=()):
        self._fresh(password, factors)
        item = self._item(item_id)
        item["history"] = []
        records = dict(self._doc["records"])
        records[item_id] = seal(canonical(item), self._keys(),
                                _record_context(self._doc["header"], item_id))
        self._save(records, copy.deepcopy(self._index))

    def delete(self, item_id, password, factors=()):
        self._fresh(password, factors)
        if item_id not in self._index:
            raise VaultError("Item not found")
        records, index = dict(self._doc["records"]), copy.deepcopy(self._index)
        del records[item_id]
        del index[item_id]
        self._save(records, index)

    def add_many(self, items):
        self._require()
        if len(self._index) + len(items) > MAX_ITEMS:
            raise VaultError("Too many items")
        records, index = dict(self._doc["records"]), copy.deepcopy(self._index)
        for item in items:
            item = _validate_item(item)
            item_id = identifier()
            records[item_id] = seal(canonical(item), self._keys(),
                                    _record_context(self._doc["header"], item_id))
            index[item_id] = {"title": item["title"], "type": item.get("type", "login")}
        self._save(records, index)

    def _save(self, records, index, slots=None):
        self._require()
        doc = copy.deepcopy(self._doc)
        doc["header"]["generation"] += 1
        doc["header"]["previous"] = self._fingerprint
        doc["records"] = records
        if slots is not None:
            doc["slots"] = slots
        data = _finish(doc, index, self._keys())
        _commit(self.path, self._device, doc["header"]["id"], data, self._fingerprint)
        self._doc, self._index, self._fingerprint = doc, index, digest(data)

    def backup(self, destination, password, factors=()):
        self._fresh(password, factors)
        data = _load(self.path, self._device)
        if digest(data) != self._fingerprint:
            raise VaultError("Vault changed, reopen before backup")
        write(destination, data, replace=False)

    def transfer(self, destination, ids, password, factors=(),
                 destination_password=None, destination_factors=()):
        self._fresh(password, factors)
        destination._fresh(destination_password, destination_factors)
        order = list(TIERS)
        if order.index(destination.tier) < order.index(self.tier):
            raise VaultError("Transfer to a lower tier is prohibited")
        if self.path.resolve() == destination.path.resolve():
            raise VaultError("Choose another vault")
        destination.add_many([self._item(item_id) for item_id in ids])

    def change_password(self, old, new, groups, kdf=None):
        password_check(new)
        if not groups:
            raise VaultError("Supply all enrolled daily combinations")
        self._fresh(old, groups[0])
        head = self._doc["header"]
        computer = self._device.open(head["id"], head["tier"])
        old_slots = [slot for slot in self._doc["slots"] if slot["purpose"] == "daily"]
        by_descriptor = {canonical(_descriptor_list(group)): group for group in groups}
        if set(by_descriptor) != {canonical(slot["factors"]) for slot in old_slots}:
            raise VaultError("Every daily slot must be supplied")
        slots = [slot for slot in self._doc["slots"] if slot["purpose"] == "recovery"]
        for slot in old_slots:
            group = by_descriptor[canonical(slot["factors"])]
            _unlock(self._doc, old, group, computer, "daily")
            slots.append(_make_slot(head, "daily", group, new, computer, self._keys(), kdf))
        self._save(self._doc["records"], self._index, slots)
        self.close()

    def rotate(self, destination, old_password, old_factors, new_password,
               daily, spares, recovery, mode=None, kdf=None):
        self._fresh(old_password, old_factors)
        items = [self._item(item_id) for item_id in self._index]
        result = create(destination, self.tier, mode or self._doc["header"]["mode"],
                        new_password, daily, spares, recovery, self._device, kdf, items)
        self.close()
        return result

    def close(self):
        if not self._closed:
            for key in self._roots:
                wipe(key)
            self._index.clear()
            self._closed = True

    def __enter__(self):
        self._require()
        return self

    def __exit__(self, *args):
        self.close()
