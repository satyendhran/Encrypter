import hashlib
import secrets
import time
from collections.abc import Mapping
from typing import Any

try:
    from .config import AUDIT_MIN_LEN, MAX_HISTORY, MIN_PW_UNIQUE, TIER_NORMAL
    from .crypto import (
        VaultError, check_password, create_key as create_key_file,
        export_recovery, key_from_recovery, rewrap_key, unlock_key as unlock_key_file,
        wipe,
    )
    from .password import gen_pass, totp_now
    from .portable import export_entries, import_json, import_entries
    from .vault import decrypt_vault, encrypt_vault, read_vault, reencrypt_vault, restore_backup, save_vault
except ImportError:
    from config import AUDIT_MIN_LEN, MAX_HISTORY, MIN_PW_UNIQUE, TIER_NORMAL
    from crypto import (
        VaultError,
        check_password,
        create_key as create_key_file,
        export_recovery,
        key_from_recovery,
        rewrap_key,
        unlock_key as unlock_key_file,
        wipe,
    )
    from password import gen_pass, totp_now
    from portable import export_entries, import_json, import_entries
    from vault import (
    decrypt_vault,
    encrypt_vault,
    read_vault,
    reencrypt_vault,
    restore_backup,
    save_vault,
    )


class StoreVault:

    def __init__(self, path, system_key, tier=TIER_NORMAL, pendrive_key=None):
        self.path = path
        self.tier = tier
        self.system_key = bytearray(system_key)
        self.pendrive_key = bytearray(pendrive_key) if pendrive_key is not None else None
        self._sealed = None
        self._fp = None
        try:
            self._sealed, self._fp = read_vault(
                path, tier, self.system_key, self.pendrive_key)
        except BaseException:
            self.close()
            raise

    def _ensure_open(self):
        if self.system_key is None or self._sealed is None:
            raise VaultError("Vault is closed")
        return self._sealed

    def names(self):
        sealed = self._ensure_open()
        return sealed.names()

    def __contains__(self, name):
        sealed = self._ensure_open()
        return name in sealed

    def __len__(self):
        sealed = self._ensure_open()
        return len(sealed)

    def get(self, name):
        sealed = self._ensure_open()
        return sealed.get(name)

    def set(self, name, username, password, totp=None, notes=None):
        sealed = self._ensure_open()
        if totp is not None:
            totp_now(totp)
        previous = sealed.get(name) if name in sealed else {}
        history = list(previous.get("history", []))
        if previous.get("password") not in (None, password):
            history.insert(0, {"password": previous["password"],
                               "changed": previous.get("modified")})
        entry = {"user": username, "password": password,
                 "modified": int(time.time()), "history": history[:MAX_HISTORY]}
        for key, value in (("totp", totp), ("notes", notes)):
            value = previous.get(key) if value is None else value
            if value:
                entry[key] = value
        sealed.put(name, entry)

    def remove(self, name):
        sealed = self._ensure_open()
        sealed.delete(name)

    def audit(self):
        sealed = self._ensure_open()
        salt = secrets.token_bytes(16)
        groups, weak = {}, []
        for name in sealed.names():
            entry = sealed.get(name)
            password = entry.get("password") or ""
            digest = hashlib.sha256(salt + password.encode()).digest()
            groups.setdefault(digest, []).append(name)
            if len(password) < AUDIT_MIN_LEN or len(set(password)) < MIN_PW_UNIQUE:
                weak.append(name)
            del entry, password
        return {"reused": [sorted(g) for g in groups.values() if len(g) > 1],
                "weak": weak}

    def save(self):
        self._ensure_open()
        self._fp = save_vault(self.path, self._sealed, self.tier,
                              self.system_key, self.pendrive_key, expected=self._fp)

    def close(self):
        if self._sealed is not None:
            self._sealed.close()
            self._sealed = None
        if self.system_key is not None:
            wipe(self.system_key)
            self.system_key = None
        if self.pendrive_key is not None:
            wipe(self.pendrive_key)
            self.pendrive_key = None

    def __enter__(self):
        self._ensure_open()
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()


def update_vault(path, tier, system_key, pendrive_key, fn):
    try:
        from .files import file_lock
    except ImportError:
        from files import file_lock

    with file_lock(path):
        with StoreVault(path, system_key, tier, pendrive_key) as store:
            result = fn(store)
            store.save()
            return result


def create_key(path, label, password):
    create_key_file(path, label, password)
    return path


def unlock_key(path, label, password):
    return unlock_key_file(path, label, password)


def change_password(path, label, old_password, new_password):
    rewrap_key(path, label, old_password, new_password)


def recovery_code(path, label, password):
    return export_recovery(path, label, password)


def recover_key(path, label, code, new_password):
    key_from_recovery(path, label, code, new_password)


def encrypt(data: Mapping[str, Any], tier, system_key, pendrive_key=None):
    return encrypt_vault(dict(data), tier, system_key, pendrive_key)


def decrypt(blob, tier, system_key, pendrive_key=None):
    return decrypt_vault(blob, tier, system_key, pendrive_key)


def rotate_keys(path, old_system_key, new_system_key, tier=TIER_NORMAL,
                old_pendrive_key=None, new_pendrive_key=None):
    reencrypt_vault(path, tier, old_system_key, old_pendrive_key,
                    new_system_key, new_pendrive_key)


__all__ = [
    "VaultError",
    "StoreVault",
    "change_password",
    "check_password",
    "create_key",
    "decrypt",
    "encrypt",
    "export_entries",
    "gen_pass",
    "import_json",
    "import_entries",
    "recover_key",
    "recovery_code",
    "restore_backup",
    "rotate_keys",
    "unlock_key",
    "update_vault",
]
