import hashlib
import hmac
import os
import secrets
import time
from collections.abc import Mapping
from typing import Any

if __package__:
    from .config import (AUDIT_MIN_LEN, MAX_HISTORY, MIN_PW_UNIQUE,
                         MAX_VAULT_SIZE, TIER_NORMAL, TIER_SAFETY)
    from .crypto import (
        VaultError, check_password, create_key as create_key_file,
        export_recovery, key_from_recovery, rewrap_key, unlock_key as unlock_key_file,
        wipe,
    )
    from .password import (generate_totp_secret, gen_pass, normalize_totp,
                           parse_totp_uri, totp_now, totp_uri)
    from .portable import export_entries, import_json, import_entries
    from .files import file_lock, readfile, safe_write
    from .vault import decrypt_vault, encrypt_vault, read_vault, reencrypt_vault, restore_backup, save_vault
else:
    from config import (AUDIT_MIN_LEN, MAX_HISTORY, MIN_PW_UNIQUE,
                        MAX_VAULT_SIZE, TIER_NORMAL, TIER_SAFETY)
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
    from password import (generate_totp_secret, gen_pass, normalize_totp,
                          parse_totp_uri, totp_now, totp_uri)
    from portable import export_entries, import_json, import_entries
    from files import file_lock, readfile, safe_write
    from vault import (
    decrypt_vault,
    encrypt_vault,
    read_vault,
    reencrypt_vault,
    restore_backup,
    save_vault,
    )


SAFETY_TOTP_NAME = "__safety_totp__"


def _safety_policy_path(path):
    return f"{path}.totp"


def _load_safety_policy(path, system_key, pendrive_key):
    policy_path = _safety_policy_path(path)
    try:
        blob = readfile(policy_path, MAX_VAULT_SIZE)
    except FileNotFoundError:
        return None
    except ValueError:
        raise VaultError("Invalid Safety TOTP policy") from None
    try:
        data = decrypt_vault(blob, TIER_SAFETY, system_key, pendrive_key)
        policy = data.get("entries", {}).get(SAFETY_TOTP_NAME)
    except (AttributeError, KeyError, TypeError):
        raise VaultError("Invalid Safety TOTP policy") from None
    if not isinstance(policy, dict):
        raise VaultError("Invalid Safety TOTP policy")
    try:
        secret = normalize_totp(policy["secret"])
        digits = int(policy["digits"])
        period = int(policy["period"])
        algorithm = str(policy["algorithm"]).upper()
        last_step = policy.get("last_step")
    except (KeyError, TypeError, ValueError):
        raise VaultError("Invalid Safety TOTP policy") from None
    if digits not in {6, 8} or period <= 0:
        raise VaultError("Invalid Safety TOTP policy")
    if algorithm not in {"SHA1", "SHA256", "SHA512"}:
        raise VaultError("Invalid Safety TOTP policy")
    if last_step is not None and (isinstance(last_step, bool) or not isinstance(last_step, int)):
        raise VaultError("Invalid Safety TOTP policy")
    policy.update({"secret": secret, "digits": digits, "period": period,
                   "algorithm": algorithm, "last_step": last_step})
    return policy


def _save_safety_policy(path, policy, system_key, pendrive_key):
    data = {"entries": {SAFETY_TOTP_NAME: policy}}
    safe_write(_safety_policy_path(path),
               encrypt_vault(data, TIER_SAFETY, system_key, pendrive_key))


def _authorize_safety(path, system_key, pendrive_key, tier, totp_code,
                      consume=True):
    if tier != TIER_SAFETY:
        return None
    policy_path = _safety_policy_path(path)
    with file_lock(policy_path):
        policy = _load_safety_policy(path, system_key, pendrive_key)
        if policy is None:
            return None
        if totp_code is None:
            raise VaultError("Safety TOTP code required")
        now = int(time.time())
        period = policy["period"]
        current_step = now // period
        matched_step = None
        for step in (current_step, current_step - 1):
            expected = totp_now(
                policy["secret"], digits=policy["digits"], period=period,
                at=step * period, algorithm=policy["algorithm"])
            if hmac.compare_digest(str(totp_code), expected):
                matched_step = step
                break
        if matched_step is None:
            raise VaultError("Invalid Safety TOTP code")
        last_step = policy["last_step"]
        if last_step is not None and matched_step <= last_step:
            raise VaultError("TOTP code already used")
        if consume:
            policy["last_step"] = matched_step
            _save_safety_policy(path, policy, system_key, pendrive_key)
        return policy


def _totp_settings(secret_or_uri):
    if isinstance(secret_or_uri, str) and secret_or_uri.lower().startswith("otpauth://"):
        details = parse_totp_uri(secret_or_uri)
        return (details["secret"], details["digits"], details["period"],
                details["algorithm"], details["account"], details["issuer"])
    return normalize_totp(secret_or_uri), 6, 30, "SHA1", None, None


def configure_safety_totp(path, system_key, pendrive_key, secret_or_uri,
                          account="Encryptor", issuer=None, replace=False):
    if pendrive_key is None:
        raise VaultError("Safety vault requires the pendrive key")
    try:
        secret, digits, period, algorithm, uri_account, uri_issuer = (
            _totp_settings(secret_or_uri))
    except ValueError as exc:
        raise VaultError(str(exc)) from None
    account = uri_account or account
    issuer = uri_issuer or issuer
    if not isinstance(account, str) or not account:
        raise VaultError("TOTP account is required")
    policy_path = _safety_policy_path(path)
    with file_lock(policy_path):
        if os.path.exists(policy_path) and not replace:
            raise VaultError("Safety TOTP is already configured")
        policy = {"secret": secret, "digits": digits, "period": period,
                  "algorithm": algorithm, "last_step": None}
        _save_safety_policy(path, policy, system_key, pendrive_key)
    return totp_uri(secret, account, issuer, digits, period, algorithm)


def setup_safety_totp(path, system_key, pendrive_key, account="Encryptor",
                      issuer="Encryptor"):
    secret = generate_totp_secret()
    uri = configure_safety_totp(path, system_key, pendrive_key, secret,
                                account, issuer)
    return {"secret": secret, "uri": uri}


def verify_safety_totp(path, system_key, pendrive_key, code):
    policy = _authorize_safety(path, system_key, pendrive_key, TIER_SAFETY, code,
                               consume=False)
    return policy is not None


class StoreVault:

    def __init__(self, path, system_key, tier=TIER_NORMAL, pendrive_key=None,
                 totp_code=None):
        self.path = path
        self.tier = tier
        self.system_key = bytearray(system_key)
        self.pendrive_key = bytearray(pendrive_key) if pendrive_key is not None else None
        self._sealed = None
        self._fp = None
        try:
            _authorize_safety(path, self.system_key, self.pendrive_key, tier,
                              totp_code)
            self._sealed, self._fp = read_vault(
                path, tier, self.system_key, self.pendrive_key)
        except Exception:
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

    def set(self, name, username, password, totp=None, notes=None, *,
            totp_code=None):
        sealed = self._ensure_open()
        if not isinstance(name, str) or not isinstance(username, str):
            raise VaultError("Name and username must be text")
        if not isinstance(password, str):
            raise VaultError("Password must be text")
        if totp is not None:
            try:
                totp = normalize_totp(totp)
            except ValueError as exc:
                raise VaultError(str(exc)) from None
        previous = sealed.get(name) if name in sealed else {}
        effective_totp = totp if totp is not None else previous.get("totp")
        if self.tier == TIER_SAFETY and not effective_totp:
            raise VaultError("Safety entries require a TOTP secret")
        if totp_code is not None:
            if not effective_totp:
                raise VaultError("A TOTP secret is required")
            try:
                expected = totp_now(effective_totp)
            except ValueError as exc:
                raise VaultError(str(exc)) from None
            if not hmac.compare_digest(str(totp_code), expected):
                raise VaultError("Invalid TOTP code")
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

    def current_totp(self, name, at=None):
        entry = self.get(name)
        secret = entry.get("totp")
        if not secret:
            raise VaultError("Entry has no TOTP secret")
        try:
            return totp_now(secret, at=at)
        except ValueError as exc:
            raise VaultError(str(exc)) from None

    def verify_totp(self, name, code, at=None):
        try:
            return hmac.compare_digest(str(code), self.current_totp(name, at=at))
        except VaultError:
            return False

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
        sealed, system_key, pendrive_key = (
            self._sealed, self.system_key, self.pendrive_key)
        self._sealed = None
        self.system_key = None
        self.pendrive_key = None
        try:
            if sealed is not None:
                sealed.close()
        finally:
            if system_key is not None:
                wipe(system_key)
            if pendrive_key is not None:
                wipe(pendrive_key)

    def __enter__(self):
        self._ensure_open()
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()


def update_vault(path, tier, system_key, pendrive_key=None, fn=None, *,
                 totp_code=None):
    if fn is None and callable(pendrive_key):
        fn, pendrive_key = pendrive_key, None
    if not callable(fn):
        raise TypeError("fn must be callable")
    if __package__:
        from .files import file_lock
    else:
        from files import file_lock

    with file_lock(path):
        with StoreVault(path, system_key, tier, pendrive_key,
                        totp_code=totp_code) as store:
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
    return path


def recovery_code(path, label, password):
    return export_recovery(path, label, password)


def recover_key(path, label, code, new_password):
    key_from_recovery(path, label, code, new_password)
    return path


def encrypt(data: Mapping[str, Any], tier, system_key, pendrive_key=None):
    return encrypt_vault(dict(data), tier, system_key, pendrive_key)


def decrypt(blob, tier, system_key, pendrive_key=None):
    return decrypt_vault(blob, tier, system_key, pendrive_key)


def rotate_keys(path, old_system_key, new_system_key, tier=TIER_NORMAL,
                old_pendrive_key=None, new_pendrive_key=None,
                old_totp_code=None):
    policy = _authorize_safety(path, old_system_key, old_pendrive_key, tier,
                               old_totp_code)
    result = reencrypt_vault(path, tier, old_system_key, old_pendrive_key,
                             new_system_key, new_pendrive_key)
    if result and policy is not None:
        policy_path = _safety_policy_path(path)
        with file_lock(policy_path):
            _save_safety_policy(path, policy, new_system_key,
                                new_pendrive_key)
    return result


__all__ = [
    "VaultError",
    "StoreVault",
    "TIER_NORMAL",
    "TIER_SAFETY",
    "change_password",
    "check_password",
    "configure_safety_totp",
    "create_key",
    "decrypt",
    "encrypt",
    "export_entries",
    "generate_totp_secret",
    "gen_pass",
    "import_json",
    "import_entries",
    "normalize_totp",
    "parse_totp_uri",
    "recover_key",
    "recovery_code",
    "restore_backup",
    "rotate_keys",
    "setup_safety_totp",
    "totp_now",
    "totp_uri",
    "unlock_key",
    "update_vault",
    "verify_safety_totp",
]
