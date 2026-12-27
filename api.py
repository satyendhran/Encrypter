import hashlib
import hmac
import json
import os
import secrets
import time
from collections.abc import Mapping
from typing import Any

if __package__:
    from .config import (
        AUDIT_MIN_LEN,
        KEY_LEN,
        LOCKOUT_SECONDS,
        MAX_HISTORY,
        MAX_POLICY_SIZE,
        MAX_TRIES,
        MAX_VAULT_SIZE,
        MIN_PW_UNIQUE,
        TIER_CONFIDENTIAL,
        TIER_NAMES,
        TIER_NORMAL,
        TIER_SAFETY,
    )
    from .crypto import VaultError, check_password
    from .crypto import create_key as create_key_file
    from .crypto import export_recovery, key_from_recovery, rewrap_key
    from .crypto import unlock_key as unlock_key_file
    from .crypto import wipe
    from .files import file_lock, readfile, safe_write
    from .password import (
        LocalTOTPBackend,
        PyOTPBackend,
        TOTPBackend,
        gen_pass,
        generate_totp_secret,
        get_totp_backend,
        normalize_totp,
        parse_totp_uri,
        set_totp_backend,
        totp_now,
        totp_settings,
        totp_uri,
        totp_verify,
    )
    from .portable import export_entries, import_entries, import_json
    from .vault import (
        build_rekeyed_blob,
        check_tier_pw,
        decrypt_vault,
        delete,
        encrypt_vault,
        open_blob,
        read_vault,
        restore_backup,
        save_vault,
    )
else:
    from config import (
        AUDIT_MIN_LEN,
        KEY_LEN,
        LOCKOUT_SECONDS,
        MAX_HISTORY,
        MAX_POLICY_SIZE,
        MAX_TRIES,
        MAX_VAULT_SIZE,
        MIN_PW_UNIQUE,
        TIER_CONFIDENTIAL,
        TIER_NAMES,
        TIER_NORMAL,
        TIER_SAFETY,
    )
    from crypto import VaultError, check_password
    from crypto import create_key as create_key_file
    from crypto import export_recovery, key_from_recovery, rewrap_key
    from crypto import unlock_key as unlock_key_file
    from crypto import wipe
    from files import file_lock, readfile, safe_write
    from password import (
        LocalTOTPBackend,
        PyOTPBackend,
        TOTPBackend,
        gen_pass,
        generate_totp_secret,
        get_totp_backend,
        normalize_totp,
        parse_totp_uri,
        set_totp_backend,
        totp_now,
        totp_settings,
        totp_uri,
        totp_verify,
    )
    from portable import export_entries, import_entries, import_json
    from vault import (
        build_rekeyed_blob,
        check_tier_pw,
        decrypt_vault,
        delete,
        encrypt_vault,
        open_blob,
        read_vault,
        restore_backup,
        save_vault,
    )


SAFETY_TOTP_NAME = "__safety_totp__"
TOTP_TIERS = (TIER_SAFETY, TIER_CONFIDENTIAL)
ROTATION_JOURNAL_VERSION = 1


def _safety_policy_path(path):
    return f"{path}.totp"


def _rotation_backup_path(path):
    return f"{path}.rotation.bak"


def _rotation_policy_backup_path(path):
    return f"{_safety_policy_path(path)}.rotation.bak"


def _write_rotation_journal(path, phase, has_policy):
    journal = {
        "version": ROTATION_JOURNAL_VERSION,
        "phase": phase,
        "has_policy": bool(has_policy),
    }
    safe_write(path + ".journal", json.dumps(journal, separators=(",", ":")).encode())


def _recover_rotation(path):
    journal_path = path + ".journal"
    if not os.path.exists(journal_path):
        return
    try:
        journal = json.loads(readfile(journal_path, 4096))
    except (OSError, ValueError, TypeError):
        raise VaultError("Invalid vault rotation journal") from None
    if (
        not isinstance(journal, dict)
        or journal.get("version") != ROTATION_JOURNAL_VERSION
        or journal.get("phase") not in {"prepared", "committed"}
        or not isinstance(journal.get("has_policy"), bool)
    ):
        raise VaultError("Invalid vault rotation journal")

    backup_path = _rotation_backup_path(path)
    policy_path = _safety_policy_path(path)
    policy_backup_path = _rotation_policy_backup_path(path)
    if journal["phase"] == "committed":
        delete(backup_path)
        delete(policy_backup_path)
        delete(journal_path)
        return

    try:
        safe_write(path, readfile(backup_path, MAX_VAULT_SIZE))
        if journal["has_policy"]:
            safe_write(policy_path, readfile(policy_backup_path, MAX_POLICY_SIZE))
    except (OSError, ValueError, FileNotFoundError):
        raise VaultError("Could not recover vault rotation") from None
    delete(backup_path)
    delete(policy_backup_path)
    delete(journal_path)


def _totp_hash(secret):
    return hashlib.sha256(b"safety-totp|" + secret.encode("utf-8")).hexdigest()


def _check_keys(tier, system_key, pendrive_key):
    if tier not in TIER_NAMES:
        raise VaultError("Invalid tier name")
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


def _check_pw(tier, password):
    if tier in TOTP_TIERS:
        check_tier_pw(tier, password)
        return
    if password is not None:
        if isinstance(password, str):
            if not password:
                raise VaultError("Password must not be empty")
        elif isinstance(password, (bytes, bytearray)):
            if not password:
                raise VaultError("Password must not be empty")
            try:
                bytes(password).decode("utf-8")
            except UnicodeDecodeError:
                raise VaultError("Password must be text") from None
        else:
            raise VaultError("Password must be text")


def _load_safety_policy(
    path, system_key, pendrive_key, tier=TIER_SAFETY, password=None
):
    policy_path = _safety_policy_path(path)
    try:
        blob = readfile(policy_path, MAX_POLICY_SIZE)
    except FileNotFoundError:
        return None
    except ValueError:
        raise VaultError("Invalid Safety TOTP policy") from None
    try:
        data = decrypt_vault(blob, tier, system_key, pendrive_key, password=password)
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
        fails = policy.get("failed_attempts", 0)
        locked_until = policy.get("locked_until", 0)
    except (KeyError, TypeError, ValueError):
        raise VaultError("Invalid Safety TOTP policy") from None
    if digits not in {6, 8} or period <= 0:
        raise VaultError("Invalid Safety TOTP policy")
    if algorithm not in {"SHA1", "SHA256", "SHA512"}:
        raise VaultError("Invalid Safety TOTP policy")
    if last_step is not None and (
        isinstance(last_step, bool) or not isinstance(last_step, int)
    ):
        raise VaultError("Invalid Safety TOTP policy")
    if isinstance(fails, bool) or not isinstance(fails, int) or fails < 0:
        raise VaultError("Invalid Safety TOTP policy")
    if (
        isinstance(locked_until, bool)
        or not isinstance(locked_until, int)
        or locked_until < 0
    ):
        raise VaultError("Invalid Safety TOTP policy")
    policy.update(
        {
            "secret": secret,
            "digits": digits,
            "period": period,
            "algorithm": algorithm,
            "last_step": last_step,
            "failed_attempts": fails,
            "locked_until": locked_until,
        }
    )
    return policy


def _save_safety_policy(
    path, policy, system_key, pendrive_key, tier=TIER_SAFETY, password=None
):
    data = {"entries": {SAFETY_TOTP_NAME: policy}}
    safe_write(
        _safety_policy_path(path),
        encrypt_vault(data, tier, system_key, pendrive_key, password=password),
    )


def _authorize_safety(
    path,
    system_key,
    pendrive_key,
    tier,
    totp_code,
    consume=True,
    password=None,
    return_step=False,
):
    if tier not in TOTP_TIERS:
        return (None, None) if return_step else None
    _check_keys(tier, system_key, pendrive_key)
    _check_pw(tier, password)
    policy_path = _safety_policy_path(path)
    with file_lock(policy_path):
        policy = _load_safety_policy(
            path, system_key, pendrive_key, tier=tier, password=password
        )
        if policy is None:
            if tier == TIER_CONFIDENTIAL:
                raise VaultError("Confidential vault requires TOTP to be configured")
            return (None, None) if return_step else None
        now = int(time.time())
        if policy["locked_until"] > now:
            raise VaultError("Safety TOTP temporarily locked; try again later")
        if totp_code is None:
            raise VaultError("Safety TOTP code required")
        period = policy["period"]
        current_step = now // period
        matched_step = None
        for step in (current_step, current_step - 1):
            expected = totp_now(
                policy["secret"],
                digits=policy["digits"],
                period=period,
                at=step * period,
                algorithm=policy["algorithm"],
            )
            if hmac.compare_digest(str(totp_code), expected):
                matched_step = step
                break
        if matched_step is None:
            fails = policy["failed_attempts"] + 1
            policy["failed_attempts"] = fails
            if fails >= MAX_TRIES:
                policy["locked_until"] = now + LOCKOUT_SECONDS * (
                    2 ** min(fails - MAX_TRIES, 5)
                )
            _save_safety_policy(
                path, policy, system_key, pendrive_key, tier=tier, password=password
            )
            raise VaultError("Invalid Safety TOTP code")
        last_step = policy["last_step"]
        if last_step is not None and matched_step <= last_step:
            raise VaultError("TOTP code already used")
        changed = policy["failed_attempts"] != 0 or policy["locked_until"] != 0
        policy["failed_attempts"] = 0
        policy["locked_until"] = 0
        if consume:
            policy["last_step"] = matched_step
            changed = True
        if changed:
            _save_safety_policy(
                path, policy, system_key, pendrive_key, tier=tier, password=password
            )
        return (policy, matched_step) if return_step else policy


def _totp_settings(secret_or_uri):
    if isinstance(secret_or_uri, str) and secret_or_uri.lower().startswith(
        "otpauth://"
    ):
        details = parse_totp_uri(secret_or_uri)
        return (
            details["secret"],
            details["digits"],
            details["period"],
            details["algorithm"],
            details["account"],
            details["issuer"],
        )
    return normalize_totp(secret_or_uri), 6, 30, "SHA1", None, None


def _entry_totp_settings(entry):
    secret = entry.get("totp")
    if not secret:
        return None
    config = entry.get("totp_config") or {}
    try:
        return totp_settings({"secret": secret, **config})
    except (TypeError, ValueError) as exc:
        raise VaultError("Invalid entry TOTP settings") from exc


def _stored_totp_config(settings):
    return {
        key: settings[key]
        for key in ("digits", "period", "algorithm", "account", "issuer")
        if settings.get(key) is not None
    }


def configure_safety_totp(
    path,
    system_key,
    pendrive_key,
    secret_or_uri,
    account="Encryptor",
    issuer=None,
    replace=False,
    *,
    tier=TIER_SAFETY,
    password=None,
    current_totp=None,
):
    if tier not in TOTP_TIERS:
        raise VaultError("Invalid tier for TOTP policy")
    _check_keys(tier, system_key, pendrive_key)
    _check_pw(tier, password)
    try:
        secret, digits, period, algorithm, uri_account, uri_issuer = _totp_settings(
            secret_or_uri
        )
    except ValueError as exc:
        raise VaultError(str(exc)) from None
    account = uri_account or account
    issuer = uri_issuer or issuer
    if not isinstance(account, str) or not account:
        raise VaultError("TOTP account is required")
    policy_path = _safety_policy_path(path)
    with file_lock(path):
        with file_lock(policy_path):
            _recover_rotation(path)
            old_policy_blob = None
            if os.path.exists(policy_path):
                if not replace:
                    raise VaultError("Safety TOTP is already configured")
                if current_totp is None:
                    raise VaultError("Current Safety TOTP code required to replace")
                old_policy_blob = readfile(policy_path, MAX_POLICY_SIZE)
                _authorize_safety(
                    path,
                    system_key,
                    pendrive_key,
                    tier,
                    current_totp,
                    consume=False,
                    password=password,
                )
            policy = {
                "secret": secret,
                "digits": digits,
                "period": period,
                "algorithm": algorithm,
                "last_step": None,
                "failed_attempts": 0,
                "locked_until": 0,
            }
            new_policy_blob = encrypt(
                {"entries": {SAFETY_TOTP_NAME: policy}},
                tier,
                system_key,
                pendrive_key,
                password=password,
            )
            decrypt(new_policy_blob, tier, system_key, pendrive_key, password=password)

            new_vault_blob = None
            if os.path.exists(path):
                sealed, _ = read_vault(
                    path, tier, system_key, pendrive_key, password=password
                )
                try:
                    sealed.totp_hash = _totp_hash(secret)
                    new_vault_blob = sealed.seal(
                        system_key, pendrive_key, password=password
                    )
                    open_blob(
                        new_vault_blob,
                        tier,
                        system_key,
                        pendrive_key,
                        password=password,
                    ).close()
                finally:
                    sealed.close()

            safe_write(policy_path, new_policy_blob)
            if new_vault_blob is not None:
                try:
                    safe_write(path, new_vault_blob)
                except Exception:
                    if old_policy_blob is not None:
                        safe_write(policy_path, old_policy_blob)
                    else:
                        delete(policy_path)
                    raise
    return totp_uri(secret, account, issuer, digits, period, algorithm)


def setup_safety_totp(
    path,
    system_key,
    pendrive_key,
    account="Encryptor",
    issuer="Encryptor",
    replace=False,
    *,
    tier=TIER_SAFETY,
    password=None,
    current_totp=None,
):
    secret = generate_totp_secret()
    uri = configure_safety_totp(
        path,
        system_key,
        pendrive_key,
        secret,
        account,
        issuer,
        replace=replace,
        tier=tier,
        password=password,
        current_totp=current_totp,
    )
    return {"secret": secret, "uri": uri}


def verify_safety_totp(
    path, system_key, pendrive_key, code, *, tier=TIER_SAFETY, password=None
):
    policy = _authorize_safety(
        path, system_key, pendrive_key, tier, code, consume=False, password=password
    )
    return policy is not None


class LegacyStoreVault:
    def __init__(
        self,
        path,
        system_key,
        tier=TIER_NORMAL,
        pendrive_key=None,
        totp_code=None,
        password=None,
    ):
        self.path = path
        self.tier = tier
        self.system_key = None
        self.pendrive_key = None
        self._password = None
        self._sealed = None
        self._fp = None
        self._dirty = False
        try:
            _check_keys(tier, system_key, pendrive_key)
            _check_pw(tier, password)
            self.system_key = bytearray(system_key)
            self.pendrive_key = (
                bytearray(pendrive_key) if pendrive_key is not None else None
            )
            if password is not None:
                self._password = bytearray(
                    password.encode("utf-8") if isinstance(password, str) else password
                )
            with file_lock(path):
                with file_lock(_safety_policy_path(path)):
                    _recover_rotation(path)
                    policy, matched_step = _authorize_safety(
                        path,
                        self.system_key,
                        self.pendrive_key,
                        tier,
                        totp_code,
                        consume=False,
                        password=self._password,
                        return_step=True,
                    )
                    self._sealed, self._fp = read_vault(
                        path,
                        tier,
                        self.system_key,
                        self.pendrive_key,
                        password=self._password,
                    )
                    if self._sealed.totp_hash is not None:
                        if policy is None:
                            raise VaultError("Safety TOTP policy missing or removed")
                        if not hmac.compare_digest(
                            self._sealed.totp_hash, _totp_hash(policy["secret"])
                        ):
                            raise VaultError("Safety TOTP policy mismatch")
                    if policy is not None:
                        expected_hash = _totp_hash(policy["secret"])
                        if self._sealed.totp_hash != expected_hash:
                            self._sealed.totp_hash = expected_hash
                            self._dirty = True
                        policy["last_step"] = matched_step
                        _save_safety_policy(
                            path,
                            policy,
                            self.system_key,
                            self.pendrive_key,
                            tier=tier,
                            password=self._password,
                        )
        except Exception:
            self.close()
            raise

    @property
    def dirty(self):
        return self._dirty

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

    def set(self, name, username, password, totp=None, notes=None, *, totp_code=None):
        sealed = self._ensure_open()
        if not isinstance(name, str) or not isinstance(username, str):
            raise VaultError("Name and username must be text")
        if name == SAFETY_TOTP_NAME:
            raise VaultError("Invalid entry name")
        if not isinstance(password, str):
            raise VaultError("Password must be text")
        if notes is not None and not isinstance(notes, str):
            raise VaultError("Notes must be text")
        totp_cleared = totp == ""
        if totp_cleared:
            totp = None
        elif totp is not None:
            try:
                parsed_totp = totp_settings(totp)
            except (TypeError, ValueError) as exc:
                raise VaultError(str(exc)) from None
        previous = sealed.get(name) if name in sealed else {}
        if totp_cleared:
            effective_totp = None
            effective_totp_settings = None
        elif totp is not None:
            effective_totp_settings = parsed_totp
            effective_totp = parsed_totp["secret"]
        else:
            effective_totp_settings = _entry_totp_settings(previous)
            effective_totp = (
                effective_totp_settings["secret"]
                if effective_totp_settings is not None
                else None
            )
        if self.tier in TOTP_TIERS and not effective_totp:
            raise VaultError("Safety entries require a TOTP secret")
        if totp_code is not None:
            if not effective_totp:
                raise VaultError("A TOTP secret is required")
            try:
                matched = totp_verify(
                    effective_totp_settings,
                    totp_code,
                    valid_window=1,
                )
            except (TypeError, ValueError) as exc:
                raise VaultError(str(exc)) from None
            if not matched:
                raise VaultError("Invalid TOTP code")
        history = list(previous.get("history", []))
        if previous.get("password") not in (None, password):
            history.insert(
                0,
                {"password": previous["password"], "changed": previous.get("modified")},
            )
        entry = {
            "user": username,
            "password": password,
            "modified": int(time.time()),
            "history": history[:MAX_HISTORY],
        }
        if effective_totp:
            entry["totp"] = effective_totp
            entry["totp_config"] = _stored_totp_config(effective_totp_settings)
        notes_val = previous.get("notes") if notes is None else notes
        if notes_val:
            entry["notes"] = notes_val
        sealed.put(name, entry)
        self._dirty = True

    def current_totp(self, name, at=None):
        entry = self.get(name)
        settings = _entry_totp_settings(entry)
        if settings is None:
            raise VaultError("Entry has no TOTP secret")
        try:
            return totp_now(settings, at=at)
        except (TypeError, ValueError) as exc:
            raise VaultError(str(exc)) from None

    def verify_totp(self, name, code, at=None):
        self._ensure_open()
        entry = self.get(name)
        settings = _entry_totp_settings(entry)
        if settings is None:
            return False
        try:
            if at is not None:
                return totp_verify(settings, code, at=at, valid_window=0)
            return totp_verify(settings, code, valid_window=1)
        except (TypeError, ValueError):
            return False

    def remove(self, name):
        sealed = self._ensure_open()
        sealed.delete(name)
        self._dirty = True

    def audit(self):
        sealed = self._ensure_open()
        salt = secrets.token_bytes(16)
        groups, weak = {}, []
        for name in sealed.names():
            entry = sealed.get(name)
            password = entry.get("password") or ""
            if password:
                digest = hashlib.sha256(salt + password.encode()).digest()
                groups.setdefault(digest, []).append(name)
            if len(password) < AUDIT_MIN_LEN or len(set(password)) < MIN_PW_UNIQUE:
                weak.append(name)
            del entry, password
        return {
            "reused": [sorted(g) for g in groups.values() if len(g) > 1],
            "weak": weak,
        }

    def save(self):
        self._ensure_open()
        self._fp = save_vault(
            self.path,
            self._sealed,
            self.tier,
            self.system_key,
            self.pendrive_key,
            expected=self._fp,
            password=self._password,
        )
        self._dirty = False

    def close(self):
        sealed, system_key, pendrive_key, password = (
            self._sealed,
            self.system_key,
            self.pendrive_key,
            self._password,
        )
        self._sealed = None
        self.system_key = None
        self.pendrive_key = None
        self._password = None
        self._fp = None
        self._dirty = False
        try:
            if sealed is not None:
                sealed.close()
        finally:
            if system_key is not None:
                wipe(system_key)
            if pendrive_key is not None:
                wipe(pendrive_key)
            if password is not None:
                wipe(password)

    def __enter__(self):
        self._ensure_open()
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()


def update_legacy_vault(
    path, tier, system_key, pendrive_key=None, fn=None, *, totp_code=None, password=None
):
    if fn is None and callable(pendrive_key):
        fn, pendrive_key = pendrive_key, None
    if not callable(fn):
        raise TypeError("fn must be callable")

    with file_lock(path):
        with LegacyStoreVault(
            path, system_key, tier, pendrive_key, totp_code=totp_code, password=password
        ) as store:
            result = fn(store)
            if store.dirty:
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


def encrypt(
    data: Mapping[str, Any], tier, system_key, pendrive_key=None, password=None
):
    return encrypt_vault(dict(data), tier, system_key, pendrive_key, password=password)


def decrypt(blob, tier, system_key, pendrive_key=None, password=None):
    return decrypt_vault(blob, tier, system_key, pendrive_key, password=password)


def rotate_keys(
    path,
    old_system_key,
    new_system_key,
    tier=TIER_NORMAL,
    old_pendrive_key=None,
    new_pendrive_key=None,
    old_totp_code=None,
    old_password=None,
    new_password=None,
):
    _check_keys(tier, old_system_key, old_pendrive_key)
    _check_keys(tier, new_system_key, new_pendrive_key)
    _check_pw(tier, old_password)
    _check_pw(tier, new_password)

    policy_path = _safety_policy_path(path)
    with file_lock(path):
        with file_lock(policy_path):
            _recover_rotation(path)
            if not os.path.exists(path):
                return False
            policy, matched_step = _authorize_safety(
                path,
                old_system_key,
                old_pendrive_key,
                tier,
                old_totp_code,
                consume=False,
                password=old_password,
                return_step=True,
            )
            old_blob = readfile(path, MAX_VAULT_SIZE)
            new_blob = build_rekeyed_blob(
                path,
                tier,
                old_system_key,
                old_pendrive_key,
                new_system_key,
                new_pendrive_key,
                old_password=old_password,
                new_password=new_password,
            )
            if new_blob is None:
                return False

            old_policy_blob = None
            new_policy_blob = None
            if policy is not None:
                old_policy_blob = readfile(policy_path, MAX_POLICY_SIZE)
                policy["last_step"] = matched_step
                new_policy_blob = encrypt(
                    {"entries": {SAFETY_TOTP_NAME: policy}},
                    tier,
                    new_system_key,
                    new_pendrive_key,
                    password=new_password,
                )
                decrypt(
                    new_policy_blob,
                    tier,
                    new_system_key,
                    new_pendrive_key,
                    password=new_password,
                )

            rotation_backup = _rotation_backup_path(path)
            policy_rotation_backup = _rotation_policy_backup_path(path)
            delete(rotation_backup)
            delete(policy_rotation_backup)
            safe_write(rotation_backup, old_blob)
            if old_policy_blob is not None:
                safe_write(policy_rotation_backup, old_policy_blob)
            _write_rotation_journal(path, "prepared", old_policy_blob is not None)
            try:
                safe_write(path, new_blob)
                if new_policy_blob is not None:
                    safe_write(policy_path, new_policy_blob)
                _write_rotation_journal(path, "committed", old_policy_blob is not None)
            except Exception:
                try:
                    _recover_rotation(path)
                except Exception:
                    pass
                raise
            delete(rotation_backup)
            delete(policy_rotation_backup)
            delete(path + ".journal")
            for suffix in (".bak", ".journal", ".corrupt"):
                delete(path + suffix)
            return True


if __package__:
    from .crypto import (AuthenticationError, FormatError, FactorUnavailable, Factor, DeviceProvider, create_pendrive, open_pendrive, enroll_fido, open_fido, password_check)
else:
    from crypto import (AuthenticationError, FormatError, FactorUnavailable, Factor, DeviceProvider, create_pendrive, open_pendrive, enroll_fido, open_fido, password_check)
if __package__:
    from .vault import Session, create, inspect, new_recovery as _new_recovery, open_vault, recover
else:
    from vault import Session, create, inspect, new_recovery as _new_recovery, open_vault, recover
if __package__:
    from .portable import export_vault, read_export, import_bitwarden, restore_into, legacy_items
else:
    from portable import export_vault, read_export, import_bitwarden, restore_into, legacy_items
if __package__:
    from .password import generate_password, authenticator, code
else:
    from password import generate_password, authenticator, code


def _tier_name(tier):
    if type(tier) is int and tier in TIER_NAMES:
        return TIER_NAMES[tier].decode("ascii")
    return tier


class StoreVault:
    def __new__(cls, path, password, factors=(), device=None):
        return open_vault(path, password, factors, device)

    @staticmethod
    def create(path, tier, mode, password, daily, spares, recovery, device=None, kdf=None):
        return create(path, _tier_name(tier), mode, password, daily, spares,
                      recovery, device, kdf)


def create_vault(path, tier, mode, password, daily, spares, recovery, device=None, kdf=None):
    return StoreVault.create(path, tier, mode, password, daily, spares, recovery, device, kdf)


def new_recovery(tier):
    return _new_recovery(_tier_name(tier))


def update_vault(path, password, fn, *, factors=(), device=None):
    if not callable(fn):
        raise TypeError("fn must be callable")
    with StoreVault(path, password, factors, device) as store:
        return fn(store)


def inspect_vault(path):
    return inspect(path)


__all__ = [
    "VaultError", "AuthenticationError", "FormatError", "FactorUnavailable",
    "StoreVault", "Session", "Factor", "DeviceProvider",
    "TIER_NORMAL", "TIER_SAFETY", "TIER_CONFIDENTIAL",
    "create_vault", "open_vault", "update_vault", "inspect_vault",
    "create_pendrive", "open_pendrive", "enroll_fido", "open_fido",
    "new_recovery", "recover", "password_check", "generate_password",
    "authenticator", "code", "import_bitwarden", "read_export",
    "export_vault", "restore_into", "legacy_items",
]
