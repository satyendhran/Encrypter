import json
import secrets
import struct

from nacl import bindings

if __package__:
    from .config import (
        EXPORT_HDR,
        EXPORT_HDR_LEN,
        EXPORT_MAGIC,
        EXPORT_VERSION,
        MAX_VAULT_SIZE,
    )
    from .crypto import VaultError, check_kdf_cons, check_password, wrap_key
    from .files import readfile, safe_write
    from .password import totp_settings
    from .vault import validate_entries
else:
    from config import (
        EXPORT_HDR,
        EXPORT_HDR_LEN,
        EXPORT_MAGIC,
        EXPORT_VERSION,
        MAX_VAULT_SIZE,
    )
    from crypto import VaultError, check_kdf_cons, check_password, wrap_key
    from files import readfile, safe_write
    from password import totp_settings
    from vault import validate_entries


def export_entries(store, path, passphrase):
    if __package__:
        from . import crypto
    else:
        import crypto

    check_password(passphrase)
    ops, mem = crypto.KDF_OPS, crypto.KDF_MEM
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(24)
    header = (
        struct.pack(EXPORT_HDR, EXPORT_MAGIC, EXPORT_VERSION, ops, mem) + salt + nonce
    )
    payload = json.dumps(
        {"entries": {n: store.get(n) for n in store.names()}}, separators=(",", ":")
    ).encode()
    ct = bindings.crypto_aead_xchacha20poly1305_ietf_encrypt(
        payload, header, nonce, wrap_key(passphrase.encode(), salt, ops, mem)
    )
    safe_write(path, header + ct)


def read_export(path, passphrase):
    try:
        blob = readfile(path, MAX_VAULT_SIZE)
    except ValueError:
        raise VaultError("Export file is too large") from None
    if len(blob) < EXPORT_HDR_LEN + 16 + 24 + 16:
        raise VaultError("Not a valid export file")
    magic, ver, ops, mem = struct.unpack(EXPORT_HDR, blob[:EXPORT_HDR_LEN])
    if magic != EXPORT_MAGIC or ver != EXPORT_VERSION:
        raise VaultError("Not a valid export file")
    check_kdf_cons(ops, mem)
    off = EXPORT_HDR_LEN
    salt, nonce = blob[off : off + 16], blob[off + 16 : off + 40]
    header = blob[: off + 40]
    try:
        payload = bindings.crypto_aead_xchacha20poly1305_ietf_decrypt(
            blob[off + 40 :],
            header,
            nonce,
            wrap_key(passphrase.encode(), salt, ops, mem),
        )
    except Exception:
        raise VaultError("Wrong passphrase or corrupted export") from None
    try:
        data = json.loads(payload)
    except ValueError:
        raise VaultError("Corrupted export") from None
    validate_entries(data)
    return data


def clean_totp(value, config=None):
    if not value:
        return None
    try:
        settings = {"secret": value}
        if isinstance(config, dict):
            settings.update(config)
        return totp_settings(settings)
    except (TypeError, ValueError):
        return None


def merge(store, entries, overwrite):
    added = skipped = 0
    for name, entry in entries.items():
        if name in store and not overwrite:
            skipped += 1
            continue
        store.set(
            name,
            entry.get("user", ""),
            entry.get("password", ""),
            totp=clean_totp(entry.get("totp"), entry.get("totp_config")),
            notes=entry.get("notes"),
        )
        added += 1
    return added, skipped


def import_entries(store, path, passphrase, overwrite=False):
    data = read_export(path, passphrase)
    return merge(store, data["entries"], overwrite)


def import_json(store, path, overwrite=False):
    try:
        raw = readfile(path, MAX_VAULT_SIZE)
        doc = json.loads(raw)
    except (ValueError, OSError):
        raise VaultError("Not a valid Bitwarden JSON export") from None
    if not isinstance(doc, dict) or not isinstance(doc.get("items"), list):
        raise VaultError("Not a valid Bitwarden JSON export")
    if doc.get("encrypted"):
        raise VaultError("Encrypted Bitwarden exports are not supported")

    entries, seen = {}, set()
    for item in doc["items"]:
        login = item.get("login") if isinstance(item, dict) else None
        if not isinstance(login, dict):
            continue
        name = str(item.get("name") or "unnamed")[:240]
        unique, n = name, 1
        while unique in seen or (
            unique in store and not overwrite and unique not in entries
        ):
            n += 1
            unique = f"{name} ({n})"
        seen.add(unique)
        entries[unique] = {
            "user": login.get("username") or "",
            "password": login.get("password") or "",
            "totp": login.get("totp") or None,
            "notes": item.get("notes") or None,
        }
    return merge(store, entries, overwrite)
