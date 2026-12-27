import argparse
import getpass
import json
import sys
import time
from pathlib import Path

if __package__:
    from .crypto import VaultError, create_pendrive, enroll_fido, open_fido, open_pendrive
else:
    from crypto import VaultError, create_pendrive, enroll_fido, open_fido, open_pendrive
if __package__:
    from .password import _audit, authenticator, code, generate_password
else:
    from password import _audit, authenticator, code, generate_password
if __package__:
    from .portable import export_vault, import_bitwarden, legacy_items, read_export, restore_into
else:
    from portable import export_vault, import_bitwarden, legacy_items, read_export, restore_into
if __package__:
    from .vault import TIERS, create, inspect, new_recovery, open_vault, recover
else:
    from vault import TIERS, create, inspect, new_recovery, open_vault, recover


def secret(prompt):
    return getpass.getpass(prompt + ": ")


def confirm_secret(prompt):
    value = secret(prompt)
    if secret("Confirm " + prompt.lower()) != value:
        raise VaultError("Passphrases do not match")
    return value


def _pendrive(label, new=False):
    path = Path(input(f"{label} keyfile path: ").strip())
    passphrase = confirm_secret("Keyfile passphrase") if new else secret("Keyfile passphrase")
    return (create_pendrive if new else open_pendrive)(path, passphrase)


def _token(descriptor=None):
    pin = lambda: secret("Security key PIN")
    touch = lambda: print("Touch your security key", flush=True)
    return enroll_fido(pin, touch) if descriptor is None else open_fido(descriptor, pin, touch)


def _enroll_group(mode, label):
    if mode == "none":
        return []
    print(f"Enroll {label}")
    if mode == "pendrive":
        return [_pendrive(label, True)]
    if mode == "fido2":
        return [_token()]
    return [_pendrive(label, True), _token()]


def _enroll(mode, tier):
    daily = ([[_pendrive("Daily", True)], [_token()]] if mode == "either"
             else [_enroll_group(mode, "Daily")])
    if mode == "either":
        choice = input("Recovery spare type (pendrive/fido2): ").strip()
        if choice not in ("pendrive", "fido2"):
            raise VaultError("Invalid spare type")
        spares = [_enroll_group(choice, "Spare")]
    else:
        spares = [_enroll_group(mode, "Spare")]
    recovery = new_recovery(tier)
    print("Store these recovery secrets offline in separate safe locations.")
    for i, value in enumerate(recovery, 1):
        print(f"Recovery secret {i}: {value}")
    for i, value in enumerate(recovery, 1):
        if secret(f"Retype recovery secret {i}") != value:
            raise VaultError("Recovery confirmation failed")
    return daily, spares, recovery


def _slot_factors(slot):
    return [_pendrive("Enrolled") if d["kind"] == "pendrive" else _token(d)
            for d in slot["factors"]]


def _factors(path, purpose="daily"):
    slots = [s for s in inspect(path)["slots"] if s["purpose"] == purpose]
    if len(slots) > 1:
        for number, slot in enumerate(slots, 1):
            print(number, ", ".join(d["kind"] + " " + d["id"][:8] for d in slot["factors"]))
        choice = int(input("Choose an enrolled key combination: ")) - 1
        if not 0 <= choice < len(slots):
            raise VaultError("Invalid combination")
        slot = slots[choice]
    else:
        slot = slots[0]
    return _slot_factors(slot)


def _daily(path):
    password = secret("Master passphrase")
    return password, _factors(path)


def _session(path):
    password, factors = _daily(path)
    return open_vault(path, password, factors)


def _fresh(path):
    print("Confirm access")
    return _daily(path)


def _create(args):
    password = confirm_secret("Master passphrase")
    daily, spares, recovery = _enroll(args.mode, args.tier)
    with create(args.vault, args.tier, args.mode, password, daily, spares, recovery):
        print("Vault created and verified")


def _run(args):
    if args.action == "create":
        return _create(args)
    if args.action == "generate":
        print(generate_password(args.length))
        return
    if args.action == "migrate":
        if __package__:
            from .api import unlock_key, VaultError as LegacyError
        else:
            from api import unlock_key, VaultError as LegacyError
        tier = {"normal": 1, "safety": 2, "confidential": 3}[args.tier]
        try:
            system = unlock_key(str(args.system), "system", secret("Legacy system key password"))
            pendrive = (unlock_key(str(args.pendrive), "pendrive", secret("Legacy pendrive key password"))
                        if args.pendrive else None)
            password = secret("Legacy vault password (optional for Normal)") or None
            totp = secret("Legacy TOTP code (if configured)") or None
            items = legacy_items(args.source, system, tier, pendrive, password, totp)
        except LegacyError as exc:
            raise VaultError(str(exc)) from None
        print(f"{len(items)} legacy entries ready to migrate")
        new = confirm_secret("New master passphrase")
        daily, spares, recovery = _enroll(args.mode, args.tier)
        with create(args.destination, args.tier, args.mode, new, daily, spares,
                    recovery, items=items) as migrated:
            if len(migrated.list()) != len(items):
                raise VaultError("Migration verification failed")
        print("Migrated into a separate verified vault")
        return
    if args.action == "recover":
        policy = inspect(args.vault)
        recovery = [secret(f"Recovery secret {i + 1}") for i in range(
                    2 if policy["tier"] == "confidential" else 1)]
        old_factors = _factors(args.vault, "recovery")
        password = confirm_secret("New master passphrase")
        daily, spares, codes = _enroll(policy["mode"], policy["tier"])
        with recover(args.vault, args.destination, recovery, old_factors, password,
                     daily, spares, codes):
            print("Recovered and verified")
        return
    with _session(args.vault) as vault:
        if args.action == "list":
            for item_id, item in vault.list(args.query).items():
                print(item_id, item["title"], item["type"])
        elif args.action == "add":
            item = {"title": input("Title: "), "type": "login",
                    "username": input("Username: "), "password": secret("Password"),
                    "notes": secret("Notes"), "totp": secret("TOTP URI or seed (optional)")}
            if item["totp"]:
                authenticator(item["totp"])
            print(vault.put(item))
        elif args.action in ("reveal", "totp"):
            password, factors = _fresh(args.vault)
            vault._fresh(password, factors)
            item = vault.reveal(args.item, password, factors)
            if args.action == "totp":
                value, remaining = code(item.get("totp", ""))
                print(value, f"({remaining}s)")
            else:
                print(json.dumps(item, indent=2, ensure_ascii=False))
        elif args.action == "delete":
            password, factors = _fresh(args.vault)
            vault.delete(args.item, password, factors)
        elif args.action == "edit":
            password, factors = _fresh(args.vault)
            vault._fresh(password, factors)
            item = vault.reveal(args.item, password, factors)
            title = input("New title (empty to retain): ")
            username = input("New username (empty to retain): ")
            changed = secret("New password (empty to retain)")
            if title:
                item["title"] = title
            if username:
                item["username"] = username
            if changed:
                item["password"] = changed
            vault.put(item, args.item, password, factors)
        elif args.action == "purge-history":
            password, factors = _fresh(args.vault)
            vault.purge_history(args.item, password, factors)
        elif args.action == "change-password":
            old = secret("Current master passphrase")
            groups = [_slot_factors(slot) for slot in inspect(args.vault)["slots"]
                      if slot["purpose"] == "daily"]
            vault.change_password(old, confirm_secret("New master passphrase"), groups)
        elif args.action == "transfer":
            password, factors = _fresh(args.vault)
            other, external = _daily(args.destination)
            with open_vault(args.destination, other, external) as destination:
                vault.transfer(destination, args.items or list(vault.list()), password, factors,
                               other, external)
        elif args.action == "restore":
            password, factors = _fresh(args.vault)
            if args.recovery:
                source_policy = inspect(args.source)
                source_password = [secret(f"Recovery secret {i + 1}") for i in range(
                    2 if source_policy["tier"] == "confidential" else 1)]
                source_factors = _factors(args.source, "recovery")
            else:
                source_password, source_factors = _daily(args.source)
            restore_into(vault, args.source, source_password, source_factors, password, factors,
                         recovery=args.recovery)
        elif args.action == "backup":
            password, factors = _fresh(args.vault)
            vault.backup(args.destination, password, factors)
        elif args.action == "export":
            password, factors = _fresh(args.vault)
            export_vault(vault, args.destination, password, factors, confirm_secret("Export passphrase"))
        elif args.action == "import":
            if args.format == "bitwarden":
                items, warnings = import_bitwarden(args.source)
                for warning in warnings:
                    print(warning)
            else:
                items = read_export(args.source, secret("Export passphrase"))
            print(f"{len(items)} entries ready to import")
            if input("Import all? (yes/no): ").strip() == "yes":
                vault.add_many(items)
        elif args.action == "audit":
            password, factors = _fresh(args.vault)
            vault._fresh(password, factors)
            print(json.dumps(_audit((key, vault._item(key)) for key in vault.list()), indent=2))
        elif args.action == "rotate":
            old, factors = _fresh(args.vault)
            new = confirm_secret("New master passphrase")
            mode = args.mode or inspect(args.vault)["mode"]
            daily, spares, recovery = _enroll(mode, vault.tier)
            with vault.rotate(args.destination, old, factors, new, daily, spares, recovery, mode):
                print("New vault created and verified")


def cli_main(argv=None):
    parser = argparse.ArgumentParser(prog="encrypter", description="Local encrypted vault")
    sub = parser.add_subparsers(dest="action", required=True)
    p = sub.add_parser("create")
    p.add_argument("vault")
    p.add_argument("--tier", choices=("normal", "safety", "confidential"), default="normal")
    p.add_argument("--mode", choices=("none", "pendrive", "fido2", "either", "both"), default="none")
    for name in ("list", "add", "reveal", "totp", "delete", "backup", "export",
                 "import", "audit", "rotate", "recover", "edit", "purge-history",
                 "change-password", "transfer", "restore"):
        p = sub.add_parser(name)
        p.add_argument("vault")
        if name == "list":
            p.add_argument("--query", default="")
        if name in ("reveal", "totp", "delete", "edit", "purge-history"):
            p.add_argument("item")
        if name in ("backup", "export", "rotate", "recover", "transfer"):
            p.add_argument("destination")
        if name == "transfer":
            p.add_argument("items", nargs="*")
        if name == "restore":
            p.add_argument("source")
            p.add_argument("--recovery", action="store_true")
        if name == "rotate":
            p.add_argument("--mode", choices=("none", "pendrive", "fido2", "either", "both"))
        if name == "import":
            p.add_argument("source")
            p.add_argument("--format", choices=("bitwarden", "encrypted"), default="bitwarden")
    p = sub.add_parser("generate")
    p.add_argument("--length", type=int, default=24)
    p = sub.add_parser("migrate")
    p.add_argument("source")
    p.add_argument("destination")
    p.add_argument("system", help="Legacy encrypted system keyfile")
    p.add_argument("--pendrive", help="Legacy encrypted pendrive keyfile")
    p.add_argument("--tier", choices=("normal", "safety", "confidential"), required=True)
    p.add_argument("--mode", choices=("none", "pendrive", "fido2", "either", "both"), required=True)
    try:
        _run(parser.parse_args(argv))
    except (VaultError, OSError, ValueError) as exc:
        parser.exit(1, f"Encrypter: {exc}\n")
    except (KeyboardInterrupt, EOFError):
        parser.exit(1, "Canceled\n")



if __name__ == "__main__":
    cli_main()
