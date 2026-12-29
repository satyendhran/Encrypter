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


class Canceled(VaultError):
    pass


class Desktop:
    def __init__(self, root):
        self.root = root
        self.session = None
        self.path = None
        self._last_tick = time.time()
        self._recovery_clipboard = None
        self._recovery_clipboard_timer = None
        root.title("Encrypter 2.0")
        root.geometry("920x560")
        root.minsize(720, 450)
        root.protocol("WM_DELETE_WINDOW", self.close)
        style = ttk.Style(root)
        style.theme_use("clam")
        style.configure("TFrame", background="#141a24")
        style.configure("TLabel", background="#141a24", foreground="#edf2f7")
        style.configure("Title.TLabel", font=("TkDefaultFont", 19, "bold"))
        style.configure("TButton", padding=8)
        style.configure("Treeview", rowheight=30, background="#202938",
                        fieldbackground="#202938", foreground="#edf2f7")
        style.map("Treeview", background=[("selected", "#38567a")])
        base = ttk.Frame(root, padding=24)
        base.pack(fill="both", expand=True)
        header = ttk.Frame(base)
        header.pack(fill="x")
        ttk.Label(header, text="Encrypter", style="Title.TLabel").pack(side="left")
        self.status = ttk.Label(header, text="Locked")
        self.status.pack(side="right")
        bar = ttk.Frame(base)
        bar.pack(fill="x", pady=18)
        for name, action in (("New vault", self.new), ("Open vault", self.open),
                             ("Lock", self.lock), ("Add", self.add),
                             ("Reveal", self.reveal), ("TOTP", self.totp),
                             ("Delete", self.delete), ("Backup", self.backup),
                             ("Import", self.import_items)):
            ttk.Button(bar, text=name, command=lambda f=action: self.run(f)).pack(side="left", padx=3)
        additional = ttk.Frame(base)
        additional.pack(fill="x", pady=(0, 10))
        for name, action in (("Edit", self.edit), ("Audit", self.audit), ("Encrypted export", self.export)):
            ttk.Button(additional, text=name, command=lambda f=action: self.run(f)).pack(side="left", padx=3)
        self.query = tk.StringVar()
        ttk.Entry(base, textvariable=self.query).pack(fill="x", pady=(0, 10))
        self.query.trace_add("write", lambda *_: self.run(self.refresh))
        self.tree = ttk.Treeview(base, columns=("title", "type"), show="headings", selectmode="browse")
        self.tree.heading("title", text="Title")
        self.tree.heading("type", text="Type")
        self.tree.column("title", width=430)
        self.tree.column("type", width=120)
        self.tree.pack(fill="both", expand=True)
        self.root.after(500, self.tick)

    def run(self, action):
        try:
            action()
        except Canceled:
            pass
        except (VaultError, OSError, ValueError) as exc:
            messagebox.showerror("Encrypter", str(exc), parent=self.root)

    def ask(self, text, hidden=False):
        result = simpledialog.askstring("Encrypter", text, show="*" if hidden else None,
                                        parent=self.root)
        if result is None:
            raise Canceled("Canceled")
        return result

    def strong(self, label):
        value = self.ask(label, True)
        if self.ask("Confirm " + label, True) != value:
            raise VaultError("Passphrases do not match")
        return value

    def file(self, title, new=False):
        path = (filedialog.asksaveasfilename if new else filedialog.askopenfilename)(
            parent=self.root, title=title)
        if not path:
            raise Canceled("Canceled")
        return Path(path)

    def usb(self, new=False):
        path = self.file("Pendrive keyfile", new)
        password = self.strong("Keyfile passphrase") if new else self.ask("Keyfile passphrase", True)
        return (create_pendrive if new else open_pendrive)(path, password)

    def token(self, descriptor=None):
        pin = lambda: self.ask("Security key PIN", True)
        presence = lambda: messagebox.showinfo("Security key", "Touch your security key", parent=self.root)
        return enroll_fido(pin, presence) if descriptor is None else open_fido(descriptor, pin, presence)

    def collect(self, path):
        password = self.ask("Master passphrase", True)
        slots = [slot for slot in inspect(path)["slots"] if slot["purpose"] == "daily"]
        if len(slots) > 1:
            options = "\n".join(f"{i + 1}. " + ", ".join(x["kind"] for x in slot["factors"])
                                for i, slot in enumerate(slots))
            number = self.ask("Choose key combination\n" + options)
            index = int(number) - 1
            if not 0 <= index < len(slots):
                raise VaultError("Invalid key combination")
            slot = slots[index]
        else:
            slot = slots[0]
        factors = [self.usb() if desc["kind"] == "pendrive" else self.token(desc)
                   for desc in slot["factors"]]
        return password, factors

    def _clipboard_sequence(self):
        if sys.platform != "win32":
            return None
        import ctypes
        from ctypes import wintypes
        sequence = ctypes.WinDLL("user32").GetClipboardSequenceNumber
        sequence.restype = wintypes.DWORD
        return sequence() or None

    def _copy_windows_recovery(self, value):
        import ctypes
        from ctypes import wintypes

        user = ctypes.WinDLL("user32", use_last_error=True)
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        user.OpenClipboard.argtypes = [wintypes.HWND]
        user.OpenClipboard.restype = wintypes.BOOL
        user.EmptyClipboard.restype = wintypes.BOOL
        user.CloseClipboard.restype = wintypes.BOOL
        user.RegisterClipboardFormatW.argtypes = [wintypes.LPCWSTR]
        user.RegisterClipboardFormatW.restype = wintypes.UINT
        user.SetClipboardData.argtypes = [wintypes.UINT, ctypes.c_void_p]
        user.SetClipboardData.restype = ctypes.c_void_p
        kernel.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
        kernel.GlobalAlloc.restype = ctypes.c_void_p
        kernel.GlobalLock.argtypes = [ctypes.c_void_p]
        kernel.GlobalLock.restype = ctypes.c_void_p
        kernel.GlobalUnlock.argtypes = [ctypes.c_void_p]
        kernel.GlobalUnlock.restype = wintypes.BOOL
        kernel.GlobalFree.argtypes = [ctypes.c_void_p]
        kernel.GlobalFree.restype = ctypes.c_void_p

        def publish(format_id, data):
            allocation = kernel.GlobalAlloc(0x0002, len(data))
            if not allocation:
                raise VaultError("Clipboard allocation failed")
            try:
                pointer = kernel.GlobalLock(allocation)
                if not pointer:
                    raise VaultError("Clipboard allocation could not be opened")
                try:
                    ctypes.memmove(pointer, data, len(data))
                finally:
                    kernel.GlobalUnlock(allocation)
                if not user.SetClipboardData(format_id, allocation):
                    raise VaultError("Clipboard copy failed")
                allocation = None  # Windows owns the published buffer.
            finally:
                if allocation:
                    kernel.GlobalFree(allocation)

        if not user.OpenClipboard(self.root.winfo_id()):
            raise VaultError("The clipboard is busy. Try Copy again.")
        try:
            if not user.EmptyClipboard():
                raise VaultError("Could not open the clipboard for copying")
            try:
                # Publish the privacy flags and text in the same clipboard operation.
                for name in ("ExcludeClipboardContentFromMonitorProcessing",
                             "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"):
                    format_id = user.RegisterClipboardFormatW(name)
                    if not format_id:
                        raise VaultError("Clipboard privacy controls are unavailable")
                    publish(format_id, bytes(4))
                publish(13, value.encode("utf-16-le") + b"\x00\x00")
            except BaseException:
                user.EmptyClipboard()
                raise
        finally:
            user.CloseClipboard()

    def _clear_recovery_clipboard(self):
        if self._recovery_clipboard_timer is not None:
            try:
                self.root.after_cancel(self._recovery_clipboard_timer)
            except tk.TclError:
                pass
            self._recovery_clipboard_timer = None
        copied = self._recovery_clipboard
        self._recovery_clipboard = None
        if copied is None:
            return
        value, sequence = copied
        try:
            if sequence is not None and self._clipboard_sequence() != sequence:
                return
            if self.root.clipboard_get() == value:
                self.root.clipboard_clear()
        except tk.TclError:
            pass

    def _copy_recovery(self, value):
        self._clear_recovery_clipboard()
        if sys.platform == "win32":
            self._copy_windows_recovery(value)
        else:
            self.root.clipboard_clear()
            self.root.clipboard_append(value)
            self.root.update_idletasks()
        self._recovery_clipboard = (value, self._clipboard_sequence())
        self._recovery_clipboard_timer = self.root.after(60000, self._clear_recovery_clipboard)

    def show_recovery(self, codes):
        dialog = tk.Toplevel(self.root)
        dialog.title("Recovery keys")
        dialog.transient(self.root)
        dialog.resizable(False, False)
        panel = ttk.Frame(dialog, padding=20)
        panel.pack(fill="both", expand=True)
        ttk.Label(panel, text="Save your recovery keys", style="Title.TLabel").pack(anchor="w")
        ttk.Label(panel, text="Copy each key separately and store it offline in a safe location.",
                  wraplength=460).pack(anchor="w", pady=(8, 14))
        status = ttk.Label(panel, text="")

        def copy_key(value, index):
            try:
                self._copy_recovery(value)
                status.configure(text=f"Recovery key {index} copied for up to 60 seconds.")
            except (VaultError, tk.TclError) as exc:
                status.configure(text=str(exc))
            return "break"

        for index, value in enumerate(codes, 1):
            ttk.Label(panel, text=f"Recovery key {index}").pack(anchor="w", pady=(8, 4))
            row = ttk.Frame(panel)
            row.pack(fill="x")
            entry = ttk.Entry(row, width=50, exportselection=False)
            entry.insert(0, value)
            entry.configure(state="readonly")
            entry.pack(side="left", fill="x", expand=True)
            entry.bind("<<Copy>>", lambda _, key=value, number=index: copy_key(key, number))
            ttk.Button(row, text="Copy", command=lambda key=value, number=index:
                       copy_key(key, number)).pack(side="left", padx=(8, 0))
        status.pack(anchor="w", pady=(12, 8))
        if sys.platform != "win32":
            ttk.Label(panel, text="Clipboard managers may keep copies. Use a trusted clipboard.",
                      wraplength=460).pack(anchor="w", pady=(0, 8))
        accepted = False

        def proceed():
            nonlocal accepted
            accepted = True
            dialog.destroy()

        controls = ttk.Frame(panel)
        controls.pack(fill="x", pady=(12, 0))
        ttk.Button(controls, text="Cancel", command=dialog.destroy).pack(side="left")
        ttk.Button(controls, text="I've saved my keys", command=proceed).pack(side="right")
        dialog.protocol("WM_DELETE_WINDOW", dialog.destroy)
        dialog.grab_set()
        dialog.wait_window()
        if not accepted:
            self._clear_recovery_clipboard()
            raise Canceled("Recovery enrollment canceled")

    def new(self):
        path = self.file("Create encrypted vault", True)
        tier = self.ask("Tier (normal, safety, confidential)").strip().lower()
        mode = self.ask("External mode (none, pendrive, fido2, either, both)").strip().lower()
        if tier not in TIERS or mode not in ("none", "pendrive", "fido2", "either", "both"):
            raise VaultError("Invalid tier or external mode")
        if tier != "normal" and mode == "none":
            raise VaultError("An external key is required")
        self.lock()
        password = self.strong("Master passphrase")

        def enroll(selected, label):
            messagebox.showinfo("Enrollment", f"Connect {label} key", parent=self.root)
            if selected == "none":
                return []
            if selected == "pendrive":
                return [self.usb(True)]
            if selected == "fido2":
                return [self.token()]
            return [self.usb(True), self.token()]

        daily = ([enroll("pendrive", "daily"), enroll("fido2", "daily")] if mode == "either"
                 else [enroll(mode, "daily")])
        spare_mode = self.ask("Spare type (pendrive or fido2)") if mode == "either" else mode
        if mode == "either" and spare_mode not in ("pendrive", "fido2"):
            raise VaultError("Invalid spare type")
        spares = [enroll(spare_mode, "spare")]
        codes = new_recovery(tier)
        try:
            self.show_recovery(codes)
            for index, value in enumerate(codes, 1):
                if self.ask(f"Retype recovery secret {index}", True) != value:
                    raise VaultError("Recovery confirmation failed")
        finally:
            self._clear_recovery_clipboard()
        session = create(path, tier, mode, password, daily, spares, codes)
        self.lock()
        self.path, self.session = path, session
        self.refresh()

    def open(self):
        path = self.file("Open encrypted vault")
        password, factors = self.collect(path)
        session = open_vault(path, password, factors)
        self.lock()
        self.path, self.session = path, session
        self.refresh()

    def active(self):
        if self.session is None:
            raise VaultError("Open a vault first")
        return self.session

    def selected(self):
        selection = self.tree.selection()
        if not selection:
            raise VaultError("Select an item")
        return selection[0]

    def refresh(self):
        for item in self.tree.get_children():
            self.tree.delete(item)
        if self.session:
            for item_id, value in self.session.list(self.query.get()).items():
                self.tree.insert("", "end", iid=item_id, values=(value["title"], value["type"]))
            self.status.configure(text=self.session.tier.capitalize() + " · Unlocked")

    def add(self):
        session = self.active()
        item = {"type": "login", "title": self.ask("Title"), "username": self.ask("Username"),
                "password": self.ask("Password (leave empty to generate)", True),
                "totp": self.ask("TOTP URI or seed (optional)", True),
                "notes": self.ask("Notes (optional)", True)}
        if not item["password"]:
            item["password"] = generate_password()
        if item["totp"]:
            authenticator(item["totp"])
        session.put(item)
        self.refresh()

    def reveal(self):
        session = self.active()
        item_id = self.selected()
        password, factors = self.collect(self.path)
        session._fresh(password, factors)
        item = session.reveal(item_id, password, factors)
        dialog = tk.Toplevel(self.root)
        dialog.title(item["title"])
        dialog.transient(self.root)
        dialog.grab_set()
        ttk.Label(dialog, text="Username").pack(padx=18, pady=5)
        ttk.Label(dialog, text=item.get("username", "")).pack(padx=18)
        ttk.Label(dialog, text="Password").pack(padx=18, pady=5)
        ttk.Label(dialog, text=item.get("password", "")).pack(padx=18)
        ttk.Button(dialog, text="Close", command=dialog.destroy).pack(pady=14)
        dialog.after(10000, lambda: dialog.destroy() if dialog.winfo_exists() else None)

    def edit(self):
        session, item_id = self.active(), self.selected()
        password, factors = self.collect(self.path)
        session._fresh(password, factors)
        item = session.reveal(item_id, password, factors)
        for key in ("title", "username", "password", "notes", "totp"):
            value = self.ask(f"New {key} (empty to keep existing)", key in ("password", "notes", "totp"))
            if value:
                if key == "totp":
                    authenticator(value)
                item[key] = value
        session.put(item, item_id, password, factors)
        self.refresh()

    def audit(self):
        session = self.active()
        password, factors = self.collect(self.path)
        session._fresh(password, factors)
        result = _audit((key, session._item(key)) for key in session.list())
        names = session.list()
        weak = [names[key]["title"] for key in result["weak"]]
        reused = [", ".join(names[key]["title"] for key in group) for group in result["reused"]]
        messagebox.showinfo("Vault health", "Weak passwords\n" + ("\n".join(weak) or "None") +
                            "\n\nReused passwords\n" + ("\n".join(reused) or "None"), parent=self.root)

    def export(self):
        session = self.active()
        destination = self.file("Encrypted export", True)
        password, factors = self.collect(self.path)
        passphrase = self.strong("Export passphrase")
        export_vault(session, destination, password, factors, passphrase)
        messagebox.showinfo("Export", "Encrypted export saved", parent=self.root)

    def totp(self):
        session = self.active()
        item_id = self.selected()
        password, factors = self.collect(self.path)
        session._fresh(password, factors)
        value, remaining = code(session.reveal(item_id, password, factors).get("totp", ""))
        dialog = tk.Toplevel(self.root)
        dialog.title("Authenticator")
        dialog.transient(self.root)
        ttk.Label(dialog, text=value, style="Title.TLabel").pack(padx=35, pady=15)
        ttk.Label(dialog, text=f"Expires in {remaining}s").pack(pady=8)
        dialog.after(remaining * 1000, lambda: dialog.destroy() if dialog.winfo_exists() else None)

    def delete(self):
        session, item_id = self.active(), self.selected()
        if messagebox.askyesno("Delete", "Delete selected item?", parent=self.root):
            password, factors = self.collect(self.path)
            session.delete(item_id, password, factors)
            self.refresh()

    def backup(self):
        session = self.active()
        destination = self.file("Encrypted backup", True)
        password, factors = self.collect(self.path)
        session.backup(destination, password, factors)

    def import_items(self):
        session = self.active()
        source = self.file("Bitwarden JSON")
        items, warnings = import_bitwarden(source)
        if messagebox.askyesno("Import", f"Import {len(items)} entries?\n" +
                               "\n".join(warnings[:10]), parent=self.root):
            session.add_many(items)
            self.refresh()

    def tick(self):
        now = time.time()
        if self.session:
            if now - self._last_tick > 10 or self.session.expired() or self._desktop_locked():
                self.lock()
        self._last_tick = now
        self.root.after(500, self.tick)

    @staticmethod
    def _desktop_locked():
        if sys.platform != "win32":
            return False
        import ctypes
        from ctypes import wintypes
        user = ctypes.WinDLL("user32", use_last_error=True)
        user.OpenInputDesktop.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        user.OpenInputDesktop.restype = wintypes.HANDLE
        user.CloseDesktop.argtypes = [wintypes.HANDLE]
        handle = user.OpenInputDesktop(0, False, 0x0001)
        if not handle:
            return True
        try:
            name = ctypes.create_unicode_buffer(128)
            size = wintypes.DWORD()
            user.GetUserObjectInformationW.argtypes = [wintypes.HANDLE, ctypes.c_int,
                                                      ctypes.c_void_p, wintypes.DWORD,
                                                      ctypes.POINTER(wintypes.DWORD)]
            result = user.GetUserObjectInformationW(handle, 2, name,
                                                    ctypes.sizeof(name), ctypes.byref(size))
            return not result or name.value.casefold() != "default"
        finally:
            user.CloseDesktop(handle)

    def lock(self):
        self._clear_recovery_clipboard()
        if self.session:
            self.session.close()
            self.session = None
        for widget in self.root.winfo_children():
            if isinstance(widget, tk.Toplevel):
                widget.destroy()
        self.status.configure(text="Locked")
        self.refresh()

    def close(self):
        self.lock()
        self.root.destroy()


def desktop_main():
    global tk, filedialog, messagebox, simpledialog, ttk
    import tkinter as tk
    from tkinter import filedialog, messagebox, simpledialog, ttk
    root = tk.Tk()
    Desktop(root)
    root.mainloop()

def main():
    if len(sys.argv) > 1:
        cli_main()
    else:
        desktop_main()


if __name__ == "__main__":
    main()
