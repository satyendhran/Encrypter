import base64
import binascii
import ctypes
import gc
import hashlib
import hmac
import json
import os
import secrets
import struct
import sys
import unicodedata
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from nacl import bindings, pwhash
from nacl.exceptions import CryptoError

if __package__:
    from .config import (
        KEY_BLOB_LEN,
        KEY_HDR,
        KEY_HDR_LEN,
        KEY_LABELS,
        KEY_LEN,
        KEY_MAGIC,
        KEY_NONCE_LEN,
        KEY_SALT_LEN,
        KEY_VERSION,
        MIN_PW_LEN,
        MIN_PW_UNIQUE,
    )
    from .config import VaultError, AuthenticationError, FormatError, FactorUnavailable, V2_MAX_SIZE, V2_KEY_SIZE, V2_SUITE, V2_MIN_MEMORY, V2_DEFAULT_MEMORY, V2_MAX_MEMORY, MAX_ENTRY_SIZE, MAX_ENTRIES
    from .files import file_lock, readfile, safe_write, read, write
else:
    from config import (
        KEY_BLOB_LEN,
        KEY_HDR,
        KEY_HDR_LEN,
        KEY_LABELS,
        KEY_LEN,
        KEY_MAGIC,
        KEY_NONCE_LEN,
        KEY_SALT_LEN,
        KEY_VERSION,
        MIN_PW_LEN,
        MIN_PW_UNIQUE,
    )
    from config import VaultError, AuthenticationError, FormatError, FactorUnavailable, V2_MAX_SIZE, V2_KEY_SIZE, V2_SUITE, V2_MIN_MEMORY, V2_DEFAULT_MEMORY, V2_MAX_MEMORY, MAX_ENTRY_SIZE, MAX_ENTRIES
    from files import file_lock, readfile, safe_write, read, write

KDF_OPS = pwhash.argon2id.OPSLIMIT_MODERATE
KDF_MEM = pwhash.argon2id.MEMLIMIT_MODERATE


def wipe(buffer):
    if isinstance(buffer, bytearray):
        if len(buffer):
            ctypes.memset(
                ctypes.addressof(ctypes.c_char.from_buffer(buffer)), 0, len(buffer)
            )
        gc.collect()


def clear(buffer):
    if isinstance(buffer, bytearray):
        wipe(buffer)
    elif isinstance(buffer, dict):
        for key in list(buffer):
            clear(buffer[key])
            del buffer[key]
    elif isinstance(buffer, list):
        for item in buffer:
            clear(item)
        buffer.clear()
    gc.collect()


def check_password(password):
    if not isinstance(password, str):
        raise VaultError("Password must be text")
    if len(password) < MIN_PW_LEN:
        raise VaultError("Password too short")
    if len(set(password)) < MIN_PW_UNIQUE:
        raise VaultError("Password not unique")
    return True


pw_constraint = check_password


def wrap_key(password, salt, ops, mem):
    return pwhash.argon2id.kdf(KEY_LEN, password, salt, opslimit=ops, memlimit=mem)


def check_kdf_cons(ops, mem):
    if not (pwhash.argon2id.OPSLIMIT_MIN <= ops <= pwhash.argon2id.OPSLIMIT_SENSITIVE):
        raise VaultError("Keyfile parameters out of range")
    if not (pwhash.argon2id.MEMLIMIT_MIN <= mem <= pwhash.argon2id.MEMLIMIT_SENSITIVE):
        raise VaultError("Keyfile parameters out of range")


def seal_key(raw, label, password):
    if label not in KEY_LABELS:
        raise VaultError("Invalid key label")
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != KEY_LEN:
        raise VaultError("Invalid key material")
    check_password(password)
    salt = secrets.token_bytes(KEY_SALT_LEN)
    nonce = secrets.token_bytes(KEY_NONCE_LEN)
    header = (
        struct.pack(KEY_HDR, KEY_MAGIC, KEY_VERSION, KDF_OPS, KDF_MEM) + salt + nonce
    )
    ct = bindings.crypto_aead_xchacha20poly1305_ietf_encrypt(
        bytes(raw),
        header + label.encode(),
        nonce,
        wrap_key(password.encode(), salt, KDF_OPS, KDF_MEM),
    )
    return header + ct


def open_key(blob, label, password):
    if label not in KEY_LABELS:
        raise VaultError("Invalid key label")
    if not isinstance(blob, (bytes, bytearray)) or len(blob) != KEY_BLOB_LEN:
        raise VaultError("Not a valid keyfile")
    if not isinstance(password, str):
        raise VaultError("Password must be text")
    magic, ver, ops, mem = struct.unpack(KEY_HDR, blob[:KEY_HDR_LEN])
    if magic != KEY_MAGIC or ver != KEY_VERSION:
        raise VaultError("Not a valid keyfile")
    check_kdf_cons(ops, mem)
    off = KEY_HDR_LEN
    salt = blob[off : off + KEY_SALT_LEN]
    nonce = blob[off + KEY_SALT_LEN : off + KEY_SALT_LEN + KEY_NONCE_LEN]
    header = blob[: off + KEY_SALT_LEN + KEY_NONCE_LEN]
    ct = blob[len(header) :]
    try:
        return bindings.crypto_aead_xchacha20poly1305_ietf_decrypt(
            ct,
            header + label.encode(),
            nonce,
            wrap_key(password.encode(), salt, ops, mem),
        )
    except CryptoError:
        raise VaultError("Wrong password or corrupted keyfile") from None


def read_key(path):
    try:
        return readfile(path, KEY_BLOB_LEN)
    except FileNotFoundError:
        raise VaultError("Key file not found") from None
    except (OSError, ValueError):
        raise VaultError("Not a valid keyfile") from None


def create_key(path, label, password, raw=None):
    if label not in KEY_LABELS:
        raise VaultError("Invalid key label")
    check_password(password)
    dirname = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(dirname):
        raise VaultError("Not a valid keyfile")
    if raw is not None and len(raw) != KEY_LEN:
        raise VaultError("Not a valid keyfile")
    with file_lock(path):
        if os.path.exists(path):
            raise VaultError("Key file already exists")
        key = bytearray(raw if raw is not None else secrets.token_bytes(KEY_LEN))
        try:
            safe_write(path, seal_key(key, label, password))
        finally:
            wipe(key)


def unlock_key(path, label, password):
    return open_key(read_key(path), label, password)


def rewrap_key(path, label, old_password, new_password):
    check_password(new_password)
    with file_lock(path):
        blob = read_key(path)
        raw = bytearray(open_key(blob, label, old_password))
        try:
            new_blob = seal_key(raw, label, new_password)
            check = bytearray(open_key(new_blob, label, new_password))
            try:
                if not hmac.compare_digest(bytes(check), bytes(raw)):
                    raise VaultError("Password not changed") from None
            finally:
                wipe(check)
            safe_write(path, new_blob)
        finally:
            wipe(raw)


def recovery_check(label, raw):
    return hashlib.sha256(b"recovery|" + label.encode() + b"|" + bytes(raw)).digest()[
        :4
    ]


def export_recovery(path, label, password):
    raw = bytearray(unlock_key(path, label, password))
    try:
        payload = bytes(raw) + recovery_check(label, raw)
    finally:
        wipe(raw)
    text = base64.b32encode(payload).decode().rstrip("=")
    return "-".join(text[i : i + 5] for i in range(0, len(text), 5))


def key_from_recovery(path, label, code, new_password):
    text = "".join(code.split()).replace("-", "").upper()
    try:
        payload = base64.b32decode(text + "=" * (-len(text) % 8))
    except ValueError:
        raise VaultError("Invalid recovery code") from None
    if len(payload) != KEY_LEN + 4:
        raise VaultError("Invalid recovery code")
    raw, checksum = payload[:KEY_LEN], payload[KEY_LEN:]
    if not hmac.compare_digest(checksum, recovery_check(label, raw)):
        raise VaultError("Invalid recovery code")
    create_key(path, label, new_password, raw=raw)


MAX_SIZE = V2_MAX_SIZE
MAX_RECORD = MAX_ENTRY_SIZE
MAX_ITEMS = MAX_ENTRIES
KEY_SIZE = V2_KEY_SIZE
SUITE = V2_SUITE
DEFAULT_MEMORY = V2_DEFAULT_MEMORY
MIN_MEMORY = V2_MIN_MEMORY
MAX_MEMORY = V2_MAX_MEMORY


def encode(data):
    return base64.b64encode(data).decode("ascii")


def decode(value, size=None, maximum=MAX_SIZE):
    if not isinstance(value, str) or len(value) > (maximum + 2) // 3 * 4:
        raise FormatError("Invalid encoded data")
    try:
        data = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        raise FormatError("Invalid encoded data") from None
    if len(data) > maximum or (size is not None and len(data) != size):
        raise FormatError("Invalid data length")
    return data


def random_key():
    return secrets.token_bytes(KEY_SIZE)


def identifier():
    return secrets.token_hex(16)


def canonical(data):
    try:
        return json.dumps(data, ensure_ascii=False, sort_keys=True,
                          separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, UnicodeError, RecursionError):
        raise FormatError("Invalid document") from None


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise FormatError("Duplicate field")
        result[key] = value
    return result


def parse(data, maximum=MAX_SIZE):
    if len(data) > maximum:
        raise FormatError("Document is too large")
    try:
        return json.loads(data, object_pairs_hook=_unique_pairs,
                          parse_constant=lambda _: (_ for _ in ()).throw(FormatError("Invalid number")))
    except (ValueError, UnicodeError, RecursionError):
        raise FormatError("Invalid document") from None


def fields(value, required):
    if not isinstance(value, dict) or set(value) != set(required):
        raise FormatError("Invalid fields")


def password_check(password):
    if not isinstance(password, str):
        raise VaultError("Passphrase must be text")
    normalized = unicodedata.normalize("NFC", password)
    if len(normalized) < 16 or len(normalized.encode("utf-8")) > 1024:
        raise VaultError("Use a passphrase of at least 16 characters")
    if len(set(normalized)) < 6 or normalized.casefold() in {
        "passwordpassword", "1234567890123456", "abcdefghijklmnop",
        "abcdefabcdefabcdef", "password12345678",
    }:
        raise VaultError("Choose a less predictable passphrase")


def new_kdf(memory=DEFAULT_MEMORY, iterations=3):
    result = {"algorithm": "argon2id13", "salt": encode(secrets.token_bytes(16)),
              "memory": memory, "iterations": iterations}
    validate_kdf(result)
    return result


def validate_kdf(params):
    fields(params, ("algorithm", "salt", "memory", "iterations"))
    if params["algorithm"] != "argon2id13":
        raise FormatError("Unsupported KDF")
    if type(params["memory"]) is not int or not MIN_MEMORY <= params["memory"] <= MAX_MEMORY:
        raise FormatError("Invalid KDF memory")
    if type(params["iterations"]) is not int or not 2 <= params["iterations"] <= 6:
        raise FormatError("Invalid KDF iterations")
    decode(params["salt"], 16)


def derive_password(password, params):
    validate_kdf(params)
    if not isinstance(password, str):
        raise AuthenticationError("Invalid passphrase")
    text = unicodedata.normalize("NFC", password).encode("utf-8")
    if not text or len(text) > 1024:
        raise AuthenticationError("Invalid passphrase")
    try:
        return pwhash.argon2id.kdf(KEY_SIZE, text, decode(params["salt"], 16),
                                 opslimit=params["iterations"], memlimit=params["memory"])
    except (ValueError, RuntimeError):
        raise VaultError("Unable to derive key") from None


def _expand(key, salt, label, length=32):
    return HKDF(algorithm=SHA256(), length=length, salt=salt, info=label).derive(key)


def factor_keys(parts, context):
    if not parts or any(len(x) != KEY_SIZE for x in parts):
        raise AuthenticationError("Required factor missing")
    salt = hashlib.sha256(context).digest()
    material = b"".join(parts)
    return (_expand(material, salt, b"encrypter2/slot/aes"),
            _expand(material, salt, b"encrypter2/slot/xchacha"))


def pair():
    return random_key(), random_key()


def _record_keys(keys, context):
    if len(keys) != 2 or any(len(key) != KEY_SIZE for key in keys):
        raise AuthenticationError("Invalid keys")
    return (_expand(keys[0], context, b"encrypter2/record/aes"),
            _expand(keys[1], context, b"encrypter2/record/xchacha"))


def seal(data, keys, aad):
    """Nested AEAD and an additional AES authentication operation.

    Each envelope derives fresh invocation keys from a random context.
    The two AES calls use distinct nonces with the same invocation key.
    """
    if len(data) > MAX_SIZE:
        raise FormatError("Payload too large")
    context = random_key()
    a, b = _record_keys(keys, context)
    aes = AESGCM(a)
    nonce0 = bytes(12)
    nonce1 = bytes(11) + b"\x01"
    outer_nonce = bytes(24)
    associated = context + aad
    inner = aes.encrypt(nonce0, data, b"")
    outer = bindings.crypto_aead_xchacha20poly1305_ietf_encrypt(
        inner, associated, outer_nonce, b)
    tag = aes.encrypt(nonce1, b"", outer + associated)
    return encode(context + outer + tag)


def unseal(envelope, keys, aad, maximum=MAX_SIZE):
    raw = decode(envelope, maximum=maximum + 80)
    if not 80 <= len(raw) <= maximum + 80:
        raise FormatError("Invalid encrypted envelope")
    context, outer, tag = raw[:32], raw[32:-16], raw[-16:]
    a, b = _record_keys(keys, context)
    aes = AESGCM(a)
    associated = context + aad
    try:
        inner = bindings.crypto_aead_xchacha20poly1305_ietf_decrypt(
            outer, associated, bytes(24), b)
        plaintext = aes.decrypt(bytes(12), inner, b"")
        aes.decrypt(bytes(11) + b"\x01", tag, outer + associated)
        return plaintext
    except (CryptoError, InvalidTag, ValueError):
        raise AuthenticationError("Authentication failed") from None


def digest(data):
    return hashlib.sha256(data).hexdigest()


def equal(first, second):
    return hmac.compare_digest(first, second)


def recovery_secret():
    return encode(random_key())


SERVICE = "Encrypter.2"


def _name(value):
    if not isinstance(value, str) or len(value) != 32:
        raise FormatError("Invalid vault ID")
    try:
        bytes.fromhex(value)
    except ValueError:
        raise FormatError("Invalid vault ID") from None
    return value


class WindowsProtection:
    def __init__(self):
        self.root = Path(os.environ.get("LOCALAPPDATA", Path.home())) / SERVICE

    @staticmethod
    def _dpapi(data, protect):
        from ctypes import wintypes

        class Blob(ctypes.Structure):
            _fields_ = [("size", wintypes.DWORD),
                        ("data", ctypes.POINTER(ctypes.c_ubyte))]

        source = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
        incoming = Blob(len(data), source)
        outgoing = Blob()
        crypt = ctypes.WinDLL("crypt32", use_last_error=True)
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.LocalFree.argtypes = [ctypes.c_void_p]
        kernel.LocalFree.restype = ctypes.c_void_p
        args = [ctypes.byref(incoming), None, None, None, None, 1,
                ctypes.byref(outgoing)]
        operation = crypt.CryptProtectData if protect else crypt.CryptUnprotectData
        operation.restype = wintypes.BOOL
        try:
            if not operation(*args):
                raise FactorUnavailable("Windows user protection unavailable")
            return ctypes.string_at(outgoing.data, outgoing.size)
        finally:
            ctypes.memset(source, 0, len(data))
            if outgoing.data:
                ctypes.memset(outgoing.data, 0, outgoing.size)
                kernel.LocalFree(outgoing.data)

    def put(self, name, data):
        self.root.mkdir(parents=True, exist_ok=True)
        write(self.root / name, self._dpapi(data, True), limit=65536)

    def get(self, name):
        try:
            return self._dpapi(read(self.root / name, 65536), False)
        except FileNotFoundError:
            raise FactorUnavailable("Enrolled computer state is missing") from None


class KeychainProtection:
    def __init__(self):
        try:
            if sys.platform == "darwin":
                from keyring.backends.macOS import Keyring
            elif sys.platform.startswith("linux"):
                from keyring.backends.SecretService import Keyring
            else:
                raise ImportError
            self.backend = Keyring()
            if self.backend.priority <= 0:
                raise RuntimeError
        except (ImportError, RuntimeError):
            raise FactorUnavailable("Install keyring and configure a secure OS key store") from None

    def put(self, name, data):
        self.backend.set_password(SERVICE, name, encode(data))

    def get(self, name):
        value = self.backend.get_password(SERVICE, name)
        if value is None:
            raise FactorUnavailable("Enrolled computer state is missing")
        return decode(value, maximum=65536)


class WindowsTPM:
    """Uses the Windows Platform Crypto Provider, never the software KSP."""
    def __init__(self):
        if sys.platform != "win32":
            raise FactorUnavailable("TPM protection is not available on this platform")
        from ctypes import wintypes
        self.api = ctypes.WinDLL("ncrypt")
        handle = ctypes.c_void_p
        pointer = ctypes.POINTER(handle)
        p = ctypes.c_void_p
        d = wintypes.DWORD
        s = wintypes.LPCWSTR
        signatures = {
            "NCryptOpenStorageProvider": [pointer, s, d],
            "NCryptCreatePersistedKey": [handle, pointer, s, s, d, d],
            "NCryptOpenKey": [handle, pointer, s, d, d],
            "NCryptFinalizeKey": [handle, d],
            "NCryptFreeObject": [handle],
            "NCryptSetProperty": [handle, s, p, d, d],
            "NCryptGetProperty": [handle, s, p, d, ctypes.POINTER(d), d],
            "NCryptEncrypt": [handle, p, d, p, p, d, ctypes.POINTER(d), d],
            "NCryptDecrypt": [handle, p, d, p, p, d, ctypes.POINTER(d), d],
        }
        for name, args in signatures.items():
            method = getattr(self.api, name)
            method.argtypes = args
            method.restype = ctypes.c_long

    def _call(self, name, *args):
        status = getattr(self.api, name)(*args)
        if status:
            raise FactorUnavailable(f"TPM operation failed ({status & 0xffffffff:08x})")

    def _transform(self, name, data, create):
        class Padding(ctypes.Structure):
            _fields_ = [("algorithm", ctypes.c_wchar_p),
                        ("label", ctypes.c_void_p), ("length", ctypes.c_ulong)]

        provider = ctypes.c_void_p()
        key = ctypes.c_void_p()
        self._call("NCryptOpenStorageProvider", ctypes.byref(provider),
                   "Microsoft Platform Crypto Provider", 0)
        try:
            impl, size = ctypes.c_ulong(), ctypes.c_ulong()
            self._call("NCryptGetProperty", provider, "Impl Type",
                       ctypes.byref(impl), ctypes.sizeof(impl), ctypes.byref(size), 0)
            if not impl.value & 1:
                raise FactorUnavailable("Hardware-backed provider required")
            if create:
                self._call("NCryptCreatePersistedKey", provider, ctypes.byref(key),
                           "RSA", name, 0, 0)
                length, flags = ctypes.c_ulong(2048), ctypes.c_ulong(0)
                self._call("NCryptSetProperty", key, "Length", ctypes.byref(length), 4, 0)
                self._call("NCryptSetProperty", key, "Export Policy", ctypes.byref(flags), 4, 0)
                self._call("NCryptFinalizeKey", key, 0)
            else:
                self._call("NCryptOpenKey", provider, ctypes.byref(key), name, 0, 0)
            policy = ctypes.c_ulong()
            self._call("NCryptGetProperty", key, "Export Policy",
                       ctypes.byref(policy), 4, ctypes.byref(size), 0)
            if policy.value:
                raise FactorUnavailable("Exportable TPM key rejected")
            operation = "NCryptEncrypt" if create else "NCryptDecrypt"
            source = ctypes.create_string_buffer(data)
            padding = Padding("SHA256", None, 0)
            output = ctypes.create_string_buffer(4096)
            self._call(operation, key, source, len(data), ctypes.byref(padding),
                       output, len(output), ctypes.byref(size), 4)
            return output.raw[:size.value]
        finally:
            if key:
                self.api.NCryptFreeObject(key)
            self.api.NCryptFreeObject(provider)

    def create(self, name, secret):
        return self._transform(name, secret, True)

    def open(self, name, envelope):
        return self._transform(name, envelope, False)


class LinuxTPM:
    """Seal a device contribution to the TPM resource manager on Linux."""

    def _operate(self, name, data, create):
        try:
            from tpm2_pytss import (
                ESAPI, ESYS_TR, TPM2_ALG, TPM2_SE, TPMA_OBJECT, TPMA_SESSION,
                TPM2B_PRIVATE, TPM2B_PUBLIC, TPM2B_SENSITIVE_CREATE,
            )
        except ImportError:
            raise FactorUnavailable("Install tpm2-pytss for Linux TPM support") from None
        if not Path("/dev/tpmrm0").is_char_device():
            raise FactorUnavailable("Linux TPM resource manager is unavailable")
        try:
            with ESAPI("device:/dev/tpmrm0") as tpm:
                parent, session, child = None, None, None
                try:
                    parent, _, _, _, _ = tpm.create_primary(None, "rsa2048")
                    session = tpm.start_auth_session(
                        parent, ESYS_TR.NONE, TPM2_SE.HMAC, "aes128cfb", TPM2_ALG.SHA256
                    )
                    required = TPMA_OBJECT.FIXEDTPM | TPMA_OBJECT.FIXEDPARENT
                    if create:
                        tpm.trsess_set_attributes(session, TPMA_SESSION.DECRYPT | TPMA_SESSION.CONTINUESESSION)
                        sensitive = TPM2B_SENSITIVE_CREATE()
                        sensitive.sensitive.data = data
                        template = TPM2B_PUBLIC.parse(
                            "keyedhash", objectAttributes=required | TPMA_OBJECT.USERWITHAUTH
                        )
                        private, public, _, _, _ = tpm.create(
                            parent, sensitive, template, session1=session
                        )
                        if public.publicArea.objectAttributes & required != required:
                            raise FactorUnavailable("TPM object is not device-bound")
                        return canonical({"provider": "linux-tpm2", "name": name,
                                          "public": encode(public.marshal()),
                                          "private": encode(private.marshal())})
                    envelope = parse(data, 16384)
                    fields(envelope, ("provider", "name", "public", "private"))
                    if envelope["provider"] != "linux-tpm2" or envelope["name"] != name:
                        raise FactorUnavailable("TPM object belongs to another device entry")
                    public_data = decode(envelope["public"], maximum=4096)
                    private_data = decode(envelope["private"], maximum=4096)
                    public, used = TPM2B_PUBLIC.unmarshal(public_data)
                    private, private_used = TPM2B_PRIVATE.unmarshal(private_data)
                    if (used != len(public_data) or private_used != len(private_data)
                            or public.publicArea.type != TPM2_ALG.KEYEDHASH
                            or public.publicArea.objectAttributes & required != required):
                        raise FactorUnavailable("Invalid device-bound TPM object")
                    child = tpm.load(parent, private, public)
                    tpm.trsess_set_attributes(session, TPMA_SESSION.ENCRYPT | TPMA_SESSION.CONTINUESESSION)
                    return bytes(tpm.unseal(child, session1=session))
                finally:
                    for handle in (child, session, parent):
                        if handle is not None:
                            try:
                                tpm.flush_context(handle)
                            except Exception:
                                pass
        except (FactorUnavailable, FormatError):
            raise
        except Exception as exc:
            raise FactorUnavailable("Linux TPM operation failed") from exc

    def create(self, name, secret):
        return self._operate(name, secret, True)

    def open(self, name, envelope):
        return self._operate(name, envelope, False)


class MacSecureEnclave:
    """Uses the Security framework's non-exportable Secure Enclave key."""

    def __init__(self):
        try:
            import Security
        except ImportError:
            raise FactorUnavailable("Install pyobjc-framework-Security for Secure Enclave support") from None
        self.security = Security

    def _key(self, name, create):
        s = self.security
        tag = name.encode("utf-8")
        if create:
            access, error = s.SecAccessControlCreateWithFlags(
                None, s.kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                s.kSecAccessControlPrivateKeyUsage, None
            )
            if error is not None or access is None:
                raise FactorUnavailable("Secure Enclave access control is unavailable")
            key, error = s.SecKeyCreateRandomKey({
                s.kSecAttrTokenID: s.kSecAttrTokenIDSecureEnclave,
                s.kSecAttrKeyType: s.kSecAttrKeyTypeECSECPrimeRandom,
                s.kSecAttrKeySizeInBits: 256,
                s.kSecPrivateKeyAttrs: {s.kSecAttrIsPermanent: True,
                                       s.kSecAttrApplicationTag: tag,
                                       s.kSecAttrAccessControl: access},
            }, None)
            if error is not None or key is None:
                raise FactorUnavailable("Secure Enclave key creation failed")
        else:
            status, key = s.SecItemCopyMatching({
                s.kSecClass: s.kSecClassKey, s.kSecAttrApplicationTag: tag,
                s.kSecAttrKeyType: s.kSecAttrKeyTypeECSECPrimeRandom,
                s.kSecAttrKeyClass: s.kSecAttrKeyClassPrivate,
                s.kSecReturnRef: True,
            }, None)
            if status != 0 or key is None:
                raise FactorUnavailable("Secure Enclave key is missing")
        attributes = s.SecKeyCopyAttributes(key)
        if attributes.get(s.kSecAttrTokenID) != s.kSecAttrTokenIDSecureEnclave:
            raise FactorUnavailable("Hardware-backed Secure Enclave key required")
        return key

    def create(self, name, secret):
        s = self.security
        key = s.SecKeyCopyPublicKey(self._key(name, True))
        algorithm = s.kSecKeyAlgorithmECIESEncryptionCofactorX963SHA256AESGCM
        if not s.SecKeyIsAlgorithmSupported(key, s.kSecKeyOperationTypeEncrypt, algorithm):
            raise FactorUnavailable("Secure Enclave encryption is unavailable")
        encrypted, error = s.SecKeyCreateEncryptedData(key, algorithm, secret, None)
        if error is not None or encrypted is None:
            raise FactorUnavailable("Secure Enclave encryption failed")
        return bytes(encrypted)

    def open(self, name, envelope):
        s = self.security
        key = self._key(name, False)
        algorithm = s.kSecKeyAlgorithmECIESEncryptionCofactorX963SHA256AESGCM
        if not s.SecKeyIsAlgorithmSupported(key, s.kSecKeyOperationTypeDecrypt, algorithm):
            raise FactorUnavailable("Secure Enclave decryption is unavailable")
        secret, error = s.SecKeyCreateDecryptedData(key, algorithm, envelope, None)
        if error is not None or secret is None:
            raise FactorUnavailable("Secure Enclave decryption failed")
        return bytes(secret)


def hardware_provider():
    if sys.platform == "win32":
        return WindowsTPM()
    if sys.platform == "darwin":
        return MacSecureEnclave()
    if sys.platform.startswith("linux"):
        return LinuxTPM()
    raise FactorUnavailable("No supported hardware protection on this platform")


class DeviceProvider:
    def __init__(self):
        self.store = WindowsProtection() if sys.platform == "win32" else KeychainProtection()

    def create(self, vault_id, tier):
        vault_id = _name(vault_id)
        secret = random_key()
        if tier == "confidential":
            name = SERVICE + "." + vault_id
            protected = hardware_provider().create(name, secret)
            self.store.put(vault_id + ".device", protected)
            self.store.put(vault_id + ".attempts", b'{"failures":0,"until":0}')
            return secret
        self.store.put(vault_id + ".device", secret)
        self.store.put(vault_id + ".attempts", b'{"failures":0,"until":0}')
        return secret

    def open(self, vault_id, tier):
        vault_id = _name(vault_id)
        protected = self.store.get(vault_id + ".device")
        secret = (hardware_provider().open(SERVICE + "." + vault_id, protected)
                  if tier == "confidential" else protected)
        if len(secret) != 32:
            raise FactorUnavailable("Invalid computer key")
        return secret

    def set_anchor(self, vault_id, data):
        self.store.put(_name(vault_id) + ".anchor", data)

    def get_anchor(self, vault_id):
        return self.store.get(_name(vault_id) + ".anchor")

    def set_attempts(self, vault_id, data):
        self.store.put(_name(vault_id) + ".attempts", data)

    def get_attempts(self, vault_id):
        return self.store.get(_name(vault_id) + ".attempts")


KEYFILE_LIMIT = 16384
KEYFILE_MAGIC = "ENCRYPTER2-KEY"


@dataclass(frozen=True)
class Factor:
    descriptor: dict
    secret: bytes
    source: str | bytes | None = None

    def __post_init__(self):
        if len(self.secret) != 32:
            raise FormatError("Invalid external key")
        if self.descriptor.get("kind") not in ("pendrive", "fido2"):
            raise FormatError("Invalid external key type")


def create_pendrive(path, passphrase):
    password_check(passphrase)
    params = new_kdf()
    descriptor = {"kind": "pendrive", "id": identifier()}
    header = {"magic": KEYFILE_MAGIC, "version": 2, "descriptor": descriptor,
              "kdf": params}
    keys = factor_keys([derive_password(passphrase, params)], canonical(header))
    secret = random_key()
    doc = {"header": header, "secret": seal(secret, keys, canonical(header))}
    write(path, canonical(doc), KEYFILE_LIMIT, replace=False)
    factor = open_pendrive(path, passphrase)
    if factor.secret != secret:
        raise AuthenticationError("Keyfile verification failed")
    return factor


def open_pendrive(path, passphrase):
    doc = parse(read(path, KEYFILE_LIMIT))
    fields(doc, ("header", "secret"))
    head = doc["header"]
    fields(head, ("magic", "version", "descriptor", "kdf"))
    if head["magic"] != KEYFILE_MAGIC or head["version"] != 2:
        raise FormatError("Unsupported keyfile")
    fields(head["descriptor"], ("kind", "id"))
    if head["descriptor"]["kind"] != "pendrive":
        raise FormatError("Not a pendrive keyfile")
    keys = factor_keys([derive_password(passphrase, head["kdf"])], canonical(head))
    return Factor(head["descriptor"], unseal(doc["secret"], keys, canonical(head), 32),
                  str(Path(path).resolve()))


def _fido_client(pin, presence):
    try:
        from fido2.client import Fido2Client, DefaultClientDataCollector, UserInteraction
        from fido2.hid import CtapHidDevice
        from fido2.server import Fido2Server
        from fido2.webauthn import PublicKeyCredentialRpEntity
    except ImportError:
        raise FactorUnavailable("Install python-fido2 with USB support") from None

    class Interaction(UserInteraction):
        def prompt_up(self):
            presence()

        def request_pin(self, permissions, rp_id):
            return pin()

        def request_uv(self, permissions, rp_id):
            return True

    devices = list(CtapHidDevice.list_devices())
    if len(devices) != 1:
        for device in devices:
            device.close()
        raise FactorUnavailable("Connect exactly one FIDO2 security key")
    device = devices[0]
    try:
        client = Fido2Client(device, DefaultClientDataCollector("https://localhost"),
                             user_interaction=Interaction())
        server = Fido2Server(PublicKeyCredentialRpEntity(id="localhost", name="Encrypter"))
        return device, client, server
    except BaseException:
        device.close()
        raise


def enroll_fido(pin, presence=lambda: None):
    device, client, server = _fido_client(pin, presence)
    try:
        options, state = server.register_begin(
            {"id": random_key(), "name": "encrypter", "displayName": "Encrypter"},
            user_verification="required", authenticator_attachment="cross-platform",
            extensions={"prf": {}})
        response = client.make_credential(options.public_key)
        auth = server.register_complete(state, response)
        if auth.credential_data is None:
            raise FactorUnavailable("Credential enrollment failed")
        descriptor = {"kind": "fido2", "id": identifier(),
                      "credential": encode(bytes(auth.credential_data)),
                      "salt": encode(random_key())}
    except Exception as exc:
        raise FactorUnavailable("Security key enrollment failed") from exc
    finally:
        device.close()
    return open_fido(descriptor, pin, presence)


def open_fido(descriptor, pin, presence=lambda: None):
    fields(descriptor, ("kind", "id", "credential", "salt"))
    if descriptor["kind"] != "fido2":
        raise FormatError("Invalid security key")
    device, client, server = _fido_client(pin, presence)
    try:
        from fido2.webauthn import AttestedCredentialData
        from fido2.utils import websafe_encode, websafe_decode
        credential = AttestedCredentialData(decode(descriptor["credential"], maximum=8192))
        options, state = server.authenticate_begin(
            [credential], user_verification="required",
            extensions={"prf": {"eval": {"first": websafe_encode(decode(descriptor["salt"], 32))}}})
        response = client.get_assertion(options.public_key).get_response(0)
        server.authenticate_complete(state, [credential], response)
        outputs = dict(response.client_extension_results)
        secret = websafe_decode(outputs["prf"]["results"]["first"])
        return Factor(descriptor, secret, device.descriptor.path)
    except Exception as exc:
        raise FactorUnavailable("Security key verification or PRF failed") from exc
    finally:
        device.close()


def external_present(kind, source):
    if source is None:
        return True
    if kind == "pendrive":
        return Path(source).is_file()
    if kind == "fido2":
        try:
            from fido2.hid import CtapHidDevice
            devices = list(CtapHidDevice.list_devices())
        except (ImportError, OSError):
            return False
        try:
            return any(device.descriptor.path == source for device in devices)
        finally:
            for device in devices:
                device.close()
    return False
