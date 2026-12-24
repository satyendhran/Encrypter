import base64
import binascii
import hmac
import secrets
import struct
import string
import time
from collections.abc import Mapping
from urllib.parse import parse_qs, quote, unquote, urlencode, urlparse

try:
    import pyotp as _pyotp
except ImportError:
    _pyotp = None

if __package__:
    from .config import ALPHABET, CLIPBOARD_SECONDS
else:
    from config import ALPHABET, CLIPBOARD_SECONDS


TOTP_ALGORITHMS = frozenset({"SHA1", "SHA256", "SHA512"})


def _validate_totp_params(digits, period, algorithm):
    if digits not in {6, 8} or period <= 0:
        raise ValueError("invalid totp settings")
    algorithm = str(algorithm).upper()
    if algorithm not in TOTP_ALGORITHMS:
        raise ValueError("invalid totp algorithm")
    return int(digits), int(period), algorithm


def gen_pass(length=20):
    if length < 12:
        raise ValueError("length must be at least 12")
    return "".join(secrets.choice(ALPHABET) for i in range(length))


def parse_totp_uri(value):
    if not isinstance(value, str) or not value.lower().startswith("otpauth://"):
        raise ValueError("invalid totp uri")
    parsed = urlparse(value)
    if parsed.scheme.lower() != "otpauth" or parsed.netloc.lower() != "totp":
        raise ValueError("invalid totp uri")
    query = parse_qs(parsed.query, keep_blank_values=True)
    secret = query.get("secret", [""])[0]
    if not secret:
        raise ValueError("invalid totp uri")
    label = unquote(parsed.path.lstrip("/"))
    issuer = query.get("issuer", [""])[0]
    label_issuer, _, account = label.partition(":")
    if issuer and label_issuer and issuer != label_issuer:
        raise ValueError("issuer mismatch")
    if not issuer:
        issuer = label_issuer

    try:
        digits = int(query.get("digits", ["6"])[0])
        period = int(query.get("period", ["30"])[0])
    except (TypeError, ValueError):
        raise ValueError("invalid totp settings") from None
    algorithm = query.get("algorithm", ["SHA1"])[0].upper()
    digits, period, algorithm = _validate_totp_params(digits, period, algorithm)
    return {
        "secret": normalize_totp(secret),
        "account": account,
        "issuer": issuer,
        "digits": digits,
        "period": period,
        "algorithm": algorithm,
    }


def normalize_totp(secret_or_uri):
    if not isinstance(secret_or_uri, str):
        raise ValueError("invalid totp")
    value = secret_or_uri.strip()
    if value.lower().startswith("otpauth://"):
        return parse_totp_uri(value)["secret"]
    cleaned = "".join(value.split()).replace("-", "").upper()
    if not cleaned:
        raise ValueError("invalid totp")
    try:
        key = base64.b32decode(cleaned + "=" * (-len(cleaned) % 8), casefold=True)
    except (binascii.Error, ValueError):
        raise ValueError("invalid totp") from None
    if not key:
        raise ValueError("invalid totp")
    return cleaned


def totp_settings(
    secret_or_uri, *, digits=6, period=30, algorithm="SHA1", account=None, issuer=None
):
    """Return normalized TOTP settings suitable for any supported backend."""
    if isinstance(secret_or_uri, Mapping):
        source = secret_or_uri
        secret_or_uri = source.get("secret", source.get("totp"))
        digits = source.get("digits", digits)
        period = source.get("period", period)
        algorithm = source.get("algorithm", algorithm)
        account = source.get("account", account)
        issuer = source.get("issuer", issuer)
    if isinstance(secret_or_uri, str) and secret_or_uri.strip().lower().startswith(
        "otpauth://"
    ):
        parsed = parse_totp_uri(secret_or_uri)
        secret = parsed["secret"]
        digits = parsed["digits"]
        period = parsed["period"]
        algorithm = parsed["algorithm"]
        account = parsed["account"] or account
        issuer = parsed["issuer"] or issuer
    else:
        secret = normalize_totp(secret_or_uri)
    digits, period, algorithm = _validate_totp_params(digits, period, algorithm)
    for name, value in (("account", account), ("issuer", issuer)):
        if value is not None and (not isinstance(value, str) or not value):
            raise ValueError(f"invalid totp {name}")
    return {
        "secret": secret,
        "digits": digits,
        "period": period,
        "algorithm": algorithm,
        "account": account,
        "issuer": issuer,
    }


class TOTPBackend:
    """Backend contract for TOTP generation, verification, and provisioning."""

    name = "custom"

    def now(self, settings):
        raise NotImplementedError

    def at(self, settings, at):
        raise NotImplementedError

    def verify(self, settings, code, at=None, valid_window=1):
        raise NotImplementedError

    def provisioning_uri(self, settings):
        raise NotImplementedError


def _legacy_uri(settings):
    account = settings.get("account")
    if not account:
        raise ValueError("account is required")
    issuer = settings.get("issuer")
    label = f"{issuer}:{account}" if issuer else account
    query = {
        "secret": settings["secret"],
        "digits": settings["digits"],
        "period": settings["period"],
        "algorithm": settings["algorithm"],
    }
    if issuer:
        query["issuer"] = issuer
    return "otpauth://totp/{}?{}".format(quote(label, safe=""), urlencode(query))


class LocalTOTPBackend(TOTPBackend):
    """Dependency-free RFC 6238 backend used when PyOTP is unavailable."""

    name = "local"

    def at(self, settings, at):
        key = base64.b32decode(
            settings["secret"] + "=" * (-len(settings["secret"]) % 8),
            casefold=True,
        )
        counter = int(at // settings["period"])
        digest = hmac.new(
            key,
            struct.pack(">Q", counter),
            settings["algorithm"].lower(),
        ).digest()
        offset = digest[-1] & 0xF
        value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
        return str(value % 10 ** settings["digits"]).zfill(settings["digits"])

    def now(self, settings):
        return self.at(settings, time.time())

    def verify(self, settings, code, at=None, valid_window=1):
        if not isinstance(valid_window, int) or valid_window < 0:
            raise ValueError("invalid totp window")
        base = time.time() if at is None else at
        offsets = range(-valid_window, valid_window + 1) if at is None else (0,)
        return any(
            hmac.compare_digest(
                str(code), self.at(settings, base + offset * settings["period"])
            )
            for offset in offsets
        )

    def provisioning_uri(self, settings):
        return _legacy_uri(settings)


class PyOTPBackend(TOTPBackend):
    """PyOTP backend with Google Authenticator provisioning URI support."""

    name = "pyotp"

    def __init__(self):
        if _pyotp is None:
            raise RuntimeError("PyOTP is not installed")

    @staticmethod
    def _totp(settings):
        import hashlib

        digest = getattr(hashlib, settings["algorithm"].lower())
        return _pyotp.TOTP(
            settings["secret"],
            digits=settings["digits"],
            digest=digest,
            interval=settings["period"],
            name=settings.get("account"),
            issuer=settings.get("issuer"),
        )

    def now(self, settings):
        return self._totp(settings).now()

    def at(self, settings, at):
        return self._totp(settings).at(at)

    def verify(self, settings, code, at=None, valid_window=1):
        if not isinstance(valid_window, int) or valid_window < 0:
            raise ValueError("invalid totp window")
        return self._totp(settings).verify(
            str(code),
            for_time=at,
            valid_window=0 if at is not None else valid_window,
        )

    def provisioning_uri(self, settings):
        if not settings.get("account"):
            raise ValueError("account is required")
        return self._totp(settings).provisioning_uri(
            name=settings["account"], issuer_name=settings.get("issuer")
        )


_totp_backend = PyOTPBackend() if _pyotp is not None else LocalTOTPBackend()


def get_totp_backend():
    return _totp_backend


def set_totp_backend(backend):
    for method in ("now", "at", "verify", "provisioning_uri"):
        if not callable(getattr(backend, method, None)):
            raise ValueError("invalid totp backend")
    global _totp_backend
    _totp_backend = backend


def totp_now(secret, digits=6, period=30, at=None, algorithm="SHA1"):
    settings = totp_settings(secret, digits=digits, period=period, algorithm=algorithm)
    backend = get_totp_backend()
    return backend.now(settings) if at is None else backend.at(settings, at)


def totp_verify(
    secret, code, digits=6, period=30, algorithm="SHA1", at=None, valid_window=1
):
    settings = totp_settings(secret, digits=digits, period=period, algorithm=algorithm)
    return get_totp_backend().verify(settings, code, at=at, valid_window=valid_window)


def generate_totp_secret(length=20):
    if length < 10:
        raise ValueError("length must be at least 10")
    return base64.b32encode(secrets.token_bytes(length)).decode().rstrip("=")


def totp_uri(secret, account, issuer=None, digits=6, period=30, algorithm="SHA1"):
    if not isinstance(account, str) or not account:
        raise ValueError("account is required")
    settings = totp_settings(
        secret,
        digits=digits,
        period=period,
        algorithm=algorithm,
        account=account,
        issuer=issuer,
    )
    return get_totp_backend().provisioning_uri(settings)


def totp_left(period=30, at=None):
    return period - int((time.time() if at is None else at) % period)


def copy_temp(secret):
    import pyperclip

    pyperclip.copy(secret)
    try:
        print("Copied")
        time.sleep(CLIPBOARD_SECONDS)
    except KeyboardInterrupt:
        pass
    finally:
        try:
            if pyperclip.paste() == secret:
                pyperclip.copy("")
        except pyperclip.PyperclipException:
            pass


if __package__:
    from .crypto import FormatError, VaultError
else:
    from crypto import FormatError, VaultError

def generate_password(length=24):
    if type(length) is not int or not 16 <= length <= 256:
        raise VaultError("Password length must be between 16 and 256")
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*_-+=?"
    while True:
        value = "".join(secrets.choice(alphabet) for _ in range(length))
        if all(any(c in group for c in value) for group in
               (string.ascii_lowercase, string.ascii_uppercase, string.digits, "!@#$%^&*_-+=?")):
            return value


def authenticator(value):
    if not isinstance(value, str) or len(value) > 4096:
        raise FormatError("Invalid TOTP settings")
    if _pyotp is None:
        raise VaultError("Install pyotp to use account TOTP")
    try:
        token = _pyotp.parse_uri(value) if value.startswith("otpauth://") else _pyotp.TOTP(value)
        if not isinstance(token, _pyotp.TOTP) or token.digits not in (6, 8):
            raise ValueError
        if not 1 <= token.interval <= 120 or token.digest().name not in ("sha1", "sha256", "sha512"):
            raise ValueError
        seed = token.secret.upper()
        decoded = base64.b32decode(seed + "=" * (-len(seed) % 8), casefold=True)
        if len(decoded) < 16:
            raise ValueError
        token.now()
        return token
    except (ValueError, TypeError, AttributeError):
        raise FormatError("Invalid or weak TOTP secret") from None


def code(value, at=None):
    token = authenticator(value)
    now = time.time() if at is None else at
    return token.at(now), token.interval - int(now) % token.interval


def _audit(items):
    passwords = {}
    weak = []
    for item_id, item in items:
        password = item.get("password")
        if not isinstance(password, str) or not password:
            continue
        passwords.setdefault(password, []).append(item_id)
        if len(password) < 12 or len(set(password)) < 6:
            weak.append(item_id)
    reused = [group for group in passwords.values() if len(group) > 1]
    return {"weak": weak, "reused": reused}
