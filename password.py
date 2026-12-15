import base64
import binascii
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import parse_qs, quote, unquote, urlencode, urlparse

if __package__:
    from .config import ALPHABET, CLIPBOARD_SECONDS
else:
    from config import ALPHABET, CLIPBOARD_SECONDS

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
    if algorithm not in {"SHA1", "SHA256", "SHA512"}:
        raise ValueError("invalid totp algorithm")
    if digits not in {6, 8} or period <= 0:
        raise ValueError("invalid totp settings")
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
    except (binascii.Error,ValueError):
        raise ValueError("invalid totp") from None
    if not key:
        raise ValueError("invalid totp")
    return cleaned


def totp_now(secret, digits=6, period=30, at=None, algorithm="SHA1"):
    if isinstance(secret, str) and secret.lower().startswith("otpauth://"):
        details = parse_totp_uri(secret)
        secret = details["secret"]
        digits = details["digits"]
        period = details["period"]
        algorithm = details["algorithm"]
    else:
        secret = normalize_totp(secret)
    if digits not in {6, 8} or period <= 0:
        raise ValueError("invalid totp")
    algorithm = algorithm.upper()
    if algorithm not in {"SHA1", "SHA256", "SHA512"}:
        raise ValueError("invalid totp")
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    
    counter = int((time.time() if at is None else at)//period)
    digest = hmac.new(key, struct.pack(">Q", counter), algorithm.lower()).digest()
    offset = digest[-1] & 0xF
    value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(value % 10**digits).zfill(digits)


def generate_totp_secret(length=20):
    if length < 10:
        raise ValueError("length must be at least 10")
    return base64.b32encode(secrets.token_bytes(length)).decode().rstrip("=")


def totp_uri(secret, account, issuer=None, digits=6, period=30, algorithm="SHA1"):
    secret = normalize_totp(secret)
    if not isinstance(account, str) or not account:
        raise ValueError("account is required")
    if digits not in {6, 8} or period <= 0:
        raise ValueError("invalid totp settings")
    algorithm = algorithm.upper()
    if algorithm not in {"SHA1", "SHA256", "SHA512"}:
        raise ValueError("invalid totp algorithm")
    label = f"{issuer}:{account}" if issuer else account
    query = {"secret": secret, "digits": digits, "period": period,
             "algorithm": algorithm}
    if issuer:
        query["issuer"] = issuer
    return "otpauth://totp/{}?{}".format(
        quote(label, safe=""), urlencode(query))

def totp_left(period=30,at=None):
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
















