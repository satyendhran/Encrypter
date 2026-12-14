import base64
import binascii
import hashlib
import hmac
import secrets
import struct
import time

try:
    from .config import ALPHABET, CLIPBOARD_SECONDS
except ImportError:
    from config import ALPHABET, CLIPBOARD_SECONDS

def gen_pass(length=20):
    if length < 12:
        raise ValueError("length must be at least 12")
    return "".join(secrets.choice(ALPHABET) for i in range(length))

def totp_now(secret, digits=6, period=30, at=None):
    if not isinstance(secret, str):
        raise ValueError("invalid totp")
    cleaned = "".join(secret.split()).upper()
    try:
        key = base64.b32decode(cleaned+"="* (-len(cleaned) % 8))
    except (binascii.Error,ValueError):
        raise ValueError("invalid totp") from None

    if period <= 0:
        raise ValueError("invalid totp")
    counter = int((time.time() if at is None else at)//period)
    digest = hmac.new(key, struct.pack(">Q", counter), "sha1").digest()
    offset = digest[-1] & 0xF
    value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(value % 10**digits).zfill(digits)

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
















