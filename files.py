import os
import secrets
import threading
import time
from contextlib import contextmanager
from pathlib import Path

if __package__:
    from .config import LOCK_TIMEOUT, V2_MAX_SIZE, FormatError, VaultError
else:
    from config import LOCK_TIMEOUT, V2_MAX_SIZE, FormatError, VaultError

guard = threading.Lock()
locks: dict[str, threading.RLock] = {}
held: dict[str, list] = {}

if os.name == "nt":
    import msvcrt

    def try_lock(fd):
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)

    def unlock(fd):
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)

else:
    import fcntl

    def try_lock(fd):
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def unlock(fd):
        fcntl.flock(fd, fcntl.LOCK_UN)


@contextmanager
def file_lock(path, timeout=LOCK_TIMEOUT):
    key = os.path.abspath(path) + ".lock"

    with guard:
        local = locks.setdefault(key, threading.RLock())

    if not local.acquire(timeout=timeout):
        raise TimeoutError("Lock timed out")

    try:
        if key in held:
            held[key][1] += 1
            try:
                yield
            finally:
                held[key][1] -= 1
            return
        fd = os.open(key, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            if os.fstat(fd).st_size == 0:
                os.write(fd, b"\0")
            deadline = time.monotonic() + timeout
            while True:
                try:
                    try_lock(fd)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"Could not lock {path}") from None
                    time.sleep(0.05)
            held[key] = [fd, 1]
            try:
                yield
            finally:
                del held[key]
                try:
                    unlock(fd)
                except OSError:
                    pass
        finally:
            os.close(fd)
    finally:
        local.release()


def fsync_dir(path):
    if os.name == "posix":
        dfd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)


def safe_write(path, data, mode=0o600):
    dirname = os.path.dirname(path) or "."
    tmp_path = os.path.join(
        dirname, f"{os.path.basename(path)}.{secrets.token_hex(8)}.tmp"
    )
    fd = os.open(tmp_path, os.O_CREAT | os.O_WRONLY | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
        try:
            os.chmod(path, mode)
        except OSError:
            pass
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    fsync_dir(dirname)


def readfile(path, max_size=None):
    with open(path, "rb") as f:
        data = f.read() if max_size is None else f.read(max_size + 1)
    if max_size is not None and len(data) > max_size:
        raise ValueError("File too large")
    return data


MAX_CONTAINER = V2_MAX_SIZE * 2


def read(path, limit=MAX_CONTAINER):
    with Path(path).open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise FormatError("File too large")
    return data


def write(path, data, limit=MAX_CONTAINER, replace=True):
    if len(data) > limit:
        raise FormatError("File too large")
    path = Path(path)
    if not path.parent.is_dir():
        raise VaultError("Destination directory does not exist")
    with file_lock(str(path)):
        if not replace and path.exists():
            raise VaultError("File already exists")
        safe_write(str(path), data)
        if read(path, limit) != data:
            raise VaultError("File verification failed")


def remove(path):
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
