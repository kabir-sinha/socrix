"""Tamper-evident, hash-chained audit log (B12). Each entry commits to the previous entry's hash,
so an edit, deletion or reordering breaks the chain and verify() reports it.

With SOCRIX_AUDIT_KEY set, every entry is sealed with HMAC-SHA256 under that key instead of a plain
SHA-256, so the chain cannot be rebuilt without the key. Set the key before the first entry is written."""
from __future__ import annotations
import hashlib, hmac, json, os, threading
from contextlib import contextmanager
from datetime import datetime, timezone
from . import config as C

_THREAD_LOCK = threading.Lock()


def _seal(entry: dict, key: bytes | None) -> str:
    body = json.dumps(entry, sort_keys=True, default=str).encode()
    if key:
        return hmac.new(key, body, hashlib.sha256).hexdigest()
    return hashlib.sha256(body).hexdigest()


try:
    import fcntl
except ImportError:                               # Windows
    fcntl = None
    import msvcrt


@contextmanager
def _locked(f):
    """Exclusive lock on the open log file (POSIX flock or Windows msvcrt), plus a lock for this process."""
    with _THREAD_LOCK:
        if fcntl:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX)
        else:
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_LOCK, 1)
        try:
            yield
        finally:
            if fcntl:
                fcntl.flock(f.fileno(), fcntl.LOCK_UN)
            else:
                f.seek(0)
                msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)


def _last_hash(f) -> str:
    f.seek(0)
    last = None
    for line in f:
        if line.strip():
            last = line
    return json.loads(last)["hash"] if last else "GENESIS"


def audit(event: str, detail: dict | None = None, actor: str = "system") -> dict:
    C.AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)
    key = C.AUDIT_KEY
    with open(C.AUDIT_LOG, "a+") as f, _locked(f):
        entry = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"), "actor": actor, "event": event,
                 "detail": detail or {}, "engine": C.ENGINE_VERSION, "catalogue": C.CATALOGUE_VERSION,
                 "alg": "hmac-sha256" if key else "sha256", "prev": _last_hash(f)}
        entry["hash"] = _seal(entry, key)
        f.seek(0, os.SEEK_END)
        f.write(json.dumps(entry, default=str) + "\n")
        f.flush()
        os.fsync(f.fileno())
    return entry


def verify(key: bytes | None = None) -> tuple[bool, int]:
    """Recompute the chain. Returns (intact, entries read). A malformed line, a wrong algorithm
    for the configured key, or a hash mismatch returns (False, number of the failing entry)."""
    key = C.AUDIT_KEY if key is None else key
    if not C.AUDIT_LOG.exists():
        return True, 0
    want = "hmac-sha256" if key else "sha256"
    prev, n = "GENESIS", 0
    with open(C.AUDIT_LOG) as f:
        for line in f:
            if not line.strip():
                continue
            n += 1
            try:
                e = json.loads(line)
                h = e.pop("hash")
                ok = (isinstance(e, dict) and e.get("alg", "sha256") == want and e["prev"] == prev
                      and hmac.compare_digest(_seal(e, key), str(h)))
            except (ValueError, KeyError, TypeError, AttributeError):
                ok = False
            if not ok:
                return False, n
            prev = h
    return True, n


def head() -> dict:
    """Hash of the last entry and the number of entries (bound into results.json and the report)."""
    if not C.AUDIT_LOG.exists():
        return dict(head="GENESIS", entries=0)
    last, n = None, 0
    with open(C.AUDIT_LOG) as f:
        for line in f:
            if line.strip():
                last, n = line, n + 1
    return dict(head=json.loads(last)["hash"] if last else "GENESIS", entries=n)
