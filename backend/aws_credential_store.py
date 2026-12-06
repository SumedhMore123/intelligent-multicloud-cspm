"""Keep user-provided AWS credentials in process memory only."""

import threading
import time

from .auth import SESSION_TTL


_credentials = {}
_lock = threading.Lock()


def store(subject, credentials):
    with _lock:
        _credentials[subject] = (dict(credentials), time.monotonic() + SESSION_TTL)


def get(subject):
    with _lock:
        entry = _credentials.get(subject)
        if entry is None:
            return None
        credentials, expires_at = entry
        if expires_at <= time.monotonic():
            _credentials.pop(subject, None)
            return None
        return dict(credentials)


def has(subject):
    return get(subject) is not None


def clear(subject):
    with _lock:
        _credentials.pop(subject, None)
