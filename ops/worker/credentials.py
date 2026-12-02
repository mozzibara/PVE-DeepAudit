"""Opaque, bounded GitHub bearer credential envelope; no JWT introspection.

GitHub's stateless installation tokens are variable-length and may contain
dots and hyphens. Only the transport-safe ASCII envelope is checked here.
Actual authentication and authorization remain exclusively GitHub's job.
"""
import re

MAX_TOKEN_BYTES=8192
MAX_FILE_BYTES=MAX_TOKEN_BYTES+2


def validate(token):
    if (type(token) is not str or not 20<=len(token)<=MAX_TOKEN_BYTES
            or re.fullmatch(r"[A-Za-z0-9_.-]+",token) is None):
        raise ValueError("Invalid read credential")
    return token


def parse(raw):
    if type(raw) is not bytes or len(raw)>MAX_FILE_BYTES:
        raise ValueError("Invalid read credential")
    if raw.endswith(b"\r\n"):
        raw=raw[:-2]
    elif raw.endswith(b"\n"):
        raw=raw[:-1]
    try:
        token=raw.decode("ascii")
    except UnicodeError:
        raise ValueError("Invalid read credential") from None
    return validate(token)
