"""Bounded, descriptor-validated input for untrusted local data files.

No checked-path-to-reopen race: open the descriptor once, reject symlinks,
FIFOs/devices and non-private keys, then read at most (limit + 1) bytes.
"""
from __future__ import annotations

import os
from pathlib import Path
import stat


def read_regular_bounded(path: Path, maximum: int, *,
                         min_bytes: int = 0,
                         require_private: bool = False,
                         require_single_link: bool = False) -> bytes:
    requested = Path(path).expanduser()
    if not requested.is_absolute() or requested.is_symlink():
        raise ValueError("Input must be an absolute regular non-symlink file")
    if not 0 <= min_bytes <= maximum <= 20_000_000:
        raise ValueError("Invalid input size policy")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(requested, flags)
    try:
        meta = os.fstat(descriptor)
        if not stat.S_ISREG(meta.st_mode):
            raise ValueError("Input is not a regular file")
        if require_single_link and meta.st_nlink != 1:
            raise ValueError("Linked input refused")
        if require_private and meta.st_mode & 0o077:
            raise ValueError("Private key input must have mode 0600 or stricter")
        if meta.st_size < min_bytes or meta.st_size > maximum:
            raise ValueError("Input exceeds permitted size bounds")
        chunks = []
        remaining = maximum + 1
        while remaining > 0:
            block = os.read(descriptor, min(65536, remaining))
            if not block:
                break
            chunks.append(block)
            remaining -= len(block)
        data = b"".join(chunks)
        if not min_bytes <= len(data) <= maximum:
            raise ValueError("Input changed size or exceeded limit while reading")
        # A file that was concurrently modified is not considered trustworthy.
        end_meta = os.fstat(descriptor)
        if ((meta.st_dev, meta.st_ino, meta.st_size, meta.st_mtime_ns, meta.st_ctime_ns, meta.st_nlink) !=
                (end_meta.st_dev, end_meta.st_ino, end_meta.st_size,
                 end_meta.st_mtime_ns, end_meta.st_ctime_ns, end_meta.st_nlink)):
            raise ValueError("Input changed during reading")
        return data
    finally:
        os.close(descriptor)
