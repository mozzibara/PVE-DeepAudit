"""Read-only host configuration archive byte-integrity checks (ProxSave gap).

Opt-in local-files-only; no archive extraction, no restore, no backup creation.
The checksum proves bytes were read consistently, NOT recoverability,
independent storage location, correct content, or encryption.
"""
from __future__ import annotations

from datetime import datetime, timezone
from .direct_evidence import record_direct
import hashlib
import os
from pathlib import Path
import re
import stat
from typing import Any

MAX_SIZE = 2_000_000_000
LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,39}\Z")


def _file_digest(raw_path: str) -> dict[str, Any]:
    path = Path(raw_path).expanduser()
    if not path.is_absolute() or path.is_symlink():
        raise ValueError("Host config archive must be an absolute regular file")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) |
                 getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0))
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_mode & 0o077:
            raise ValueError("Host config archive must be private regular file (mode 0600)")
        if not 1 <= before.st_size <= MAX_SIZE:
            raise ValueError("Host configuration archive exceeds bounded size")
        digest = hashlib.sha256()
        received = 0
        while True:
            block = os.read(fd, min(1024 * 1024, MAX_SIZE + 1 - received))
            if not block:
                break
            digest.update(block)
            received += len(block)
            if received > MAX_SIZE:
                raise ValueError("Host configuration archive grew beyond bound")
        after = os.fstat(fd)
        if received != before.st_size or any(
                getattr(before, name) != getattr(after, name)
                for name in ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")):
            raise ValueError("Host configuration archive changed during read")
        return {
            "sha256": digest.hexdigest(), "bytes": received,
            "mtime_utc": datetime.fromtimestamp(before.st_mtime, timezone.utc).isoformat(),
            "_device": before.st_dev, "_inode": before.st_ino,
        }
    finally:
        os.close(fd)


def _specs(inputs: list[str]) -> dict[str, str]:
    if len(inputs) > 8:
        raise ValueError("Too many host config archive inputs")
    parsed = {}
    for item in inputs:
        if "=" not in item:
            raise ValueError("Host archive spec must be LABEL=/absolute/file")
        label, path = item.split("=", 1)
        if not LABEL.fullmatch(label) or label in parsed:
            raise ValueError("Invalid/duplicate host config archive label")
        parsed[label] = path
    return parsed


def inspect_host_archives(primary_specs: list[str], copy_specs: list[str],
                          store: Any) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    originals, copies = _specs(primary_specs), _specs(copy_specs)
    if not originals or set(copies) - set(originals):
        raise ValueError("Host config copy must refer to a declared original")
    result = {"status": "partial", "trust": "local-file-integrity-only",
              "archives": [], "evidence_ids": [],
              "scope": "private regular file checksums only; no restore/content/encryption/independence proof"}
    findings = []
    for label, filename in originals.items():
        try:
            original = _file_digest(filename)
            copied = _file_digest(copies[label]) if label in copies else None
            same_bytes = (original["sha256"] == copied["sha256"]
                          if copied is not None else None)
            independent_inode = ((original["_device"], original["_inode"]) !=
                                 (copied["_device"], copied["_inode"])
                                 if copied is not None else None)
            projected = {
                "label": label, "sha256": original["sha256"], "bytes": original["bytes"],
                "mtime_utc": original["mtime_utc"],
                "second_copy_same_bytes": same_bytes,
                "separate_file_inode": independent_inode,
                "scope": "local inode distinction is not independent physical media",
            }
            rec = record_direct(store, "host-config-integrity", label,
                ["hash-host-config-archive", label], "ok",
                __import__("json").dumps(projected), "", 0, 0.0, 1500)
            result["archives"].append({**projected, "evidence_id": rec["id"]})
            result["evidence_ids"].append(rec["id"])
            if copied is None:
                code, severity, detail = (
                    "HOST_CONFIG_COPY_UNVERIFIED", "unknown",
                    "No second local archive file was supplied; external/offsite copies not proven")
            elif not same_bytes:
                code, severity, detail = (
                    "HOST_CONFIG_COPY_HASH_MISMATCH", "warning",
                    "Second archive bytes differ from original; restore usefulness unverified")
            elif not independent_inode:
                code, severity, detail = (
                    "HOST_CONFIG_COPY_NOT_INDEPENDENT", "unknown",
                    "Second path resolves to same underlying file/inode")
            else:
                code, severity, detail = (
                    "HOST_CONFIG_MEDIA_INDEPENDENCE_UNKNOWN", "unknown",
                    "Bytes match across two distinct files; physical/offsite independence unverified")
            findings.append({
                "rule_id": code, "severity": severity,
                "title": "Proxmox host configuration archive copy assurance",
                "detail": detail, "target": "host-config/" + label,
                "evidence_ids": [rec["id"]], "source": "native:read-only-local-archive",
            })
        except (OSError, ValueError, OverflowError):
            rec = record_direct(store, "host-config-integrity", label,
                ["hash-host-config-archive", label], "error", "",
                "Unreadable/private/size-constrained archive or file changed",
                None, 0.0, 500)
            result["evidence_ids"].append(rec["id"])
            findings.append({
                "rule_id": "HOST_CONFIG_ARCHIVE_INTEGRITY_UNKNOWN",
                "severity": "unknown",
                "title": "Host configuration archive checksum not established",
                "detail": "File validation failed; archive content and restore utility are unproven",
                "target": "host-config/" + label, "evidence_ids": [rec["id"]],
                "source": "native:read-only-local-archive",
            })
    return result, findings
