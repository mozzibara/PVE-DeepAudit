"""Detached-key HMAC attestation for a previously generated audit run.

Unlike unkeyed evidence hashes stored in the same directory, HMAC verification
can detect synchronized edits to report.json and all evidence when the
attestation key is kept outside the run directory.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path

from .verify import verify_run

SEAL_NAME = "audit-attestation.json"
DOMAIN = b"pve-deepaudit-run-v1\x00"


def _secret(path: Path) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise ValueError("Attestation key must be a regular non-symlink file")
    if path.stat().st_mode & 0o077:
        raise ValueError("Attestation key must have mode 0600 or more restrictive")
    if path.stat().st_size < 32 or path.stat().st_size > 8192:
        raise ValueError("Attestation key must be 32 to 8192 bytes")
    return path.read_bytes()


def _run(run_dir: Path) -> Path:
    if run_dir.is_symlink():
        raise ValueError("Refusing symlinked run directory")
    root = run_dir.expanduser().resolve(strict=True)
    if not root.is_dir() or (root / "report.json").is_symlink():
        raise ValueError("Invalid audit run")
    return root


def _external_key(run_root: Path, key_file: Path) -> bytes:
    requested = key_file.expanduser()
    key_abs = requested.resolve(strict=True)
    if key_abs.is_relative_to(run_root):
        raise ValueError("Attestation key must remain outside the audit run")
    return _secret(requested)


def _signature(report_bytes: bytes, key: bytes) -> str:
    return hmac.new(key, DOMAIN + report_bytes, hashlib.sha256).hexdigest()


def seal_run(run_dir: Path, key_file: Path) -> dict[str, str]:
    root = _run(run_dir)
    verdict = verify_run(root)
    if not verdict["ok"]:
        raise ValueError("Cannot attest an audit run with invalid evidence references or hashes")
    key = _external_key(root, key_file)
    report = (root / "report.json").read_bytes()
    data = {
        "scheme": "hmac-sha256-v1",
        "report_sha256": hashlib.sha256(report).hexdigest(),
        "hmac_sha256": _signature(report, key),
        "note": "Keep key independently from run; HMAC proves integrity only relative to the secret.",
    }
    output = root / SEAL_NAME
    if output.exists() or output.is_symlink():
        raise FileExistsError("Audit attestation already exists; will not overwrite")
    fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fp:
            json.dump(data, fp, indent=2)
    except BaseException:
        output.unlink(missing_ok=True)
        raise
    return {"status": "sealed", "file": str(output)}


def verify_seal(run_dir: Path, key_file: Path) -> dict[str, object]:
    root = _run(run_dir)
    evidence = verify_run(root)
    seal = root / SEAL_NAME
    if seal.is_symlink() or not seal.is_file() or seal.stat().st_size > 4096:
        return {"ok": False, "reason": "Attestation missing, symlinked, or invalid"}
    try:
        signed = json.loads(seal.read_text(encoding="utf-8"))
        report = (root / "report.json").read_bytes()
        key = _external_key(root, key_file)
        signed_digest = signed["report_sha256"]
        signature = signed["hmac_sha256"]
        valid = (signed.get("scheme") == "hmac-sha256-v1" and
                 hmac.compare_digest(signed_digest, hashlib.sha256(report).hexdigest()) and
                 hmac.compare_digest(signature, _signature(report, key)))
    except (ValueError, KeyError, TypeError, OSError):
        valid = False
    return {"ok": bool(valid and evidence["ok"]),
            "report_hmac_valid": bool(valid),
            "evidence_valid": evidence["ok"],
            "note": "HMAC is meaningful only if the key was stored separately and protected."}
