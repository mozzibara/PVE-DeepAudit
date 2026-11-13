"""Private, hashed, bounded evidence files with conservative secret redaction."""
from __future__ import annotations

import hashlib
import base64
import binascii
from urllib.parse import unquote
import json
import os
from pathlib import Path
import re
import uuid
from datetime import datetime, timezone
from typing import Any

SENSITIVE_KEY = re.compile(
    r"(?i)(?:password|passwd|secret|token|credential|auth(?:orization)?|bearer|"
    r"session[_-]?key|passphrase|sshkeys|cipassword|cookie|private[_-]?key|"
    r"api[_-]?key|access[_-]?token)"
)

SECRET_LINE = re.compile(
    r"(?i)(?:password|passwd|secret|api[_-]?key|access[_-]?token|token|sshkeys|cipassword|authorization|cookie|private[_-]?key)\s*(?:[:=]|\s)\s*\S+"
)
SECRET_INLINE = re.compile(
    r"(?i)(\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|authorization|cookie)\b\s*[:=]\s*)([^\s,;}]+)"
)


_SENSITIVE_ASSIGNMENT = re.compile(
    r'(?i)(?:password|passwd|secret|token|sshkeys|cipassword|authorization|cookie|private[_-]?key|api[_-]?key)["\\]*\s*[:=]'
)
_URL_CREDENTIAL = re.compile(r'(?i)://[^/@\s]+:[^/@\s]+@')
_PEM_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")
_B64 = re.compile(r"(?<![A-Za-z0-9_+/-])[A-Za-z0-9_+/-]{20,}={0,2}(?![A-Za-z0-9_+/-])")


def _secret_shape(value: str) -> bool:
    return bool(SECRET_LINE.search(value) or SECRET_INLINE.search(value) or
                _SENSITIVE_ASSIGNMENT.search(value) or _URL_CREDENTIAL.search(value) or
                _PEM_KEY.search(value) or _JWT.search(value))


def _encoded_secret(match: re.Match[str]) -> str:
    token = match.group(0)
    if len(token) > 4096:
        return "[REDACTED: oversized encoded content]"
    candidate = token
    # Limit decoding work and recognize multiple commonly nested base64 layers.
    for _ in range(3):
        try:
            normalized = candidate.replace("-", "+").replace("_", "/")
            data = base64.b64decode(normalized + "=" * ((-len(normalized)) % 4),
                                    validate=True)
            decoded = data.decode("utf-8")
        except (ValueError, UnicodeDecodeError, binascii.Error):
            break
        if _secret_shape(decoded) or (decoded.startswith(("{", "[")) and
                                      SENSITIVE_KEY.search(decoded)):
            return "[REDACTED: encoded credential]"
        # Only descend when the entire decoded value is itself base64-shaped.
        if not re.fullmatch(r"[A-Za-z0-9_+/-]{20,}={0,2}", decoded):
            break
        candidate = decoded
    return token


def _scrub_value(value: Any, budget: list[int], depth: int = 0) -> Any:
    budget[0] += 1
    if budget[0] > 10000 or depth > 32:
        raise ValueError("Redaction complexity limit exceeded")
    if isinstance(value, dict):
        clean = {}
        for ordinal, (k, v) in enumerate(value.items()):
            label = str(k)
            # JSON keys can be dynamic values (e.g. "token=actual-secret").
            # Redacting only the value would still leak the credential in the key.
            suspect = (_secret_shape(label) or
                       (re.search(r"%[0-9A-Fa-f]{2}", label) and
                        _secret_shape(unquote(label))))
            safe_key = f"[REDACTED-KEY-{ordinal}]" if suspect else label
            clean[safe_key] = ("[REDACTED]" if SENSITIVE_KEY.search(label)
                               else _scrub_value(v, budget, depth + 1))
        return clean
    if isinstance(value, list):
        return [_scrub_value(item, budget, depth + 1) for item in value]
    if not isinstance(value, str):
        return value
    if len(value) > 120000:
        return "[REDACTED: oversized text]"
    stripped = value.strip()
    # Generated redaction markers are not user-supplied JSON documents.
    # Preserve this exact safe marker rather than relabeling it as malformed.
    if stripped == "[REDACTED: task identifier]":
        return stripped
    # Some PVE fields and logs contain a second JSON-serialized object as a
    # string. Recursively inspect it rather than only checking its outer key.
    if stripped.startswith(("{", "[")):
        try:
            nested = json.loads(stripped)
        except (ValueError, TypeError, RecursionError):
            # Preserve the outer JSON schema but discard malformed JSON-like
            # strings instead of echoing potentially secret partial content.
            return "[REDACTED: malformed embedded JSON]"
        if isinstance(nested, (dict, list)):
            return json.dumps(_scrub_value(nested, budget, depth + 1),
                              ensure_ascii=False, separators=(",", ":"))
    if _secret_shape(value):
        return "[REDACTED: possible credential value]"
    if "%" in value:
        decoded = value
        for _ in range(3):
            next_decoded = unquote(decoded)
            if next_decoded == decoded:
                break
            decoded = next_decoded
            if _secret_shape(decoded) or SENSITIVE_KEY.search(decoded):
                return "[REDACTED: URL-encoded credential]"
    return _B64.sub(_encoded_secret, value)


_UPID = re.compile(r"UPID:[A-Za-z0-9_.:@!-]{8,240}")


def _minimize_task_identifiers(text: str) -> str:
    """Task IDs include node, VM ID, user realm and timing metadata."""
    return _UPID.sub("[REDACTED: task identifier]", text)


def redact(text: str) -> str:
    """Fail closed on nested JSON and recognized encoded credentials.

    This is a best-effort data minimizer, not a mathematical guarantee against
    every possible encoding. Unrecognized opaque secrets should not be scanned.
    """
    if not isinstance(text, str):
        return "[REDACTED: non-text evidence]"
    if _PEM_KEY.search(text):
        return "[REDACTED: private key block]"
    try:
        document = json.loads(text)
    except (ValueError, TypeError, RecursionError):
        document = None
    if isinstance(document, (dict, list)):
        try:
            return json.dumps(_scrub_value(document, [0]), ensure_ascii=False, indent=2)
        except (RecursionError, ValueError):
            return "[REDACTED: JSON structure exceeded safety limits]"
    result = []
    for line in text.splitlines():
        try:
            result.append(str(_scrub_value(line, [0])))
        except (RecursionError, ValueError):
            result.append("[REDACTED: malformed embedded content]")
    return "\n".join(result)


class EvidenceStore:
    def __init__(self, output: Path) -> None:
        os.umask(0o077)
        output = output.expanduser().resolve()
        output.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.path = output / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid.uuid4().hex[:8])
        self.path.mkdir(mode=0o700)
        (self.path / "evidence").mkdir(mode=0o700)
        self.records: list[dict[str, Any]] = []

    def record(self, category: str, name: str, argv: list[str],
               status: str, stdout: str, stderr: str,
               rc: int | None, elapsed: float, cap: int) -> dict[str, Any]:
        out = redact(_minimize_task_identifiers(stdout[:cap]))
        err = redact(_minimize_task_identifiers(stderr[:cap]))
        truncated = len(stdout) > cap or len(stderr) > cap
        eid = f"{len(self.records) + 1:04d}"
        rel = f"evidence/{eid}.json"
        # Metadata can also carry credentials; the evidence manifest must never
        # reference unredacted command arguments or exception strings.
        safe_category, safe_name = redact(category), redact(name)
        safe_argv = [redact(_minimize_task_identifiers(str(item))) for item in argv][:64]
        body = {"id": eid, "category": safe_category, "name": safe_name,
                "argv": safe_argv, "status": status, "returncode": rc,
                "elapsed_seconds": elapsed, "stdout": out, "stderr": err,
                "truncated": truncated}
        serialized = json.dumps(body, ensure_ascii=False, indent=2)
        self.write(rel, serialized)
        record = {"id": eid, "category": safe_category, "name": safe_name,
                  "status": status, "returncode": rc,
                  "elapsed_seconds": elapsed, "path": rel,
                  "sha256": hashlib.sha256(serialized.encode()).hexdigest(),
                  "truncated": truncated, "_stdout": out, "_stderr": err}
        self.records.append(record)
        return record

    def write(self, relative: str, text: str) -> None:
        target = self.path / relative
        if target.is_symlink():
            raise ValueError("Refusing to overwrite symlink")
        with target.open("x", encoding="utf-8") as fp:
            fp.write(text)
        target.chmod(0o600)

    def json(self, relative: str, value: Any) -> None:
        self.write(relative, json.dumps(value, ensure_ascii=False, indent=2))

    def manifest(self) -> list[dict[str, Any]]:
        return [{k: v for k, v in r.items() if not k.startswith("_")}
                for r in self.records]
