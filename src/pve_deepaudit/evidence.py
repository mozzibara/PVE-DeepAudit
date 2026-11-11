"""Private, hashed, bounded evidence files with conservative secret redaction."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import uuid
from datetime import datetime, timezone
from typing import Any

SENSITIVE_KEY = re.compile(r"(?i)(?:password|passwd|secret|token|sshkeys|cipassword|authorization|cookie|private[_-]?key|api[_-]?key|access[_-]?token)")

SECRET_LINE = re.compile(
    r"(?i)(?:password|passwd|secret|api[_-]?key|access[_-]?token|token|sshkeys|cipassword|authorization|cookie|private[_-]?key)\s*(?:[:=]|\s)\s*\S+"
)
SECRET_INLINE = re.compile(
    r"(?i)(\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|authorization|cookie)\b\s*[:=]\s*)([^\s,;}]+)"
)


def redact(text: str) -> str:
    # JSON-aware redaction preserves the payload's parseability for downstream rules.
    try:
        document = json.loads(text)
    except (ValueError, TypeError):
        document = None
    if isinstance(document, (dict, list)):
        examined = 0
        def scrub(value: Any, depth: int = 0) -> Any:
            nonlocal examined
            examined += 1
            if examined > 100_000 or depth > 32:
                raise ValueError("JSON redaction depth/size limit reached")
            if isinstance(value, dict):
                return {k: ("[REDACTED]" if SENSITIVE_KEY.search(str(k)) else scrub(v, depth + 1))
                        for k, v in value.items()}
            if isinstance(value, list):
                return [scrub(x, depth + 1) for x in value]
            if isinstance(value, str):
                if SECRET_LINE.search(value):
                    return "[REDACTED: possible credential value]"
                return SECRET_INLINE.sub(r"\1[REDACTED]", value)
            return value
        try:
            return json.dumps(scrub(document), ensure_ascii=False, indent=2)
        except (RecursionError, ValueError):
            return "[REDACTED: JSON structure exceeded safety limits]"
    result: list[str] = []
    for line in text.splitlines():
        if SECRET_LINE.search(line):
            # Keep only the key name, not the value or other data on the same line.
            result.append("[REDACTED: possible credential line]")
        else:
            result.append(SECRET_INLINE.sub(r"\1[REDACTED]", line))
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
        out = redact(stdout[:cap])
        err = redact(stderr[:cap])
        truncated = len(stdout) > cap or len(stderr) > cap
        eid = f"{len(self.records) + 1:04d}"
        rel = f"evidence/{eid}.json"
        body = {"id": eid, "category": category, "name": name,
                "argv": argv, "status": status, "returncode": rc,
                "elapsed_seconds": elapsed, "stdout": out, "stderr": err,
                "truncated": truncated}
        serialized = json.dumps(body, ensure_ascii=False, indent=2)
        self.write(rel, serialized)
        record = {"id": eid, "category": category, "name": name,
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
