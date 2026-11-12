"""Distinguish smartctl standby from failed device access.

An exit code of 2 alone is not proof of standby: a missing /dev node can
return the same code. Only explicit smartctl JSON evidence qualifies.
"""
from __future__ import annotations

import re
from typing import Any


def smart_exit_bits(raw: dict[str, Any] | None, returncode: Any) -> int | None:
    source: Any = returncode
    if isinstance(raw, dict):
        state = raw.get("smartctl", {})
        if isinstance(state, dict) and "exit_status" in state:
            source = state["exit_status"]
    if type(source) is not int or source < 0 or source > 255:
        return None
    return source


def is_explicit_standby(raw: dict[str, Any] | None) -> bool:
    if not isinstance(raw, dict):
        return False
    power = raw.get("power_mode")
    if isinstance(power, dict) and power.get("is_standby") is True:
        return True
    smartctl = raw.get("smartctl")
    if not isinstance(smartctl, dict):
        return False
    messages = smartctl.get("messages")
    if not isinstance(messages, list):
        return False
    for item in messages[:30]:
        text = item.get("string") if isinstance(item, dict) else ""
        if isinstance(text, str) and re.search(
                r"(?i)\b(?:device|drive)\s+is\s+in\s+STANDBY\s+mode\b", text):
            return True
    return False
