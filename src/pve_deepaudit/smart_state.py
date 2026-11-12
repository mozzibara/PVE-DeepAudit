"""Distinguish smartctl standby from failed device access.

An exit code of 2 alone is not proof of standby: a missing /dev node can
return the same code. Only explicit smartctl JSON evidence qualifies.
"""
from __future__ import annotations

import re
from typing import Any


def smart_exit_bits(raw: dict[str, Any] | None, returncode: Any) -> int | None:
    # Process exit code and embedded JSON status normally agree. If they
    # disagree, preserve the union of warning/fatal bits instead of trusting
    # a potentially partial JSON payload over the actual subprocess result.
    statuses: list[int] = []
    if type(returncode) is int and 0 <= returncode <= 255:
        statuses.append(returncode)
    if isinstance(raw, dict):
        state = raw.get("smartctl", {})
        if isinstance(state, dict) and "exit_status" in state:
            embedded = state["exit_status"]
            if type(embedded) is not int or not 0 <= embedded <= 255:
                return None
            statuses.append(embedded)
    if not statuses:
        return None
    result = 0
    for value in statuses:
        result |= value
    return result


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
