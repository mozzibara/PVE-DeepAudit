"""Caller-scoped account-to-TFA correlation on identifier hashes only.

A readable list is not proof that the caller can enumerate every account or factor.
Never persist usernames, TFA credentials, token IDs, or secrets here.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import re
from typing import Any

_HASH = re.compile(r"[0-9a-f]{64}\Z")
_USER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,90}@[A-Za-z0-9][A-Za-z0-9_.-]{0,30}\Z")


def tfa_principal_coverage(users: Any, tfa: Any, *,
                           now: datetime | None = None) -> dict[str, Any]:
    """Compare the *visible* active user subset to visible enabled MFA entries.

    No absence proof is possible because both PVE endpoints can be ACL-filtered.
    Unknown expiration/enabled flags never qualify a principal as active.
    """
    output: dict[str, Any] = {
        "status": "unknown", "visible_accounts": None, "active_visible": None,
        "enabled_factor_confirmed": None, "no_enabled_factor_observed": None,
        "uncertain_factor": None, "principal_hashes_without_confirmed_factor": [],
        "global_coverage_proven": False, "missing_mfa_proven": False,
        "scope": "caller-visible-principals-only-not-privilege-or-login-enforcement-proof",
    }
    if not isinstance(users, list) or not isinstance(tfa, dict):
        return output
    principals = tfa.get("principals")
    if not isinstance(principals, dict) or len(users) > 1000 or len(principals) > 1000:
        return output
    epoch = int((now or datetime.now(timezone.utc)).timestamp())
    active: set[str] = set()
    seen: set[str] = set()
    for user in users:
        if not isinstance(user, dict):
            return output
        digest = user.get("principal_sha256")
        if digest is None and isinstance(user.get("userid"), str) and _USER.fullmatch(user["userid"]):
            # Only for pre-v0.5.11 in-memory/legacy fixtures.
            digest = hashlib.sha256(user["userid"].encode("utf-8")).hexdigest()
        if not isinstance(digest, str) or not _HASH.fullmatch(digest) or digest in seen:
            return output
        seen.add(digest)
        enabled = user.get("enable")
        exp = user.get("expire")
        if exp is not None and (type(exp) is not int or exp < 0):
            return output
        if (enabled is True or enabled == 1 or enabled == "1") and (
                exp in (None, 0) or exp > epoch):
            active.add(digest)
    confirmed = no_factor = uncertain = 0
    candidates: list[str] = []
    for digest in sorted(active):
        state = principals.get(digest)
        if state is None:
            no_factor += 1
            candidates.append(digest[:16])
            continue
        if not isinstance(state, dict) or any(
                type(state.get(key)) is not int or not 0 <= state[key] <= 1000
                for key in ("enabled", "disabled", "uncertain",
                            "enabled_factors", "recovery")):
            return output
        if state["enabled_factors"] > state["enabled"]:
            return output
        if state["enabled_factors"]:
            confirmed += 1
        elif state["uncertain"]:
            uncertain += 1
        else:
            no_factor += 1
            candidates.append(digest[:16])
    output.update(status="observed-partial", visible_accounts=len(users),
                  active_visible=len(active), enabled_factor_confirmed=confirmed,
                  no_enabled_factor_observed=no_factor, uncertain_factor=uncertain,
                  principal_hashes_without_confirmed_factor=candidates[:128])
    return output
