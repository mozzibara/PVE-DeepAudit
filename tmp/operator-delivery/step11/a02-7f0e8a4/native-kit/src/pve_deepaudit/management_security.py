"""Fail-closed, read-only observations of the PVE management plane.

TLS files are candidates, not a network observation of the certificate in use.
TFA lists are caller-scoped; no visible records never means MFA is absent.
"""
from __future__ import annotations

from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import json
import re
from typing import Any
from .auth_assurance import tfa_principal_coverage


def _emit(code: str, severity: str, title: str, detail: str,
          refs: list[str], target: str) -> dict[str, Any]:
    return {"rule_id": code, "severity": severity, "title": title,
            "detail": detail[:1000], "evidence_ids": list(dict.fromkeys(refs)),
            "target": target, "source": "native:deterministic"}


def _rec(records: dict[str, dict[str, Any]], key: str) -> dict[str, Any] | None:
    value = records.get(key)
    return value if isinstance(value, dict) else None


def _valid(item: dict[str, Any] | None) -> bool:
    return bool(item and item.get("status") == "ok" and not item.get("truncated"))


def _json(item: dict[str, Any] | None) -> Any:
    if not _valid(item):
        return None
    try:
        return json.loads(item["_stdout"])
    except (ValueError, TypeError, KeyError):
        return None


def management_security_checks(records: dict[str, dict[str, Any]],
                               *, now: datetime | None = None) -> list[dict[str, Any]]:
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    result: list[dict[str, Any]] = []
    custom = _rec(records, "pve-custom-cert")
    default = _rec(records, "pve-default-cert")
    key = _rec(records, "pve-custom-cert-key-present")
    proxy = _rec(records, "pveproxy-defaults")
    overridden = bool(proxy and "PVE_DEEPAUDIT_TLS_KEY_OVERRIDE=1" in
                      proxy.get("_stdout", ""))
    refs = [v["id"] for v in (custom, default, key, proxy) if v and v.get("id")]
    # Custom certificate and key must both exist. TLS_KEY_FILE points to an
    # arbitrary uninspected key path, so its presence blocks selection claims.
    cert = (None if overridden else custom if _valid(custom) and _valid(key)
            else default if _valid(default) else None)
    if cert is None:
        result.append(_emit("PVE_CERT_UNVERIFIED", "unknown",
            "Management TLS certificate source is unverified",
            "On-disk cert/key unavailable or overridden; active served TLS is not measured",
            refs, "pveproxy/tls"))
    else:
        body = cert.get("_stdout", "")
        expiry = re.search(r"(?m)^\s*Not After\s*:\s*(.+?)\s*$", body)
        try:
            dt = parsedate_to_datetime(expiry.group(1)) if expiry else None
            if dt is not None and dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
        except (ValueError, TypeError, IndexError):
            dt = None
        if dt is None:
            result.append(_emit("PVE_CERT_EXPIRY_UNKNOWN", "unknown",
                "Candidate TLS certificate expiry is unverified",
                "No parseable Not After value in the candidate certificate",
                [cert["id"]], "pveproxy/tls"))
        else:
            remaining = (dt - current).total_seconds() / 86400
            if remaining < 0:
                result.append(_emit("PVE_CERT_EXPIRED", "critical",
                    "Candidate TLS certificate has expired",
                    "Selected certificate file expired; inspect actual served certificate",
                    [cert["id"]], "pveproxy/tls"))
            elif remaining <= 30:
                result.append(_emit("PVE_CERT_EXPIRING", "warning",
                    "Candidate TLS certificate expires within 30 days",
                    f"Candidate certificate expiry in {remaining:.1f} days; served TLS not checked",
                    [cert["id"]], "pveproxy/tls"))
        if "X509v3 Subject Alternative Name" not in body:
            result.append(_emit("PVE_CERT_SAN_UNKNOWN", "info",
                "No SAN observed in candidate certificate",
                "The certificate file lacks an observed Subject Alternative Name extension",
                [cert["id"]], "pveproxy/tls"))
        alg = re.search(r"Public Key Algorithm:\s*(\S+)", body)
        bits = re.search(r"Public-Key:\s*\((\d+)\s+bit\)", body)
        if alg and bits:
            key_alg, nbits = alg.group(1).lower(), int(bits.group(1))
            if ((key_alg == "rsaencryption" and nbits < 2048) or
                    (key_alg == "id-ecpublickey" and nbits < 224)):
                result.append(_emit("PVE_CERT_WEAK_KEY", "warning",
                    "Candidate TLS certificate has a weak public key",
                    f"Public key: {key_alg} {nbits} bits; no private key accessed",
                    [cert["id"]], "pveproxy/tls"))
    # Official GET metadata omits the PEM on the evidence boundary. The
    # loopback TLS fingerprint proves only what localhost:8006 serves now,
    # not browser CA trust or WAN accessibility.
    api_cert = _rec(records, "pve-certificates-info")
    projected = _json(api_cert)
    live = _rec(records, "pve-live-tls")
    live_info = _json(live)
    if not isinstance(projected, list):
        result.append(_emit("PVE_CERT_API_UNKNOWN", "unknown",
            "PVE certificate metadata GET unavailable",
            "Certificate information was not safely projected or API denied access",
            [api_cert["id"]] if api_cert and api_cert.get("id") else [], "pveproxy/tls"))
    else:
        for item in projected:
            if not isinstance(item, dict) or item.get("file") == "pve-root-ca.pem":
                continue
            exp = item.get("notafter")
            if type(exp) is not int:
                result.append(_emit("PVE_CERT_API_EXPIRY_UNKNOWN", "unknown",
                    "API certificate validity unavailable", "Certificate expiry missing in safe projection",
                    [api_cert["id"]], "pveproxy/tls"))
                continue
            remaining = (exp - current.timestamp()) / 86400
            if remaining < 0:
                result.append(_emit("PVE_CERT_API_EXPIRED", "warning",
                    "PVE candidate certificate expired",
                    f"{item['file']}: expired on-disk candidate; this is not proof that pveproxy serves it",
                    [api_cert["id"]], "pveproxy/tls"))
            elif remaining <= 30:
                result.append(_emit("PVE_CERT_API_EXPIRING", "warning",
                    "PVE certificate metadata expires within 30 days",
                    f"{item['file']}: expiry in {remaining:.1f} days",
                    [api_cert["id"]], "pveproxy/tls"))
            if item.get("san_entries") == 0:
                result.append(_emit("PVE_CERT_API_NO_SAN", "info",
                    "Certificate without SAN entries",
                    f"{item['file']}: certificate does not expose SAN entries",
                    [api_cert["id"]], "pveproxy/tls"))
            bits = item.get("key_bits")
            alg = str(item.get("key_type") or "").lower()
            if type(bits) is int and ((alg in ("rsa", "rsaencryption") and bits < 2048)
                                      or (alg in ("ec", "id-ecpublickey") and bits < 224)):
                result.append(_emit("PVE_CERT_API_WEAK_KEY", "warning",
                    "Certificate weak public key (API)",
                    f"{item['file']}: key type={alg} bits={bits}",
                    [api_cert["id"]], "pveproxy/tls"))
    if not isinstance(live_info, dict) or not re.fullmatch(
            r"[0-9a-f]{64}", str(live_info.get("sha256") or "")):
        result.append(_emit("PVE_TLS_LIVE_UNKNOWN", "unknown",
            "Loopback TLS serving certificate not verified",
            "127.0.0.1:8006 may not be listening or handshake failed; remote TLS remains unmeasured",
            [live["id"]] if live and live.get("id") else [], "pveproxy/tls"))
    elif isinstance(projected, list):
        matched = [x for x in projected if isinstance(x, dict)
                   and x.get("file") != "pve-root-ca.pem"
                   and x.get("sha256") == live_info["sha256"]]
        if not matched:
            result.append(_emit("PVE_TLS_CERT_MISMATCH", "warning",
                "Served TLS certificate does not match PVE API candidates",
                "Localhost listener SHA-256 fingerprint does not match enumerated PVE certificates; investigate overrides or proxying",
                [x["id"] for x in (live, api_cert) if x and x.get("id")], "pveproxy/tls"))
        elif type(matched[0].get("notafter")) is int and matched[0]["notafter"] < current.timestamp():
            result.append(_emit("PVE_TLS_LIVE_EXPIRED", "critical",
                "Loopback TLS served certificate is expired",
                "Served certificate fingerprint matched expired PVE certificate metadata",
                [x["id"] for x in (live, api_cert) if x and x.get("id")], "pveproxy/tls"))
        if matched and all(x.get("san_matches_requested_host") is False for x in matched):
            result.append(_emit("PVE_CERT_SAN_HOST_MISMATCH", "warning",
                "Served TLS certificate does not include expected management host",
                "User-specified management-host is not in the served certificate SAN; name is not persisted",
                [x["id"] for x in (live, api_cert) if x and x.get("id")], "pveproxy/tls"))
    time = _rec(records, "time-sync")
    if not _valid(time):
        result.append(_emit("PVE_TIME_SYNC_UNKNOWN", "unknown",
            "Time synchronization status unavailable",
            "timedatectl unavailable; alternate chrony/ntp service not ruled out",
            [time["id"]] if time and time.get("id") else [], "time"))
    elif not re.search(r"(?m)^NTPSynchronized=yes\s*$", time.get("_stdout", "")):
        result.append(_emit("PVE_TIME_SYNC_UNVERIFIED", "unknown",
            "Host time synchronization is not established",
            "timedatectl does not report synchronized; check alternative NTP clients",
            [time["id"]], "time"))
    for service in ("pveproxy", "pvedaemon", "pve-cluster", "pvestatd"):
        rec = _rec(records, "pve-service-" + service)
        if not rec or rec.get("status") not in ("ok", "error") or rec.get("truncated"):
            result.append(_emit("PVE_SERVICE_UNKNOWN", "unknown",
                "Core PVE service status unavailable", f"{service}: no reliable systemctl result",
                [rec["id"]] if rec and rec.get("id") else [], "service/" + service))
        elif rec.get("_stdout", "").strip() != "active":
            result.append(_emit("PVE_SERVICE_INACTIVE", "warning",
                "Core PVE service is not active", f"{service}: systemctl is-active is not active",
                [rec["id"]], "service/" + service))
    # Unit enablement is configuration, not proof that a firewall is
    # enforcing packet filters. PVE 8 (legacy) and PVE 9 (nft) may differ.
    fw_legacy = _rec(records, "legacy-firewall-unit")
    fw_nft = _rec(records, "nft-firewall-unit")
    fw = (fw_legacy, fw_nft)
    observed = [
        rec.get("_stdout", "").strip().lower()
        if rec and rec.get("status") in ("ok", "error") and not rec.get("truncated")
        else None for rec in fw
    ]
    fw_refs = [rec["id"] for rec in fw if rec and rec.get("id")]
    disabled = {"disabled", "masked"}
    if all(x is None for x in observed):
        result.append(_emit("PVE_FIREWALL_BACKEND_UNKNOWN", "unknown",
            "Firewall backend service state unavailable",
            "Neither pve-firewall nor proxmox-firewall unit enablement was readable",
            fw_refs, "firewall"))
    elif all(x in disabled for x in observed):
        result.append(_emit("PVE_FIREWALL_UNITS_DISABLED", "info",
            "Both PVE firewall services are disabled",
            "Unit enablement only; external host nftables or upstream firewall may still apply",
            fw_refs, "firewall"))
    elif all(x == "enabled" for x in observed):
        result.append(_emit("PVE_FIREWALL_DUAL_BACKEND", "info",
            "Both PVE firewall services appear enabled",
            "Review effective backend migration; both enabled does not prove either service active",
            fw_refs, "firewall"))
    enabled_backends = dict(zip(("legacy", "nft"), observed))
    for backend, unit in (("legacy", "legacy-firewall-active"),
                          ("nft", "nft-firewall-active")):
        active_rec = _rec(records, unit)
        state = (active_rec.get("_stdout", "").strip().lower()
                 if active_rec and active_rec.get("status") in ("ok", "error")
                 and not active_rec.get("truncated") else "unknown")
        if enabled_backends[backend] == "enabled" and state != "active":
            result.append(_emit("PVE_FIREWALL_UNIT_NOT_RUNNING",
                "unknown" if state == "unknown" else "warning",
                "Configured PVE firewall service not confirmed active",
                f"{backend}: systemd is-enabled=enabled, is-active={state}; upstream filters may still apply",
                [x["id"] for x in ((fw_legacy if backend == "legacy" else fw_nft), active_rec)
                 if x and x.get("id")], f"firewall/{backend}"))
    nft_record = _rec(records, "nft-tables")
    nft_data = _json(nft_record)
    nft_active = _rec(records, "nft-firewall-active")
    if (nft_active and nft_active.get("_stdout", "").strip() == "active" and
            (not isinstance(nft_data, dict) or not nft_data.get("proxmox_tables"))):
        result.append(_emit("PVE_NFT_TABLES_UNVERIFIED", "unknown",
            "Active nft firewall has no verified Proxmox table inventory",
            "nft list tables is a structural observation, not proof of effective traffic filtering",
            [x["id"] for x in (nft_record, nft_active) if x and x.get("id")],
            "firewall/nft"))
    runtime_nft = _rec(records, "nft-ruleset")
    runtime_stats = _json(runtime_nft)
    if nft_active and nft_active.get("_stdout", "").strip() == "active":
        if (not isinstance(runtime_stats, dict) or
                type(runtime_stats.get("hook_chains")) is not int or
                runtime_stats["hook_chains"] == 0):
            result.append(_emit("PVE_NFT_HOOKS_UNVERIFIED", "unknown",
                "Active nft firewall has no confirmed Proxmox hook chains",
                "Bounded nft ruleset projection did not confirm an input/forward/output Proxmox hook; actual filtering still needs independent review",
                [x["id"] for x in (runtime_nft, nft_active) if x and x.get("id")],
                "firewall/nft"))
    user_rec = _rec(records, "pve-users")
    users = _json(user_rec)
    tokens = [v for k, v in records.items()
              if k.startswith("token-metadata-") and isinstance(v, dict)]
    if (not isinstance(users, list) or len(users) > 32 or len(tokens) < len(users)
            or any(not isinstance(_json(x), dict) for x in tokens)):
        result.append(_emit("PVE_TOKEN_COVERAGE_UNKNOWN", "unknown",
            "API token metadata coverage is incomplete",
            "User inventory or token list is bounded, inaccessible or malformed",
            [x["id"] for x in tokens if x.get("id")] +
            ([user_rec["id"]] if user_rec and user_rec.get("id") else []),
            "pve-auth/tokens"))
    for rec in tokens:
        val = _json(rec)
        if not isinstance(val, dict):
            continue
        if type(val.get("unrestricted")) is int and val["unrestricted"] > 0:
            result.append(_emit("PVE_TOKEN_PRIVSEP_OFF", "warning",
                "API tokens without privilege separation",
                f"{val['unrestricted']} token(s) with privsep=0 in one visible account",
                [rec["id"]], "pve-auth/tokens"))
        if type(val.get("no_expiry")) is int and val["no_expiry"] > 0:
            result.append(_emit("PVE_TOKEN_NO_EXPIRY", "info",
                "Non-expiring API tokens observed",
                f"{val['no_expiry']} token(s) with expire=0",
                [rec["id"]], "pve-auth/tokens"))
    tfa = _rec(records, "pve-tfa-metadata")
    tfa_summary = _json(tfa)
    if not isinstance(tfa_summary, dict):
        result.append(_emit("PVE_TFA_COVERAGE_UNKNOWN", "unknown",
            "TFA inventory unavailable",
            "Scoped TFA endpoint failed or response was not safely projected",
            [tfa["id"]] if tfa and tfa.get("id") else [], "pve-auth/tfa"))
    elif tfa_summary.get("entries_total") == 0:
        result.append(_emit("PVE_TFA_ZERO_VISIBLE", "unknown",
            "No TFA entries visible to current caller",
            "Permission-filtered API results do not prove that MFA is absent",
            [tfa["id"]], "pve-auth/tfa"))
    elif isinstance(tfa_summary, dict):
        active = tfa_summary.get("enabled_total")
        disabled_count = tfa_summary.get("disabled_total")
        uncertain = tfa_summary.get("uncertain_total")
        if any(type(x) is not int or x < 0 for x in
               (active, disabled_count, uncertain)) or (
                active + disabled_count + uncertain != tfa_summary.get("entries_total")):
            result.append(_emit("PVE_TFA_COVERAGE_UNKNOWN", "unknown",
                "TFA activation metadata malformed",
                "TFA entries could not be safely classified into enabled, disabled and unknown",
                [tfa["id"]], "pve-auth/tfa"))
        else:
            if disabled_count:
                result.append(_emit("PVE_TFA_DISABLED_ENTRIES", "info",
                    "Disabled TFA entries observed",
                    f"{disabled_count} second-factor entries are explicitly disabled",
                    [tfa["id"]], "pve-auth/tfa"))
            if uncertain:
                result.append(_emit("PVE_TFA_ACTIVATION_UNKNOWN", "unknown",
                    "TFA activation flags incomplete",
                    f"{uncertain} entries have no verified enable flag; enrollment is not proof of active MFA",
                    [tfa["id"]], "pve-auth/tfa"))
            if not active:
                result.append(_emit("PVE_TFA_NO_ACTIVE_VISIBLE", "unknown",
                    "No confirmed active TFA entries visible",
                    "Permission-filtered results or disabled/unknown factors cannot prove user MFA posture",
                    [tfa["id"]], "pve-auth/tfa"))
    principal_coverage = tfa_principal_coverage(users, tfa_summary, now=current)
    if principal_coverage["status"] != "observed-partial":
        result.append(_emit("PVE_TFA_PRINCIPAL_COVERAGE_UNKNOWN", "unknown",
            "Cannot correlate per-account second factor enrollment",
            "PVE users/TFA API denied, malformed or lacked hashed principal detail",
            [x["id"] for x in (user_rec, tfa) if x and x.get("id")], "pve-auth/tfa"))
    elif principal_coverage["no_enabled_factor_observed"]:
        result.append(_emit("PVE_TFA_ACCOUNT_FACTOR_UNCONFIRMED", "warning",
            "Active visible accounts without confirmed enabled second factor",
            f"{principal_coverage['no_enabled_factor_observed']} of {principal_coverage['active_visible']} visible active accounts have no confirmed enabled authentication factor; caller ACLs may hide additional entries",
            [x["id"] for x in (user_rec, tfa) if x and x.get("id")], "pve-auth/tfa"))
    if principal_coverage["status"] == "observed-partial" and principal_coverage["uncertain_factor"]:
        result.append(_emit("PVE_TFA_PRINCIPAL_ACTIVATION_UNKNOWN", "unknown",
            "Second factor state is uncertain for active visible accounts",
            f"{principal_coverage['uncertain_factor']} visible active accounts have ambiguous factor activation; recovery-only is not counted as an active second factor",
            [x["id"] for x in (user_rec, tfa) if x and x.get("id")], "pve-auth/tfa"))
    # Even successful per-user token GETs do not prove the entire PVE user
    # population is visible to the current principal.
    if isinstance(users, list):
        result.append(_emit("PVE_TOKEN_SCOPE_UNVERIFIED", "unknown",
            "Global API-token coverage not established",
            "The users list and per-user token GETs are permission-scoped; successful calls are not a global audit",
            [user_rec["id"]] if user_rec and user_rec.get("id") else [],
            "pve-auth/tokens"))
    return result
