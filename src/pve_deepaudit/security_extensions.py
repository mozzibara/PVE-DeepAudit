"""Read-only Proxmox security observations inspired by ProxGuard rules.

No remediation commands, config writes, external network probes, or claims
about WAN reachability. A missing or malformed input is UNKNOWN, not secure.
"""
from __future__ import annotations

import ipaddress
from .management_security import management_security_checks
import re
from typing import Any


def _finding(rule: str, severity: str, title: str, detail: str,
             evidence: list[str], target: str) -> dict[str, Any]:
    return {
        "rule_id": rule, "severity": severity, "title": title,
        "detail": detail[:1000], "target": target,
        "evidence_ids": evidence, "source": "native:deterministic",
    }


def parse_proxy_defaults(raw: str) -> dict[str, str] | None:
    """Extract four known keys from /etc/default/pveproxy without shell execution.

    Reject dynamic/invalid assignments instead of treating them as effective
    restrictions. A later assignment overrides an earlier assignment.
    """
    values: dict[str, str] = {}
    if not isinstance(raw, str) or len(raw) > 120_000:
        return None
    interested = {"ALLOW_FROM", "DENY_FROM", "POLICY", "LISTEN_IP"}
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped == "PVE_DEEPAUDIT_UNSUPPORTED_CONFIG=1":
            return None
        match = re.match(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", stripped)
        if not match or match.group(1) not in interested:
            continue
        key, rhs = match.groups()
        if rhs.startswith(("'", '"')):
            quote = rhs[0]
            end = rhs.find(quote, 1)
            if end < 0 or (rhs[end + 1:].strip() and
                           not rhs[end + 1:].strip().startswith("#")):
                return None
            value = rhs[1:end].strip()
        else:
            value = rhs.split("#", 1)[0].strip()
        if any(x in value for x in ("$", chr(96), ";", "\\", "\x00")):
            return None
        values[key] = value[:1000]
    return values


def _addresses(value: str) -> tuple[bool, bool]:
    """(restricted-address-set, parsed-valid)."""
    fields = [x.lower() for x in re.split(r"[\s,]+", value.strip()) if x]
    if not fields:
        return False, True
    broad = {"all", "0/0", "0.0.0.0/0", "::/0"}
    if any(item in broad for item in fields):
        return False, True
    for item in fields:
        try:
            network = ipaddress.ip_network(item, strict=False)
        except ValueError:
            return False, False
        if network.prefixlen == 0:
            return False, True
    return True, True


def pveproxy_checks(records: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    record = _as_record(records, "pveproxy-defaults")
    refs = [record["id"]] if record and record.get("id") else []
    if not record or record.get("status") != "ok" or record.get("truncated"):
        return [_finding("PVE_PROXY_CONFIG_UNKNOWN", "unknown",
            "PVE API host access restrictions unverified",
            "pveproxy defaults file unavailable or incomplete; no exposure conclusion",
            refs, "pveproxy")]
    options = parse_proxy_defaults(record.get("_stdout", ""))
    if options is None:
        return [_finding("PVE_PROXY_CONFIG_UNKNOWN", "unknown",
            "PVE API host access restrictions unverified",
            "pveproxy configuration has unparseable or dynamic access directives",
            refs, "pveproxy")]
    allow, allow_valid = _addresses(options.get("ALLOW_FROM", ""))
    deny_list = {x.lower() for x in re.split(
        r"[\s,]+", options.get("DENY_FROM", "").strip()) if x}
    deny_all = bool(deny_list & {"all", "0/0", "0.0.0.0/0", "::/0"})
    policy = options.get("POLICY", "allow").lower().strip()
    raw_ip = options.get("LISTEN_IP", "").strip().strip("[]")
    bind_restricted = False
    if raw_ip not in ("", "*", "0.0.0.0", "::", "::0", "0:0:0:0:0:0:0:0"):
        try:
            bind_restricted = not ipaddress.ip_address(raw_ip).is_unspecified
        except ValueError:
            return [_finding("PVE_PROXY_CONFIG_UNKNOWN", "unknown",
                "PVE API listening address unverified",
                "LISTEN_IP is not a literal IP address; confirm runtime listener",
                refs, "pveproxy")]
    if not allow_valid or policy not in ("allow", "deny", ""):
        return [_finding("PVE_PROXY_CONFIG_UNKNOWN", "unknown",
            "PVE API access policy cannot be parsed",
            "Unrecognized ALLOW_FROM or POLICY; check effective pveproxy rules",
            refs, "pveproxy")]
    if bind_restricted or (allow and (deny_all or policy == "deny")):
        return []
    return [_finding("PVE_PROXY_HOST_FILTER_ABSENT", "warning",
        "pveproxy lacks an observed narrow host-based restriction",
        "Management API may listen on reachable interfaces; upstream/router or host firewall can still limit access. This is not a WAN-exposure test.",
        refs, "pveproxy")]


def _as_record(records: dict[str, dict[str, Any]], key: str) -> dict[str, Any] | None:
    record = records.get(key)
    return record if isinstance(record, dict) else None


def ssh_extended_checks(records: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    ssh = _as_record(records, "sshd-effective")
    if not ssh or ssh.get("status") != "ok" or ssh.get("truncated"):
        return []
    observed = dict(re.findall(r"(?m)^([A-Za-z]+)\s+(\S+)\s*$",
                               ssh.get("_stdout", "")))
    params = {key.lower(): val.lower() for key, val in observed.items()}
    refs = [ssh["id"]] if ssh.get("id") else []
    findings = []
    if params.get("permitrootlogin") == "yes" and params.get("passwordauthentication") == "yes":
        findings.append(_finding("SSH_ROOT_PASSWORD_PERMITTED", "critical",
            "SSHD default context permits root password authentication",
            "sshd -T shows PermitRootLogin=yes and PasswordAuthentication=yes; Match/User/Source conditions may differ. Verify effective root context before changes.",
            refs, "ssh"))
    try:
        tries = int(params["maxauthtries"]) if "maxauthtries" in params else None
    except ValueError:
        tries = None
    if tries is not None and tries > 6:
        findings.append(_finding("SSH_MAX_AUTH_TRIES_HIGH", "warning",
            "SSHD allows many authentication attempts",
            f"Default sshd -T context has MaxAuthTries={tries} (>6)",
            refs, "ssh"))
    return findings


def extended_security_checks(records: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    return (ssh_extended_checks(records) + pveproxy_checks(records) +
            management_security_checks(records))
