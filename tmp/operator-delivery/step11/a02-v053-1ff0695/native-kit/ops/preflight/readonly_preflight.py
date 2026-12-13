#!/usr/bin/env python3
"""PVE DeepAudit v0.5.40 installation preflight — NO HOST MUTATIONS.

Standalone Python 3 stdlib-only entrypoint intended for:
  ssh -T <operator-ssh-host> /usr/bin/python3 -I -B - < ops/preflight/readonly_preflight.py

The host runs source from stdin. No installation, temporary file, sudo,
filesystem write, PVE/SMART command, service change or SSH configuration
change is performed by this program. Results are restricted to static
capabilities and Boolean/enum findings; never emit private config contents,
hostname, node name, IP, storage IDs, disk serials or raw command output.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys

SCHEMA = "pve-deepaudit-host-preflight-v1"
EXPECTED_GATEWAY = ("/usr/bin/python3 -I -B "
                    "/opt/pve-deepaudit/active/entrypoint.py ssh-gateway "
                    "--config /etc/pve-deepaudit/ssh-gateway.json")
EXPECTED_BROKER = ("/usr/bin/python3 -I -B "
                   "/opt/pve-deepaudit/active/entrypoint.py privileged-broker "
                   "--config /etc/pve-deepaudit/privileged-broker.json")
POLICY_SOCKET = "/run/pve-deepaudit/broker.sock"
BROKER_SCHEMA = "pve-deepaudit-privileged-broker-policy-v1"
GATEWAY_SCHEMA = "pve-deepaudit-ssh-gateway-config-v1"
ROOT_BASE = "/opt/pve-deepaudit"
BINARIES = {
    "python": "/usr/bin/python3",
    "pveversion": "/usr/bin/pveversion",
    "pvesh": "/usr/bin/pvesh",
    "smartctl": "/usr/sbin/smartctl",
    "nvme": "/usr/sbin/nvme",
    "mdadm": "/usr/sbin/mdadm",
    "udevadm": "/usr/bin/udevadm",
    "nft": "/usr/sbin/nft",
    "lsblk": "/usr/bin/lsblk",
    "ssh-keygen": "/usr/bin/ssh-keygen",
    "sshd": "/usr/sbin/sshd",
    "systemctl": "/usr/bin/systemctl",
}
CMD_TIMEOUT = 5
MAX_CMD = 131072
MAX_PRIVATE = 8192


class HostReadOnly:
    """All methods are confined to filesystem reads and fixed informational commands."""

    def stat(self, path: str, *, follow: bool = False):
        try:
            return os.stat(path) if follow else os.lstat(path)
        except (OSError, ValueError):
            return None

    def read(self, path: str, size: int = MAX_PRIVATE) -> bytes | None:
        """Read a bounded regular file via no-follow fd. Never return a filename."""
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(path, flags)
            try:
                before = os.fstat(fd)
                if not stat.S_ISREG(before.st_mode) or before.st_size > size:
                    return None
                raw = os.read(fd, size + 1)
                after = os.fstat(fd)
                if (len(raw) > size or
                        (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) !=
                        (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)):
                    return None
                return raw
            finally:
                os.close(fd)
        except (OSError, ValueError):
            return None

    def run(self, name: str, args: tuple[str, ...]) -> str | None:
        """Executable and args are exact reviewed read-only shapes."""
        allowed = {
            "python": ("-I", "-B", "-c",
                       "import sys; print('%d.%d' % sys.version_info[:2])"),
            "pveversion": (),
            "systemctl": ("show", "--no-pager", "--property=LoadState",
                          "--property=ActiveState", "--property=ExecStart",
                          "pve-deepaudit-broker.service"),
        }
        if name == "sshd":
            if (len(args) != 3 or args[:2] != ("-T", "-C") or
                    not re.fullmatch(r"user=pve-audit,host=[a-zA-Z0-9.-]{1,253},addr=[a-fA-F0-9:.]{3,45}", args[2])):
                return None
        elif name not in allowed or args != allowed[name]:
            return None
        path = BINARIES[name]
        if self.stat(path, follow=True) is None:
            return None
        try:
            proc = subprocess.run([path, *args], input=b"", stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, timeout=CMD_TIMEOUT,
                                  check=False, env={"PATH": "/usr/bin:/usr/sbin:/bin:/sbin",
                                                    "LC_ALL": "C",
                                                    "PYTHONDONTWRITEBYTECODE": "1",
                                                    "PYTHONNOUSERSITE": "1"})
        except (OSError, subprocess.TimeoutExpired):
            return None
        if proc.returncode != 0 or len(proc.stdout) > MAX_CMD:
            return None
        try:
            return proc.stdout.decode("utf-8", errors="strict")
        except UnicodeError:
            return None

    def readlink(self, path: str) -> str | None:
        try:
            return os.readlink(path)
        except (OSError, ValueError):
            return None

    def uid(self) -> int:
        return os.geteuid()

    def machine(self) -> str:
        return platform.machine()

    def nodename(self) -> str:
        return os.uname().nodename


def _item(check_id: str, status: str, message: str) -> dict[str, str]:
    return {"check": check_id, "status": status, "detail": message}


def _meta_dir(probe, path: str) -> str:
    meta = probe.stat(path)
    if meta is None:
        return "MISSING"
    if (not stat.S_ISDIR(meta.st_mode) or meta.st_uid != 0 or meta.st_gid != 0 or
            stat.S_IMODE(meta.st_mode) & 0o022):
        return "BAD"
    return "OK"


def _metadata_file(probe, path: str, modes: tuple[int, ...], uid: int = 0) -> str:
    meta = probe.stat(path)
    if meta is None:
        return "MISSING"
    if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != uid or
            (uid == 0 and path.endswith(("privileged-broker.json", "release-allowed-signers")) and meta.st_gid != 0) or
            stat.S_IMODE(meta.st_mode) not in modes):
        return "BAD"
    return "OK"


def _parse_private_json(probe, path: str) -> dict | None:
    raw = probe.read(path)
    if raw is None:
        return None
    def pairs(items):
        out = {}
        for k, v in items:
            if k in out:
                raise ValueError("duplicate")
            out[k] = v
        return out
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                           parse_constant=lambda _ : (_ for _ in ()).throw(ValueError()))
    except (ValueError, TypeError, UnicodeError, RecursionError):
        return None
    return value if type(value) is dict else None


def _check_policy(probe, kind: str, path: str) -> dict[str, str]:
    schema = BROKER_SCHEMA if kind == "broker" else GATEWAY_SCHEMA
    state = _metadata_file(probe, path, (0o400, 0o600) if kind == "broker"
                           else (0o400, 0o600, 0o440, 0o640))
    if state == "MISSING":
        return _item(kind + "_policy", "PREPARE", "Operator policy not provisioned")
    if state == "BAD":
        return _item(kind + "_policy", "BLOCK", "Operator policy has unsafe ownership or mode")
    policy = _parse_private_json(probe, path)
    if policy is None:
        return _item(kind + "_policy", "UNKNOWN", "Operator policy unreadable or malformed")
    if policy.get("schema") != schema:
        return _item(kind + "_policy", "BLOCK", "Operator policy schema incompatible")
    if kind == "broker":
        if (policy.get("socket_path") != POLICY_SOCKET or
                type(policy.get("client_uid")) is not int or
                policy["client_uid"] <= 0 or
                type(policy.get("client_gid")) is not int or
                policy["client_gid"] <= 0 or
                policy.get("node") != probe.nodename().split(".", 1)[0] or
                policy.get("scope_mode") not in ("pinned", "verified-inventory")):
            return _item(kind + "_policy", "BLOCK", "Broker pinned scope or peer identity invalid")
    else:
        if (policy.get("allow_root") is not False or
                ("broker_socket" in policy and policy["broker_socket"] != POLICY_SOCKET) or
                type(policy.get("audit_root")) is not str or
                (not Path(policy["audit_root"]).is_absolute() or
                 Path(policy["audit_root"]).name != "audits" or
                 Path(policy["audit_root"]).parent.name != "pve-deepaudit" or
                 Path(policy["audit_root"]).parts[1:2] in
                 (("etc",), ("dev",), ("proc",), ("sys",), ("run",), ("usr",), ("boot",)))):
            return _item(kind + "_policy", "BLOCK", "Gateway authority or pinned output is invalid")
    return _item(kind + "_policy", "PASS", "Private operator policy structure compatible")


def _check_trust(probe) -> dict[str, str]:
    path = "/etc/pve-deepaudit/release-allowed-signers"
    state = _metadata_file(probe, path, (0o400, 0o600, 0o440, 0o640, 0o444, 0o644))
    if state == "MISSING":
        return _item("release_trust_anchor", "PREPARE", "Root-owned trusted public key not provisioned")
    if state == "BAD":
        return _item("release_trust_anchor", "BLOCK", "Trusted public-key file has unsafe metadata")
    raw = probe.read(path)
    if raw is None:
        return _item("release_trust_anchor", "UNKNOWN", "Trusted public-key file unreadable")
    lines = raw.decode("ascii", errors="replace").splitlines()
    if (not 1 <= len(lines) <= 16 or any(
            not re.fullmatch(r"pve-deepaudit-release ssh-ed25519 [A-Za-z0-9+/=]{40,}([ \t]+[^\\r\\n]{1,80})?",
                             line) for line in lines)):
        return _item("release_trust_anchor", "BLOCK", "Allowed signers format not approved")
    return _item("release_trust_anchor", "PASS", "Trusted public-key syntax/ownership accepted; cryptographic proof not yet performed")


def _check_systemctl(probe) -> dict[str, str]:
    output = probe.run("systemctl", ("show", "--no-pager",
                                    "--property=LoadState", "--property=ActiveState",
                                    "--property=ExecStart", "pve-deepaudit-broker.service"))
    if output is None:
        return _item("broker_service", "UNKNOWN", "systemd unit metadata not observable")
    data = dict(x.split("=", 1) for x in output.splitlines() if x.count("=") == 1)
    if data.get("LoadState") in ("not-found", "masked"):
        return _item("broker_service", "PREPARE", "Broker unit not installed or masked; no service action taken")
    if data.get("LoadState") != "loaded" or data.get("ActiveState") not in (
            "inactive", "active", "failed", "activating", "deactivating"):
        return _item("broker_service", "UNKNOWN", "Broker unit state inconclusive")
    if EXPECTED_BROKER not in data.get("ExecStart", ""):
        return _item("broker_service", "BLOCK", "Existing broker unit launcher differs from v0.5.40 immutable release")
    if data["ActiveState"] != "inactive":
        return _item("broker_service", "WARN", "Compatible broker unit exists but is not stopped; no action taken")
    return _item("broker_service", "PASS", "Broker service unit launcher matches; unit is inactive")


def _check_sshd(probe, addr: str | None, client_host: str) -> dict[str, str]:
    if addr is None:
        return _item("ssh_forced_command", "UNKNOWN", "Effective SSH Match needs actual client address; no guess made")
    result = probe.run("sshd", ("-T", "-C",
                                "user=pve-audit,host=" + client_host + ",addr=" + addr))
    if result is None:
        return _item("ssh_forced_command", "UNKNOWN", "Effective sshd -T configuration inaccessible")
    params = {}
    for line in result.splitlines():
        parts = line.split(" ", 1)
        if len(parts) == 2:
            params[parts[0].lower()] = parts[1].strip()
    cmd = params.get("forcecommand", "")
    if cmd.lower() == "none":
        return _item("ssh_forced_command", "PREPARE", "Dedicated forced-command SSH gateway not provisioned")
    if cmd != EXPECTED_GATEWAY:
        return _item("ssh_forced_command", "BLOCK", "Effective SSH ForceCommand is not pinned to matching immutable release")
    required = {"disableforwarding": "yes", "passwordauthentication": "no",
                "permittty": "no", "allowtcpforwarding": "no",
                "allowagentforwarding": "no", "permituserenvironment": "no"}
    if any(params.get(k) != v for k, v in required.items()):
        return _item("ssh_forced_command", "BLOCK", "Effective SSH security restrictions incomplete")
    return _item("ssh_forced_command", "PASS", "Matched SSH caller's forced command and forwarding restrictions")


def check_host(probe=None, *, ssh_client_addr: str | None = None,
               ssh_client_host: str = "localhost") -> dict:
    """Read-only, privacy-minimized preflight; missing data never counts healthy."""
    probe = HostReadOnly() if probe is None else probe
    checks = []
    checks.append(_item("audit_architecture",
                        "PASS" if probe.machine() == "x86_64" else "BLOCK",
                        "x86_64 Proxmox deployment architecture" if probe.machine() == "x86_64"
                        else "Unsupported deployment architecture"))
    py = probe.run("python", ("-I", "-B", "-c",
                              "import sys; print('%d.%d' % sys.version_info[:2])"))
    if py is None or not re.fullmatch(r"3\.\d+\n?", py):
        checks.append(_item("pinned_python", "UNKNOWN", "Fixed system Python version unreadable"))
    else:
        major,minor = (int(x) for x in py.strip().split("."))
        checks.append(_item("pinned_python",
                            "PASS" if major == 3 and minor >= 11 else "BLOCK",
                            "System Python >=3.11 with isolated bytecode-free launcher"
                            if major == 3 and minor >= 11 else "System Python too old"))
    # Proxmox's pveversion CLI accepts no --version flag.
    # Invocation with no arguments produces pve-manager/X.Y... on PVE.
    pve = probe.run("pveversion", ())
    match = re.search(r"pve-manager/([0-9]+)\.", pve or "")
    if match is None:
        checks.append(_item("pve_version", "UNKNOWN", "Unable to establish Proxmox VE version"))
    else:
        ver = int(match.group(1))
        checks.append(_item("pve_version", "PASS" if ver == 9 else "BLOCK",
                            "Proxmox VE 9 supported target" if ver == 9
                            else "Proxmox VE major outside approved supported target"))
    # PVE 9 is based on Debian 13; a mixed-major installation is not a
    # supported target even if PVE's own executable reports a 9.x version.
    os_release = probe.read("/usr/lib/os-release", 8192)
    if os_release is None:
        checks.append(_item("debian_base", "UNKNOWN",
                            "Local Debian release metadata unavailable"))
    else:
        fields = {}
        try:
            for line in os_release.decode("utf-8").splitlines():
                key, sep, val = line.partition("=")
                if sep and key in ("ID", "VERSION_ID"):
                    fields[key] = val.strip().strip('"')
        except UnicodeError:
            fields = {}
        if not fields.get("ID") or not fields.get("VERSION_ID"):
            checks.append(_item("debian_base", "UNKNOWN",
                                "Base distribution cannot be established"))
        else:
            match_base = fields == {"ID": "debian", "VERSION_ID": "13"}
            checks.append(_item("debian_base", "PASS" if match_base else "BLOCK",
                                "Debian 13 base for Proxmox VE 9" if match_base else
                                "Unexpected Debian base for the approved target"))
    critical = {"pvesh", "ssh-keygen", "systemctl"}
    for name in ("pvesh", "smartctl", "nvme", "mdadm", "udevadm", "nft", "lsblk",
                 "ssh-keygen", "systemctl", "sshd"):
        meta = probe.stat(BINARIES[name], follow=True)
        if (meta is not None and stat.S_ISREG(meta.st_mode) and
                meta.st_uid == 0 and meta.st_mode & 0o111):
            status, msg = "PASS", "Expected executable available at pinned path"
        elif name in critical:
            status, msg = "BLOCK", "Required pinned system executable missing or unsafe"
        else:
            status, msg = "WARN", "Optional probe capability not available at pinned path"
        checks.append(_item("binary_" + name.replace("-", "_"), status, msg))
    for path, name in (
        ("/opt", "root_opt"),
        (ROOT_BASE, "release_base"),
        (ROOT_BASE + "/releases", "release_versions"),
        ("/etc/pve-deepaudit", "operator_config_parent"),
    ):
        state = _meta_dir(probe, path)
        checks.append(_item(name, {"OK":"PASS","MISSING":"PREPARE","BAD":"BLOCK"}[state],
                            "Safe directory metadata" if state == "OK" else
                            ("Directory not provisioned" if state == "MISSING"
                             else "Existing directory is not a trusted root-owned directory")))
    checks.append(_check_trust(probe))
    checks.append(_check_policy(probe, "broker", "/etc/pve-deepaudit/privileged-broker.json"))
    checks.append(_check_policy(probe, "gateway", "/etc/pve-deepaudit/ssh-gateway.json"))
    active = probe.stat(ROOT_BASE + "/active")
    if active is not None:
        target = probe.readlink(ROOT_BASE + "/active")
        valid = bool(
            stat.S_ISLNK(active.st_mode) and active.st_uid == 0 and
            active.st_gid == 0 and type(target) is str and
            re.fullmatch(r"releases/v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)-[a-f0-9]{12}",
                         target))
        checks.append(_item("active_release_pointer",
                            "PASS" if valid else "BLOCK",
                            "Active release pointer pinned" if valid else
                            "Active pointer does not refer to a safe versioned release"))
    else:
        checks.append(_item("active_release_pointer", "PREPARE", "No active release; initial installation not yet done"))
    legacy = probe.stat(ROOT_BASE + "/venv/bin/pve-deepaudit", follow=True)
    if legacy is not None:
        checks.append(_item("legacy_venv_launcher", "WARN",
                            "Legacy launcher exists; active SSH/service references must be reviewed"))
    run_parent = _meta_dir(probe, "/run/pve-deepaudit")
    checks.append(_item("broker_socket_parent",
                        {"OK": "PASS", "MISSING": "PREPARE", "BAD": "BLOCK"}[run_parent],
                        "Root-owned socket directory" if run_parent == "OK" else
                        "Broker socket directory missing or untrusted"))
    sock = probe.stat(POLICY_SOCKET)
    if sock is None:
        checks.append(_item("broker_socket", "PREPARE", "Broker socket not provisioned"))
    else:
        valid_sock = (stat.S_ISSOCK(sock.st_mode) and sock.st_uid == 0 and
                      stat.S_IMODE(sock.st_mode) == 0o660)
        checks.append(_item("broker_socket", "PASS" if valid_sock else "BLOCK",
                            "Broker socket metadata" if valid_sock else
                            "Unexpected broker socket type, owner or mode"))
    checks.append(_check_systemctl(probe))
    checks.append(_check_sshd(probe, ssh_client_addr, ssh_client_host))
    checks.append(_item("manual_bootstrap", "UNKNOWN",
                        "Operator must independently attest first trusted CLI and signing-key custody"))
    checks.append(_item("live_pve_readonly_probe", "UNKNOWN",
                        "No pvesh, SMART, storage, guest or network probe executed"))
    counts = {state: sum(item["status"] == state for item in checks)
              for state in ("PASS", "BLOCK", "PREPARE", "WARN", "UNKNOWN")}
    decision = ("BLOCKED" if counts["BLOCK"] else
                "NOT_READY" if counts["PREPARE"] or counts["UNKNOWN"] else
                "REVIEW_REQUIRED")
    return {"schema": SCHEMA, "mode": "READ_ONLY_NO_INSTALL",
            "read_only_commands_only": True, "raw_host_identifiers_included": False,
            "deployment_performed": False, "service_modified": False,
            "decision": decision, "summary": counts, "checks": checks}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Never modifies a Proxmox host")
    parser.add_argument("--ssh-client-addr",
                        help="Real SSH client address for -T Match verification; never printed")
    parser.add_argument("--ssh-client-host", default="localhost",
                        help="Host match input; use real value when Match Host rules apply")
    args = parser.parse_args(argv)
    if args.ssh_client_addr:
        try:
            addr = str(ipaddress.ip_address(args.ssh_client_addr))
        except ValueError:
            parser.error("Invalid SSH client IP syntax")
    else:
        addr = None
    if not re.fullmatch(r"[a-zA-Z0-9.-]{1,253}", args.ssh_client_host):
        parser.error("Invalid client hostname syntax")
    result = check_host(ssh_client_addr=addr, ssh_client_host=args.ssh_client_host)
    print(json.dumps(result, sort_keys=True, ensure_ascii=True, separators=(",", ":")))
    return 2 if result["decision"] == "BLOCKED" else 1 if result["decision"] == "NOT_READY" else 0


if __name__ == "__main__":
    raise SystemExit(main())
