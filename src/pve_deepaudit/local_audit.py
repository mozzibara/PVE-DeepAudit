"""Universal local audit foundation. Independent candidate CLI; no deployment activation.

Only fixed operations enter run_local. The private fixture runner is used by
non-PVE tests. Raw files are local only, never sent to report/AI export paths.
"""
from __future__ import annotations

import base64
import codecs
import errno
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
from functools import wraps
from inspect import signature
import threading
import hashlib
from itertools import chain
import json
import math
import os
from pathlib import Path
import selectors
import re
import socket
import signal
import stat
import subprocess
import time
from types import MappingProxyType
import uuid

SCHEMA = "pve-deepaudit-local-raw-v1"
REGISTRY = MappingProxyType({
    "kernel": ("/usr/bin/uname", "-a"),
    "cpu": ("/usr/bin/lscpu", "--json"),
    "block-devices": ("/usr/bin/lsblk", "--json", "--bytes", "--output",
                      "NAME,KNAME,TYPE,SIZE,FSTYPE,MOUNTPOINTS,UUID,MODEL,SERIAL"),
    "interfaces": ("/usr/sbin/ip", "-j", "address", "show"),
    "systemd-units": ("/usr/bin/systemctl", "--no-pager", "--plain",
                      "list-units", "--all"),
    "pve-version": ("/usr/bin/pveversion", "-v"),
    "pve-guests": ("/usr/bin/pvesh", "get", "/cluster/resources", "--type", "vm",
                   "--output-format", "json"),
})
# Optional reviewed host domain profile. Old plans and digests remain unchanged.
HOST_DOMAIN_REGISTRY = MappingProxyType({
    "pressure-cpu": ("/usr/bin/cat", "/proc/pressure/cpu"),
    "pressure-memory": ("/usr/bin/cat", "/proc/pressure/memory"),
    "pressure-io": ("/usr/bin/cat", "/proc/pressure/io"),
    "mdstat": ("/usr/bin/cat", "/proc/mdstat"),
    "cluster-status": ("/usr/bin/pvesh", "get", "/cluster/status", "--output-format", "json"),
    "ip-route": ("/usr/sbin/ip", "-j", "route"),
    "ip-links": ("/usr/sbin/ip", "-j", "-d", "link", "show"),
})
# Additive v2 profile; the v1 domain plan/digest remain verifiable.
HOST_EXTRA_REGISTRY = MappingProxyType({
    "host-memory": ("/usr/bin/free", "-b"),
    "host-netdev": ("/usr/bin/cat", "/proc/net/dev"),
    "bridge-vlan-runtime": ("/usr/sbin/bridge", "-j", "vlan", "show"),
    "kernel-warnings": ("/usr/bin/journalctl", "-k", "--no-pager", "-p", "warning", "-n", "200"),
})
# Reviewed local equivalents of the existing passive Linux probes. The
# registry is separate from legacy authorization and old Raw profiles.
HOST_INVENTORY_REGISTRY = MappingProxyType({
    "host-packages": ("/usr/bin/dpkg-query", "-W",
        "-f=${binary:Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\t${Depends}\n"),
    "host-service-files": ("/usr/bin/systemctl", "list-unit-files", "--type=service", "--all", "--no-legend", "--no-pager", "--plain"),
    "host-service-units": ("/usr/bin/systemctl", "list-units", "--type=service", "--all", "--no-legend", "--no-pager", "--plain"),
    "host-timer-files": ("/usr/bin/systemctl", "list-unit-files", "--type=timer", "--all", "--no-legend", "--no-pager", "--plain"),
    "host-timer-units": ("/usr/bin/systemctl", "list-units", "--type=timer", "--all", "--no-legend", "--no-pager", "--plain"),
    "host-process-names": ("/usr/bin/ps", "-e", "-o", "comm="),
    "host-listeners": ("/usr/bin/ss", "-H", "-lntu"),
    "host-mountinfo": ("/usr/bin/cat", "/proc/self/mountinfo"),
})
# Configuration/status GETs only: no storage activation or remote backend query.
HOST_CONTROL_REGISTRY = MappingProxyType({
    "host-platform": ("/usr/bin/uname", "-srm"),
    "host-os-release": ("/usr/bin/cat", "/etc/os-release"),
    "host-block-transport": ("/usr/bin/lsblk", "-b", "-J", "-o", "NAME,TYPE,SIZE,MOUNTPOINT,FSTYPE,MODEL,TRAN,SERIAL,WWN,RM,RO,PKNAME"),
    "pve-nodes": ("/usr/bin/pvesh", "get", "/nodes", "--output-format", "json"),
    "pve-node-status": ("/usr/bin/pvesh", "get", "/nodes/{node}/status", "--output-format", "json"),
    "pve-storage-config": ("/usr/bin/pvesh", "get", "/storage", "--output-format", "json"),
    "pve-backup-jobs": ("/usr/bin/pvesh", "get", "/cluster/backup", "--output-format", "json"),
})
# Passive instance observations only. Never open a block device or infer
# execution-bound identity from these independent snapshots.
_IDENTITY_LSBLK = ("/usr/bin/lsblk", "--nodeps", "--json", "--output",
                   "NAME,KNAME,TYPE,MAJ:MIN,DISK-SEQ,TRAN")
HOST_IDENTITY_REGISTRY = MappingProxyType({
    "device-boot-before": ("/usr/bin/cat", "/proc/sys/kernel/random/boot_id"),
    "device-instance-before": _IDENTITY_LSBLK,
    "usb-tree": ("/usr/bin/lsusb", "-t"),
    "device-instance-after": _IDENTITY_LSBLK,
    "device-boot-after": ("/usr/bin/cat", "/proc/sys/kernel/random/boot_id"),
})
HOST_RUNTIME_REGISTRY = MappingProxyType({
    "host-process-executables": ("/usr/bin/ps", "-ww", "-e", "-o", "pid=", "-o", "exe="),
})
# UC-R2 additive personal candidate. Historical plan/digest remains unchanged.
PERSONAL_UNITS = ("pveproxy.service", "pvedaemon.service", "pvestatd.service",
                  "pve-cluster.service", "docker.service", "containerd.service",
                  "proxmox-backup.service", "proxmox-backup-proxy.service",
                  "pve-firewall.service", "proxmox-firewall.service")
PERSONAL_SERVICE_PROPERTIES = "Id,LoadState,ActiveState,SubState,MainPID,ControlGroup,FragmentPath,InvocationID"
HOST_PERSONAL_REGISTRY = MappingProxyType({
    "personal-zpool-list": ("/usr/sbin/zpool", "list", "-H", "-o", "name,size,alloc,free,health"),
    "personal-nft-tables": ("/usr/sbin/nft", "-j", "list", "tables"),
    **{"personal-unit-" + str(i): ("/usr/bin/systemctl", "show", "--no-pager", "--all",
        "--property=" + PERSONAL_SERVICE_PROPERTIES, unit) for i, unit in enumerate(PERSONAL_UNITS)}
})
PERSONAL_HEALTH_IDS = tuple("personal-health-" + str(i) for i in range(8))
PERSONAL_BACKUP_IDS = tuple("personal-backup-" + str(i) for i in range(8))
PERSONAL_SMART = "/usr/sbin/smartctl"
# A fixed bounded helper, using the legacy smartctl JSON read and a stricter
# explicit type/power guard. It cannot execute an arbitrary program or option.
PERSONAL_HEALTH_PROGRAM = r'''import base64, json, os, re, stat, subprocess, sys
name, dev, sequence, boot, transport = json.loads(sys.argv[1])
result = {"state":"TARGET_UNQUALIFIED","returncode":None,"raw_b64":""}
def read(path):
    with open(path, "r", encoding="ascii") as f:
        data = f.read(129)
    if len(data) > 128:
        raise ValueError("bounded sysfs field")
    return data.strip()
def identity():
    path = "/sys/class/block/" + name
    real = os.path.realpath(path)
    if not real.startswith("/sys/devices/") or re.search(r"/usb[0-9]+(?:/|$)", real):
        return False
    if transport in ("ata","sata") and not re.search(r"/ata[0-9]+/", real):
        return False
    if transport == "nvme":
        controller = re.match(r"nvme[0-9]+", name)[0]
        if read("/sys/class/nvme/" + controller + "/transport") != "pcie":
            return False
    st = os.lstat("/dev/" + name)
    return (stat.S_ISBLK(st.st_mode) and
            str(os.major(st.st_rdev)) + ":" + str(os.minor(st.st_rdev)) == dev and
            read(path + "/dev") == dev and read(path + "/diskseq") == str(sequence) and
            read("/proc/sys/kernel/random/boot_id") == boot)
def power():
    if transport == "nvme":
        controller = re.match(r"nvme[0-9]+", name)[0]
        root = "/sys/class/nvme/" + controller
        return read(root + "/state") == "live" and read(root + "/device/power/runtime_status") == "active"
    return read("/sys/class/block/" + name + "/device/power/runtime_status") == "active"
try:
    if not ((transport in ("ata","sata") and re.fullmatch(r"sd[a-z]+", name)) or
            (transport == "nvme" and re.fullmatch(r"nvme[0-9]+n[0-9]+", name))):
        raise ValueError("target")
    if identity():
        result["state"] = "POWER_STATE_UNQUALIFIED"
        if power() and identity():
            result["state"] = "TOOL_UNAVAILABLE"
            opts = ["-j","-a","-d","nvme"] if transport == "nvme" else ["-j","-a","-d","sat","-n","standby,3,5"]
            with subprocess.Popen(["/usr/sbin/smartctl", *opts, "/dev/" + name],
                                  stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                  close_fds=True) as proc:
                raw = proc.stdout.read(524289)
                if len(raw) > 524288:
                    proc.kill()
                    proc.wait()
                    result["state"] = "OUTPUT_LIMIT"
                else:
                    result["returncode"] = proc.wait()
                    result["state"] = "CAPTURED" if result["returncode"] >= 0 else "TOOL_SIGNALED"
                result["raw_b64"] = base64.b64encode(raw[:524288]).decode("ascii")
            if not identity():
                result["state"] = "TARGET_CHANGED"
except (OSError, ValueError, UnicodeError):
    if result["state"] == "CAPTURED":
        result["state"] = "TARGET_CHANGED"
print(json.dumps(result,sort_keys=True,separators=(",",":")))
'''

# Additive v2 host profile; v1 registry and helper remain byte-identical.
HOST_PERSONAL_EXTENDED_REGISTRY = MappingProxyType({
    "personal-zpool-status": ("/usr/sbin/zpool", "status", "-P"),
    "personal-zfs-list": ("/usr/sbin/zfs", "list", "-H", "-o", "name,used,avail,mountpoint"),
    "personal-dm-info": ("/usr/sbin/dmsetup", "info", "-c", "--noheadings", "--separator", "|",
                         "-o", "name,major,minor,uuid,attr"),
    "personal-dm-status": ("/usr/sbin/dmsetup", "status", "--noflush"),
    "personal-dm-deps": ("/usr/sbin/dmsetup", "deps"),
    "personal-nft-ruleset": ("/usr/sbin/nft", "-j", "list", "ruleset"),
})
PERSONAL_USB_IDS = tuple("personal-usb-health-" + str(i) for i in range(8))
# USB bridge power semantics remain uncertain. Separate opt-in slots only.
PERSONAL_USB_PROGRAM = PERSONAL_HEALTH_PROGRAM.replace(
    'or re.search(r"/usb[0-9]+(?:/|$)", real)',
    'or not re.search(r"/usb[0-9]+(?:/|$)", real)').replace(
    'transport in ("ata","sata")', 'transport == "usb"').replace(
    'if transport == "usb" and not re.search(r"/ata[0-9]+/", real):',
    'if transport != "usb":').replace(
    '(transport == "usb" and re.fullmatch(r"sd[a-z]+", name)) or\n            (transport == "nvme" and re.fullmatch(r"nvme[0-9]+n[0-9]+", name))',
    'transport == "usb" and re.fullmatch(r"sd[a-z]+", name)')

# Bounded PVE directory-backup inventory. This is a fixed program, not a
# shell or a caller-supplied command. The exact program is registry-pinned.
BACKUP_ARTIFACT_IDS = tuple(f"backup-artifact-{i}" for i in range(8))
BACKUP_ARTIFACT_LIMIT = 256
BACKUP_ARTIFACT_NAME = (r"vzdump-(?:(?=qemu-.*\.vma(?:\.|$))qemu|(?=lxc-.*\.tar(?:\.|$))lxc)-[1-9][0-9]{2,8}-"
    r"[0-9]{4}_[0-9]{2}_[0-9]{2}-[0-9]{2}_[0-9]{2}_[0-9]{2}"
    r"\.(?:vma|tar)(?:\.(?:zst|gz|lzo))?")
BACKUP_ARTIFACT_PROGRAM = r'''import json, os, re, stat, sys
from contextlib import ExitStack

# All selectors were derived from the sealed host storage and mount inventory.
# Recheck the relevant mount rows before any directory read and after capture.
path, expected, pattern, limit = json.loads(sys.argv[1])

def mounts():
    with open('/proc/self/mountinfo', 'r', encoding='utf-8') as stream:
        text = stream.read(4194305)
    if len(text) > 4194304:
        raise ValueError('mount bound')
    rows = {}
    for line in text.splitlines():
        left, sep, right = line.partition(' - ')
        a, b = left.split(), right.split()
        if not sep or len(a) < 6 or len(b) != 3:
            raise ValueError('mount shape')
        if a[4] == '/' or path == a[4] or path.startswith(a[4] + '/'):
            if a[4] in rows:
                raise ValueError('stacked mount')
            rows[a[4]] = [a[0], a[2], a[3], b[0], b[1]]
    return rows

def mount_id(fd):
    with open('/proc/self/fdinfo/' + str(fd), 'r', encoding='ascii') as stream:
        text = stream.read(4097)
    ids = re.findall(r'^mnt_id:\s*([0-9]+)$', text, re.M)
    if len(text) > 4096 or len(ids) != 1:
        raise ValueError('fd mount id')
    return ids[0]

def check(fd, prefix):
    key = max((p for p in expected if p == '/' or prefix == p or prefix.startswith(p + '/')), key=len)
    if mount_id(fd) != expected[key][0]:
        raise ValueError('mount changed')

def open_path(stack):
    if mounts() != expected:
        raise ValueError('mount changed')
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open('/', flags)
    stack.callback(os.close, fd)
    check(fd, '/')
    prefix = ''
    for part in path[1:].split('/'):
        fd = os.open(part, flags, dir_fd=fd)
        stack.callback(os.close, fd)
        prefix += '/' + part
        check(fd, prefix)
    return fd

result = {'state':'ACCESS_UNAVAILABLE','examined':0,'unqualified':0,'artifacts':[]}
try:
    with ExitStack() as stack:
        pinned = open_path(stack)
        before = os.fstat(pinned)
        fd = os.open('.', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NOATIME | os.O_CLOEXEC, dir_fd=pinned)
        stack.callback(os.close, fd)
        check(fd, path)
        if not os.path.samestat(before, os.fstat(fd)):
            raise ValueError('directory changed')
        result['state'] = 'OBSERVED'
        with os.scandir(fd) as entries:
            for entry in entries:
                if result['examined'] == limit:
                    result['state'] = 'LIMIT_REACHED'
                    break
                result['examined'] += 1
                if not re.fullmatch(pattern, entry.name):
                    continue
                try:
                    item = os.open(entry.name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                    try:
                        check(item, path)
                        st = os.fstat(item)
                        if not stat.S_ISREG(st.st_mode) or st.st_nlink < 1:
                            raise ValueError('not a regular linked file')
                        result['artifacts'].append([entry.name, st.st_size, st.st_mtime_ns])
                    finally:
                        os.close(item)
                except (OSError, ValueError):
                    result['unqualified'] += 1
        if result['state'] == 'OBSERVED' and result['unqualified']:
            result['state'] = 'PARTIAL'
        after = open_path(stack)
        if not os.path.samestat(before, os.fstat(after)) or mounts() != expected:
            raise ValueError('directory changed')
except FileNotFoundError:
    result = {'state':'PATH_UNAVAILABLE','examined':0,'unqualified':0,'artifacts':[]}
except OSError:
    result = {'state':'ACCESS_UNAVAILABLE','examined':0,'unqualified':0,'artifacts':[]}
except ValueError:
    result = {'state':'MOUNT_OR_PATH_CHANGED','examined':0,'unqualified':0,'artifacts':[]}
print(json.dumps(result, sort_keys=True, separators=(',', ':')))
'''

SCHEMA_V2 = "pve-deepaudit-local-raw-v2"
SCHEMA_GUEST = "pve-deepaudit-local-guest-raw-v3"
GUEST_LIMIT = 8
GUEST_FAIR_PROFILE = "budget-probe-round-v1"
GUEST_DYNAMIC_PROFILE = "budget-reentry-v2"
GUEST_FAIR_MAX_OPERATIONS = 900
GUEST_FAIR_MIN_BYTES_PER_WEIGHT = 4096
GUEST_PROBES = ("kernel", "os", "packages", "service-files", "service-units", "timer-files", "timer-units")
GUEST_METADATA_PROFILE = "linux-metadata-v1"
GUEST_METADATA_PROBES = ("process-names", "interfaces", "listeners", "mountinfo")
GUEST_RUNTIME_PROFILE = "linux-executable-path-v1"
GUEST_RUNTIME_PROBE = "process-executables"
GUEST_RUNTIME_ARGV = ("/usr/bin/ps", "-ww", "-e", "-o", "pid=", "-o", "exe=")
GUEST_APPLIANCE_PROFILE = "personal-appliance-v1"
GUEST_APPLIANCE_REGISTRY = MappingProxyType({
    "pbs-datastores": ("/usr/sbin/proxmox-backup-manager","datastore","list","--output-format","json"),
    "pbs-tasks": ("/usr/sbin/proxmox-backup-manager","task","list","--all","true","--limit","64","--output-format","json"),
    "pbs-verify": ("/usr/sbin/proxmox-backup-manager","verify-job","list","--output-format","json"),
    "pbs-prune": ("/usr/sbin/proxmox-backup-manager","prune-job","list","--output-format","json"),
    "pbs-gc": ("/usr/sbin/proxmox-backup-manager","garbage-collection","list","--output-format","json"),
    "pbs-sync": ("/usr/sbin/proxmox-backup-manager","sync-job","list","--output-format","json"),
    "app-docker-unit": ("/usr/bin/systemctl","show","--no-pager","--all","--property="+PERSONAL_SERVICE_PROPERTIES,"docker.service"),
    "app-pbs-unit": ("/usr/bin/systemctl","show","--no-pager","--all","--property="+PERSONAL_SERVICE_PROPERTIES,"proxmox-backup-proxy.service"),
})
QGA_DIRECT_PROFILE = "qga-native-metadata-v1"
QGA_DIRECT_PROBES = ("qga-get-osinfo", "qga-network-get-interfaces", "qga-get-fsinfo", "qga-get-vcpus")
GUEST_PHASES = ("pre-config", "pre-status", "read", "post-config", "post-status")
GUEST_DISCOVERY = ("guest-nodes", "guest-resources")
# Optional fixed disjoint source selectors; no shell expansion or guest files.
PARTITION_PROFILE = "qga-deb-first-character-v1"
DEB_GROUPS = ("0123456789", "abcdef", "ghijkl", "mnopqr", "stuvwx", "yz")
DEB_PAGES = tuple(f"package-page-{i}" for i in range(len(DEB_GROUPS)))
DEB_ENV = ("/usr/bin/env", "-i", "LC_ALL=C", "PATH=/usr/bin:/bin")
RESOURCE_WRAPPER = ("/usr/bin/prlimit", "--as=1073741824:1073741824",
                    "--nofile=256:256", "--core=0:0", "--cpu=300:300", "--")
SEGMENT_BYTES = 4 * 1024 * 1024
PAGE_IDS = tuple(f"backup-task-page-{i}" for i in range(5))
ADAPTIVE_PAGE_IDS = tuple(f"backup-task-page-{i}" for i in range(20))
TASK_DETAIL_IDS = tuple(f"backup-detail-{i}-{phase}" for i in range(8) for phase in ("pre", "log", "post"))
TASK_DETAIL_LOG_LIMIT = 3000
PAGE_WINDOW_END = "PAGE_WINDOW_END_OBSERVED"
PAGE_SIZE = 200
CHUNK = 65536
MAX_RAW = 1024 * 1024 * 1024
MAX_RUN_V2 = 8 * MAX_RAW
META_CAP = 65536
STATES = frozenset({"SUCCESS", "COMMAND_FAILED", "TOOL_MISSING", "ACCESS_UNAVAILABLE",
                    "TIMEOUT", "OUTPUT_TRUNCATED", "STORAGE_LIMIT", "LAUNCH_UNCERTAIN", "SIGNALLED",
                    "DEADLINE_NOT_STARTED", "PROCESS_GROUP_UNCERTAIN", "RESOURCE_LIMIT"})
UNCERTAIN = frozenset({"TIMEOUT", "LAUNCH_UNCERTAIN", "SIGNALLED", "PROCESS_GROUP_UNCERTAIN", "RESOURCE_LIMIT"})
STOP_REASONS = frozenset({"PLAN_EXHAUSTED", "TOTAL_RAW_LIMIT", "RUN_TIMEOUT",
                          "STORAGE_RESERVE", "UNCERTAIN_EXECUTION", "CPU_BUDGET", PAGE_WINDOW_END})


class LocalAuditError(ValueError):
    pass


class PersonalAuditError(LocalAuditError):
    """Fixed public diagnostic and dedicated personal-audit exit status."""
    def __init__(self, message, exit_code):
        super().__init__(message)
        self.exit_code = exit_code


def _personal_verify_call(func, *args, **kwargs):
    try:
        return func(*args, **kwargs)
    except (OSError, ValueError, RuntimeError) as exc:
        raise PersonalAuditError("Personal audit evidence verification failed", 4) from exc


def _check_dir(fd, *, private):
    st = os.fstat(fd)
    owner = os.geteuid()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid not in (0, owner):
        raise LocalAuditError("Untrusted directory")
    mode = stat.S_IMODE(st.st_mode)
    if private:
        if st.st_uid != owner or mode != 0o700:
            raise LocalAuditError("Private owner-only directory required")
    elif mode & 0o022 and not (mode & stat.S_ISVTX):
        # Sticky directory owner is already limited to root/current UID above.
        # For production root this still requires root ownership.
        raise LocalAuditError("Writable ancestor")


def _private_dir(path):
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts or path == Path("/"):
        raise LocalAuditError("Explicit absolute output directory required")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags)
    try:
        for part in path.parts[1:]:
            _check_dir(fd, private=False)
            child = os.open(part, flags, dir_fd=fd)
            # Transfer ownership before close: on Linux an error may be
            # reported after the old descriptor was released. Never retry it.
            previous, fd = fd, child
            os.close(previous)
        _check_dir(fd, private=True)
        return fd
    except BaseException:
        os.close(fd)
        raise


def _new_dir(parent, name):
    os.mkdir(name, 0o700, dir_fd=parent)
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                 dir_fd=parent)
    try:
        _check_dir(fd, private=True)
        os.fsync(parent)
        return fd
    except BaseException:
        os.close(fd)
        raise


def _new_file(folder, name):
    return os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                   0o600, dir_fd=folder)


def _write_all(fd, data):
    remaining = memoryview(data)
    while remaining:
        count = os.write(fd, remaining)
        if count <= 0:
            raise OSError("short write")
        remaining = remaining[count:]


def _metadata_bytes(obj):
    return (json.dumps(obj, sort_keys=True, allow_nan=False, separators=(",", ":")) + "\n").encode()


_CHECKPOINT_SUFFIX = ".checkpoint.pending"


def _publication_guard(folder, name):
    """Durable empty sentinel, retained until the publication checkpoint succeeds."""
    fd = _new_file(folder, name)
    try:
        written = _file_stamp(os.fstat(fd))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.fsync(folder)
    if _file_stamp(os.stat(name, dir_fd=folder, follow_symlinks=False)) != written:
        raise LocalAuditError("Publication guard changed during checkpoint")
    return written


def _rename_noreplace(parent, source, destination):
    """Linux atomic same-dirfd publication; never fall back to overwriting rename."""
    import ctypes
    if any(type(name) is not str or not name or name in (".", "..") or
           "/" in name or "\x00" in name for name in (source, destination)):
        raise LocalAuditError("Invalid publication name")
    libc = ctypes.CDLL(None, use_errno=True)
    try:
        rename = libc.renameat2
    except AttributeError:
        raise OSError(errno.ENOSYS, "Atomic no-replace rename unavailable") from None
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    if rename(parent, os.fsencode(source), parent, os.fsencode(destination), 1) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def _publish(folder, name, obj):
    data = _metadata_bytes(obj)
    if len(data) > META_CAP:
        raise LocalAuditError("Metadata cap")
    try:
        os.stat(name, dir_fd=folder, follow_symlinks=False)
    except FileNotFoundError:
        pass
    else:
        raise FileExistsError(name)
    pending = name + ".pending"
    fd = _new_file(folder, pending)
    try:
        _write_all(fd, data)
        os.fsync(fd)
        written = os.fstat(fd)
    finally:
        os.close(fd)
    # The independent guard survives even if BOTH the directory checkpoint
    # and the rollback rename fail. Never infer publication from a final name.
    guard = name + _CHECKPOINT_SUFFIX
    guard_stamp = _publication_guard(folder, guard)
    if _file_stamp(os.stat(pending, dir_fd=folder, follow_symlinks=False)) != _file_stamp(written):
        raise LocalAuditError("Pending metadata changed before publication")
    _rename_noreplace(folder, pending, name)
    try:
        os.fsync(folder)
    except OSError:
        # Best effort withdrawal. The already durable guard remains even if
        # rollback fails; the verifier will not trust this final file.
        # Do not withdraw an observed replacement at the final name.
        # This is a bounded identity check, not an atomic hostile-writer fence.
        if _same_inode(written, os.stat(name, dir_fd=folder, follow_symlinks=False)):
            _rename_noreplace(folder, name, pending)
        raise
    if not _same_inode(written, os.stat(name, dir_fd=folder, follow_symlinks=False)):
        raise LocalAuditError("Published metadata binding changed")
    # A same-inode modification during the checkpoint must not be accepted.
    # Read back the bounded exact bytes while the durable guard still exists.
    if (_read_blob(folder, name, META_CAP, metadata=True) != data or
            not _same_inode(written, os.stat(name, dir_fd=folder, follow_symlinks=False))):
        raise LocalAuditError("Published metadata changed before commit")
    # Final file and name were checkpointed before guard removal. A crash
    # that resurrects the guard is conservatively incomplete, never complete.
    if _file_stamp(os.stat(guard, dir_fd=folder, follow_symlinks=False)) != guard_stamp:
        raise LocalAuditError("Publication guard changed before commit")
    os.unlink(guard, dir_fd=folder)


def _free(fd):
    info = os.fstatvfs(fd)
    return info.f_bavail * info.f_frsize


def _trusted_argv(operation):
    return _trusted_vector(REGISTRY[operation])


def _trusted_vector(argv):
    original = Path(argv[0])
    resolved = original.resolve(strict=True)
    for path in (original, resolved, *original.parents, *resolved.parents):
        st = path.lstat()
        if st.st_uid != 0 or (not stat.S_ISLNK(st.st_mode) and st.st_mode & 0o022):
            raise PermissionError("Untrusted executable path")
    st = resolved.stat()
    if not stat.S_ISREG(st.st_mode) or not st.st_mode & 0o111:
        raise PermissionError("Not a trusted executable")
    return (str(resolved), *argv[1:])


def _stop(proc):
    # Kill this session's process group, not an unrelated service. Descendant
    # escape is not proven impossible; timeout/cap outcomes remain uncertain.
    # Do not signal a group after its leader was reaped elsewhere.
    if proc.returncode is not None:
        return proc.returncode
    try:
        os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    except (ChildProcessError, OSError):
        return None
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except OSError:
        return None
    try:
        return proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        return None


def _group_empty(pgid):
    # Signal 0 probes only. Never signal a potentially reused group ID after
    # the leader was reaped. An absent group does not rule out setsid escape.
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return True
    except OSError:
        return False
    return False


# Only a predelegated, exclusive cgroup v2 parent is permitted. Never enable
# controllers, move an existing service, or kill a process outside our leaf.
CGROUP_PARENT = Path("/sys/fs/cgroup/pve-deepaudit-local")
GLOBAL_LOCK = Path("/run/pve-deepaudit-local")
CGROUP_LIMITS = MappingProxyType({"cpu.max": "100000 100000", "memory.max": "1073741824",
                                  "memory.swap.max": "0", "memory.oom.group": "1", "pids.max": "64"})
CPU_BUDGET_USEC = 300_000_000
CONTAINMENT = {"schema": "local-host-cgroup-v2-v1", "scope": "host-launch-descendants-only",
               "limits": dict(CGROUP_LIMITS), "cpu_budget_usec": CPU_BUDGET_USEC,
               "guest_execution_contained": False, "global_lock_scope": "cooperating-host-mount-namespace"}
_BOUNDARY = ContextVar("local_audit_boundary", default=None)
_LOCK_CHECK = ContextVar("local_audit_lock_check", default=None)
_SESSION_RUNS = ContextVar("local_audit_session_runs", default=None)
_DEADLINE = ContextVar("local_audit_deadline", default=math.inf)
_DERIVED_DEADLINE = ContextVar("local_audit_derived_deadline", default=math.inf)
_SESSION_CLOSURE = "session-closure.json"


def _check_lock():
    check = _LOCK_CHECK.get()
    if check is not None:
        check()


def _same_inode(left, right):
    return (left.st_dev, left.st_ino) == (right.st_dev, right.st_ino)


def _check_binding(parent, name, fd):
    if not _same_inode(os.stat(name, dir_fd=parent, follow_symlinks=False), os.fstat(fd)):
        raise LocalAuditError("Directory binding changed")


def _directory_identity(fd):
    st = os.fstat(fd)
    return (st.st_dev, st.st_ino)


def _session_owns(path, fd):
    runs = _SESSION_RUNS.get()
    return runs is not None and (Path(path), _directory_identity(fd)) in runs


def _control_read(fd, name):
    handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
    try:
        value = os.read(handle, 65537)
        if len(value) > 65536:
            raise LocalAuditError("Cgroup control read limit")
        return value.decode("ascii").strip()
    finally:
        os.close(handle)


def _control_write(fd, name, value):
    # Kernel control files only, never an arbitrary output path.
    if (name not in CGROUP_LIMITS and name != "cgroup.kill") or value != ("1" if name == "cgroup.kill" else CGROUP_LIMITS[name]):
        raise LocalAuditError("Unregistered cgroup control")
    handle = os.open(name, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
    try:
        data = value.encode("ascii")
        if os.write(handle, data) != len(data):
            raise LocalAuditError("Incomplete cgroup control write")
    finally:
        os.close(handle)


def _control_fields(fd, name):
    rows = [line.split() for line in _control_read(fd, name).splitlines()]
    if any(len(row) != 2 or not row[1].isdigit() for row in rows) or len({r[0] for r in rows}) != len(rows):
        raise LocalAuditError("Malformed cgroup counters")
    return {key: int(value) for key, value in rows}


class _CgroupBoundary:
    def __init__(self, fd, validate=None):
        self.fd = fd
        self.validate = validate
        self.initial_cpu = self.cpu_used()
        self.last_cpu = self.initial_cpu

    def populated(self):
        value = _control_fields(self.fd, "cgroup.events").get("populated")
        if value not in (0, 1):
            raise LocalAuditError("Cgroup population unknown")
        return bool(value)

    def cpu_used(self):
        value = _control_fields(self.fd, "cpu.stat").get("usage_usec")
        if value is None:
            raise LocalAuditError("Cgroup CPU usage unavailable")
        return value

    def usage(self):
        current = self.cpu_used()
        if current < self.last_cpu:
            raise LocalAuditError("Cgroup CPU counter regressed")
        self.last_cpu = current
        return current - self.initial_cpu

    def exhausted(self):
        return self.usage() >= CPU_BUDGET_USEC

    def spawn_kwargs(self):
        _check_lock()
        if self.validate is not None:
            self.validate()
        if self.populated() or self.exhausted():
            raise LocalAuditError("Cgroup not empty or resource budget exhausted")
        return os.open("cgroup.procs", os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=self.fd)

    def kill(self):
        if self.populated():
            _control_write(self.fd, "cgroup.kill", "1")
        end = time.monotonic() + 2
        while self.populated() and time.monotonic() < end:
            time.sleep(.02)
        return not self.populated()


def _join_before_exec(fd):
    # The production entrypoint rejects multithreaded callers. Join BEFORE
    # exec, not by writing a returned PID after an uncontained child ran.
    try:
        if os.write(fd, b"0") != 1:
            raise OSError("Cgroup attach failed")
    finally:
        os.close(fd)


@contextmanager
def _global_lock():
    import fcntl
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    parent = os.open(GLOBAL_LOCK.parent, flags)
    fd = None
    try:
        _check_dir(parent, private=False)
        if os.fstat(parent).st_uid != os.geteuid():
            raise LocalAuditError("Untrusted global lock parent")
        try:
            fd = _new_dir(parent, GLOBAL_LOCK.name)
        except FileExistsError:
            fd = os.open(GLOBAL_LOCK.name, flags, dir_fd=parent)
        _check_dir(fd, private=True)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise LocalAuditError("Another host local audit holds the lock") from exc
        # Never remove the lock inode. The descriptor stays open through both
        # stages; replacing it would invalidate the cooperating lock contract.
        def validate():
            _check_dir(parent, private=False)
            _check_dir(fd, private=True)
            if not _same_inode(os.stat(GLOBAL_LOCK.parent, follow_symlinks=False), os.fstat(parent)):
                raise LocalAuditError("Global lock parent changed")
            _check_binding(parent, GLOBAL_LOCK.name, fd)
        validate()
        try:
            yield validate
        finally:
            validate()
    finally:
        with ExitStack() as closing:
            closing.callback(os.close, parent)
            if fd is not None:
                closing.callback(os.close, fd)


@contextmanager
def _cgroup_session():
    # Exact local cgroup2 mount only. Existing dedicated parent is required;
    # provisioning/delegation and stale leaf reconciliation are operator work.
    if not any(line.split(" - ", 1)[0].split()[4:5] == ["/sys/fs/cgroup"] and
               line.split(" - ", 1)[-1].split()[:1] == ["cgroup2"]
               for line in Path("/proc/self/mountinfo").read_text().splitlines()):
        raise LocalAuditError("Unified cgroup v2 mount required")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    root = os.open(CGROUP_PARENT.parent, flags)
    parent = leaf = None
    name = "audit-" + uuid.uuid4().hex
    created = False
    boundary = None
    try:
        parent = os.open(CGROUP_PARENT.name, flags, dir_fd=root)
        _check_dir(parent, private=False)
        if os.fstat(parent).st_uid != os.geteuid() or _control_read(parent, "cgroup.procs") or _control_read(parent, "cgroup.type") != "domain":
            raise LocalAuditError("Dedicated empty cgroup parent required")
        if not {"cpu", "memory", "pids"} <= set(_control_read(parent, "cgroup.subtree_control").split()):
            raise LocalAuditError("Cgroup controllers not delegated")
        # No automatic cleanup or kill of an unknown prior run or other group.
        if any(stat.S_ISDIR(os.stat(item, dir_fd=parent, follow_symlinks=False).st_mode)
               for item in os.listdir(parent)):
            raise LocalAuditError("Existing cgroup child requires operator reconciliation")
        os.mkdir(name, 0o700, dir_fd=parent)
        created = True
        leaf = os.open(name, flags, dir_fd=parent)
        _check_dir(leaf, private=False)
        for control, value in CGROUP_LIMITS.items():
            _control_write(leaf, control, value)
            if _control_read(leaf, control) != value:
                raise LocalAuditError("Cgroup limit readback mismatch")
        # Require kill support before launching anything.
        handle = os.open("cgroup.kill", os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=leaf)
        os.close(handle)
        def validate():
            _check_dir(parent, private=False)
            _check_dir(leaf, private=False)
            if not _same_inode(os.stat(CGROUP_PARENT.parent, follow_symlinks=False), os.fstat(root)):
                raise LocalAuditError("Cgroup root changed")
            _check_binding(root, CGROUP_PARENT.name, parent)
            _check_binding(parent, name, leaf)
        validate()
        boundary = _CgroupBoundary(leaf, validate)
        if boundary.populated():
            raise LocalAuditError("New cgroup unexpectedly populated")
        yield boundary
    finally:
        try:
            if created and leaf is not None:
                if boundary is not None and not boundary.kill():
                    raise LocalAuditError("Cgroup remains populated; retained for reconciliation")
                if _control_fields(leaf, "cgroup.events").get("populated") != 0:
                    raise LocalAuditError("Cannot prove cgroup empty; retained")
                # Never remove a replacement at the original path.
                _check_binding(root, CGROUP_PARENT.name, parent)
                _check_binding(parent, name, leaf)
                os.rmdir(name, dir_fd=parent)
        finally:
            with ExitStack() as closing:
                for handle in (root, parent, leaf):
                    if handle is not None:
                        closing.callback(os.close, handle)


@contextmanager
def _local_execution_session():
    # Raw collection may seal independently while the same session still
    # needs its host run for the guest stage. External readers must not infer
    # successful teardown until both containment and lock contexts exit.
    runs = []
    session_token = _SESSION_RUNS.set(runs)
    try:
        with _global_lock() as check, _cgroup_session() as boundary:
            lock_token = _LOCK_CHECK.set(check)
            token = _BOUNDARY.set(boundary)
            try:
                yield
            finally:
                _BOUNDARY.reset(token)
                _LOCK_CHECK.reset(lock_token)
        for path, identity in runs:
            _seal_session_run(path, identity)
    finally:
        _SESSION_RUNS.reset(session_token)


def _guarded_local(func):
    parameters = signature(func)
    @wraps(func)
    def guarded(*args, **kwargs):
        if os.name != "posix" or os.geteuid() != 0 or not Path("/etc/pve").is_dir():
            raise LocalAuditError("PVE root environment required")
        bound = parameters.bind(*args, **kwargs)
        bound.apply_defaults()
        request = bound.arguments
        if "per_command_bytes" in request:
            v2 = "segment_bytes" in request
            _limits(request["timeout"], request["whole_timeout"], request["per_command_bytes"],
                    request["total_bytes"], request["reserve"], v2=v2)
            if v2:
                _segment_policy(request["segment_bytes"], request["per_command_bytes"])
            if "adaptive_backup_pages" in request and (type(request["adaptive_backup_pages"]) is not bool or
                    (request["adaptive_backup_pages"] and not request.get("host_domains"))):
                raise LocalAuditError("Adaptive pages require host domains")
            if "backup_task_details" in request and (type(request["backup_task_details"]) is not bool or
                    (request["backup_task_details"] and not request.get("adaptive_backup_pages"))):
                raise LocalAuditError("Task details require adaptive pages")
            if "host_runtime_paths" in request and (type(request["host_runtime_paths"]) is not bool or
                    (request["host_runtime_paths"] and not request.get("host_domains"))):
                raise LocalAuditError("Runtime paths require host domains")
            if "host_backup_artifacts" in request and (type(request["host_backup_artifacts"]) is not bool or
                    (request["host_backup_artifacts"] and not request.get("host_domains"))):
                raise LocalAuditError("Backup artifacts require host domains")
            if request.get("host_backup_artifacts") is True:
                raise LocalAuditError("Backup artifact live access blocked: power and backing safety unverified")
            if "host_domains" in request and type(request["host_domains"]) is not bool:
                raise LocalAuditError("Invalid host domain profile flag")
            if "qga_package_pages" in request and type(request["qga_package_pages"]) is not bool:
                raise LocalAuditError("Invalid partition profile flag")
            if "guest_metadata" in request and type(request["guest_metadata"]) is not bool:
                raise LocalAuditError("Invalid guest metadata profile flag")
            if "qga_metadata" in request and (type(request["qga_metadata"]) is not bool or
                    (request["qga_metadata"] and not request.get("guest_metadata"))):
                raise LocalAuditError("QGA metadata requires guest metadata profile")
            if "guest_runtime_paths" in request and (type(request["guest_runtime_paths"]) is not bool or
                    (request["guest_runtime_paths"] and not request.get("qga_metadata"))):
                raise LocalAuditError("Guest runtime paths require QGA metadata profile")
            if "dynamic_guest_schedule" in request and (type(request["dynamic_guest_schedule"]) is not bool or
                    (request["dynamic_guest_schedule"] and not request.get("fair_guest_schedule"))):
                raise LocalAuditError("Dynamic guest schedule requires fair schedule")
            if "fair_guest_schedule" in request and (type(request["fair_guest_schedule"]) is not bool or
                    (request["fair_guest_schedule"] and not request.get("guest_metadata"))):
                raise LocalAuditError("Fair guest schedule requires metadata profile")
            if request.get("operations") is not None:
                _validate_plan(request["operations"])
            if func.__name__ == "run_local_with_guests" and min(request["total_bytes"], request["whole_timeout"]) < 2:
                raise LocalAuditError("Insufficient two-stage budget")
        # Nested stages cannot extend the outer launch budget. Preparation
        # and owned session setup consume time before the first probe.
        token = _DEADLINE.set(min(_DEADLINE.get(), time.monotonic() + request.get("whole_timeout", math.inf)))
        try:
            if _BOUNDARY.get() is not None:
                return func(*args, **kwargs)
            if threading.active_count() != 1:
                raise LocalAuditError("Standalone single-threaded local runner required")
            with _local_execution_session():
                return func(*args, **kwargs)
        finally:
            _DEADLINE.reset(token)
    return guarded


def _stop_contained(proc, boundary):
    if boundary is None:
        return _stop(proc)
    if not boundary.kill():
        raise LocalAuditError("Contained processes did not terminate; no further capture")
    try:
        return proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        return None


def _part_name(prefix, index):
    return f"{prefix}.part-{index:04d}.bin"


class _SegmentSink:
    """One open part per stream; durable prefix and bounded metadata."""
    def __init__(self, folder, prefix, size):
        self.folder, self.prefix, self.size = folder, prefix, size
        self.parts, self.fd, self.used = [], None, 0
        self.part_hash = hashlib.sha256()

    def append(self, data):
        while data:
            if self.fd is None:
                self.fd = _new_file(self.folder, _part_name(self.prefix, len(self.parts)))
                os.fsync(self.folder)
            piece = data[:self.size - self.used]
            _write_all(self.fd, piece)
            os.fsync(self.fd)
            self.part_hash.update(piece)
            self.used += len(piece)
            data = data[len(piece):]
            if self.used == self.size:
                self.finish()

    def finish(self):
        if self.fd is not None:
            self.close()
            self.parts.append({"index": len(self.parts), "offset": len(self.parts) * self.size,
                               "bytes": self.used, "sha256": self.part_hash.hexdigest()})
            self.used = 0
            self.part_hash = hashlib.sha256()

    def close(self):
        if self.fd is not None:
            fd, self.fd = self.fd, None
            os.close(fd)


def _capture(folder, prefix, argv, *, timeout, cap, reserve, segment_bytes=None):
    streams = {name: {"bytes": 0, "discarded_bytes": 0, "sha256": hashlib.sha256()}
               for name in ("stdout", "stderr")}
    fds = {}
    sinks = {}
    proc = None
    boundary = _BOUNDARY.get()
    completed = False
    status, rc, uncertain = "LAUNCH_UNCERTAIN", None, True
    deadline = min(time.monotonic() + timeout, _DEADLINE.get())
    try:
        for name in streams:
            if segment_bytes is None:
                fds[name] = _new_file(folder, prefix + "." + name + ".bin")
            else:
                sinks[name] = _SegmentSink(folder, prefix + "." + name, segment_bytes)
        os.fsync(folder)
        # A failure to prepare the owned boundary is global, not a known
        # per-command launch denial. Do not continue to another probe.
        _check_lock()
        attach = boundary.spawn_kwargs() if boundary is not None else None
        try:
            # File preparation, checkpoint and boundary attach can consume the
            # remaining time. Do not start a host command after its deadline,
            # or a synchronous QGA command without its existing minimum budget.
            minimum = _guest_min_timeout(argv)
            left = deadline - time.monotonic()
            if left <= 0 or left < minimum:
                status, uncertain = "DEADLINE_NOT_STARTED", False
            else:
                try:
                    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                            stderr=subprocess.PIPE, shell=False, cwd="/", close_fds=True,
                                            start_new_session=True, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                                            "LC_ALL": "C", "SYSTEMD_PAGER": "cat", "SYSTEMD_COLORS": "0"},
                                            **({"pass_fds": (attach,), "preexec_fn": lambda: _join_before_exec(attach)}
                                               if attach is not None else {}))
                except FileNotFoundError:
                    status, uncertain = "TOOL_MISSING", False
                except PermissionError:
                    status, uncertain = "ACCESS_UNAVAILABLE", False
                except OSError:
                    pass
        finally:
            if attach is not None:
                os.close(attach)
        if proc is not None:
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ, "stdout")
                selector.register(proc.stderr, selectors.EVENT_READ, "stderr")
                total = 0
                stop = None
                limit_state = None
                while selector.get_map() and stop is None:
                    left = deadline - time.monotonic()
                    if left <= 0:
                        stop = "TIMEOUT"
                        break
                    if boundary is not None and boundary.exhausted():
                        stop = "RESOURCE_LIMIT"
                        break
                    for key, _ in selector.select(min(left, .2) if boundary is not None else left):
                        if time.monotonic() >= deadline:
                            stop = "TIMEOUT"
                            break
                        data = os.read(key.fileobj.fileno(), CHUNK)
                        if not data:
                            selector.unregister(key.fileobj)
                            continue
                        allowed = 0 if limit_state else min(
                            len(data), cap - total, max(0, _free(folder) - reserve))
                        if allowed:
                            piece = data[:allowed]
                            if segment_bytes is None:
                                _write_all(fds[key.data], piece)
                                os.fsync(fds[key.data])
                            else:
                                sinks[key.data].append(piece)
                            streams[key.data]["sha256"].update(piece)
                            streams[key.data]["bytes"] += allowed
                            total += allowed
                        if allowed != len(data):
                            # Freeze both retained streams at their prefixes. Drain within
                            # the existing deadline to distinguish a completed limit from
                            # uncertain termination. Never silently discard bytes.
                            streams[key.data]["discarded_bytes"] += len(data) - allowed
                            if limit_state is None:
                                limit_state = "OUTPUT_TRUNCATED" if total == cap else "STORAGE_LIMIT"
                if stop is None:
                    try:
                        if boundary is not None:
                            while proc.poll() is None:
                                if boundary.exhausted():
                                    stop = "RESOURCE_LIMIT"
                                    break
                                if time.monotonic() >= deadline:
                                    stop = "TIMEOUT"
                                    break
                                time.sleep(.02)
                        if stop is None:
                            rc = proc.wait(timeout=max(0, deadline - time.monotonic()))
                            completed = True
                        if stop is not None:
                            pass
                        elif boundary is not None and boundary.exhausted():
                            status, uncertain = "RESOURCE_LIMIT", True
                        elif rc < 0:
                            status, uncertain = "SIGNALLED", True
                        elif (boundary.populated() if boundary is not None else not _group_empty(proc.pid)):
                            status, uncertain = "PROCESS_GROUP_UNCERTAIN", True
                        else:
                            status, uncertain = (limit_state or ("SUCCESS" if rc == 0 else "COMMAND_FAILED")), False
                    except subprocess.TimeoutExpired:
                        stop = "TIMEOUT"
                if stop is not None:
                    status, uncertain = stop, True
                    completed = True  # stop attempted; guest execution remains independent
                    rc = _stop_contained(proc, boundary)
        for fd in fds.values():
            os.fsync(fd)
        for sink in sinks.values():
            sink.finish()
        return {"state": status, "returncode": rc, "execution_uncertain": uncertain,
                "streams": {k: {"bytes": v["bytes"], "discarded_bytes": v["discarded_bytes"],
                                "sha256": v["sha256"].hexdigest(),
                                **({"parts": sinks[k].parts} if segment_bytes is not None else {})}
                            for k, v in streams.items()}}
    finally:
        # Register all handles before cleanup: even a compound stop/close
        # failure must not leak the other pipe or retained segment handles.
        with ExitStack() as closing:
            for fd in fds.values():
                closing.callback(os.close, fd)
            for sink in sinks.values():
                closing.callback(sink.close)
            if proc is not None:
                closing.callback(proc.stdout.close)
                closing.callback(proc.stderr.close)
            try:
                if proc is not None and not completed:
                    _stop_contained(proc, boundary)
            finally:
                if boundary is not None and boundary.populated() and not boundary.kill():
                    raise LocalAuditError("Contained descendants remain; no further capture")


def _host_domain_plan(operations):
    return type(operations) in (list, tuple) and any(
        type(op) is str and (op in HOST_DOMAIN_REGISTRY or op in HOST_EXTRA_REGISTRY or
                            op in HOST_INVENTORY_REGISTRY or op in HOST_CONTROL_REGISTRY or
                            op in HOST_IDENTITY_REGISTRY or op in HOST_RUNTIME_REGISTRY) for op in operations)


def _host_extra_plan(operations):
    return type(operations) in (list, tuple) and any(
        type(op) is str and op in HOST_EXTRA_REGISTRY for op in operations)


def _host_inventory_plan(operations):
    return type(operations) in (list, tuple) and any(
        type(op) is str and op in HOST_INVENTORY_REGISTRY for op in operations)


def _host_control_plan(operations):
    return type(operations) in (list, tuple) and any(
        type(op) is str and op in HOST_CONTROL_REGISTRY for op in operations)


def _host_identity_plan(operations):
    return type(operations) in (list, tuple) and any(
        type(op) is str and op in HOST_IDENTITY_REGISTRY for op in operations)


def _host_runtime_plan(operations):
    return type(operations) in (list, tuple) and any(
        type(op) is str and op in HOST_RUNTIME_REGISTRY for op in operations)


def _host_personal_plan(operations):
    return type(operations) in (list, tuple) and any(type(op) is str and
        (op in HOST_PERSONAL_REGISTRY or op in PERSONAL_HEALTH_IDS) for op in operations)


def _personal_extended_plan(operations):
    return type(operations) in (list, tuple) and any(type(op) is str and op in HOST_PERSONAL_EXTENDED_REGISTRY for op in operations)


def _personal_usb_plan(operations):
    return type(operations) in (list, tuple) and any(type(op) is str and op in PERSONAL_USB_IDS for op in operations)


def _personal_backup_plan(operations):
    return type(operations) in (list, tuple) and any(type(op) is str and op in PERSONAL_BACKUP_IDS for op in operations)


def _host_artifact_plan(operations):
    return type(operations) in (list, tuple) and any(type(op) is str and op in BACKUP_ARTIFACT_IDS for op in operations)


def _task_detail_plan(operations):
    return type(operations) in (list, tuple) and any(type(op) is str and op in TASK_DETAIL_IDS for op in operations)


def _host_page_operations(pages, details):
    return (*PAGE_IDS, *TASK_DETAIL_IDS, *pages[len(PAGE_IDS):]) if details else pages


def _page_early_stop_allowed(operations, op):
    return (_backup_page_ids(operations) == ADAPTIVE_PAGE_IDS and op in ADAPTIVE_PAGE_IDS and
            (not _task_detail_plan(operations) or op not in PAGE_IDS))


def _backup_page_ids(operations):
    if type(operations) in (list, tuple) and any(type(op) is str and op in ADAPTIVE_PAGE_IDS[len(PAGE_IDS):] for op in operations):
        return ADAPTIVE_PAGE_IDS
    return PAGE_IDS


def _validate_plan(operations, *, v2=False, guest_plan=None):
    if guest_plan is not None:
        expected = _guest_operations(guest_plan)
        if type(operations) not in (tuple, list) or tuple(operations) != expected:
            raise LocalAuditError("Invalid guest operation plan")
        return expected
    if _host_domain_plan(operations):
        identity = _host_identity_plan(operations)
        runtime = _host_runtime_plan(operations)
        artifacts = _host_artifact_plan(operations)
        personal = _host_personal_plan(operations)
        mounted_backup = _personal_backup_plan(operations)
        extended, usb = _personal_extended_plan(operations), _personal_usb_plan(operations)
        if (personal and (not identity or not runtime) or mounted_backup and not personal or
                artifacts and personal or extended and not personal or usb and not extended):
            raise LocalAuditError("Invalid personal host profile")
        if artifacts and not identity:
            raise LocalAuditError("Backup artifact plan requires current host profile")
        if runtime and not identity:
            raise LocalAuditError("Runtime path plan requires current host profile")
        pages = _backup_page_ids(operations)
        details = _task_detail_plan(operations)
        if details and (not identity or pages != ADAPTIVE_PAGE_IDS):
            raise LocalAuditError("Task detail plan requires adaptive current host profile")
        if pages == ADAPTIVE_PAGE_IDS and not identity:
            raise LocalAuditError("Adaptive page plan requires current host profile")
        control = _host_control_plan(operations) or identity
        inventory = _host_inventory_plan(operations) or control
        expected = (*REGISTRY, *HOST_DOMAIN_REGISTRY,
                    *(HOST_EXTRA_REGISTRY if _host_extra_plan(operations) or inventory else ()),
                    *(HOST_INVENTORY_REGISTRY if inventory else ()),
                    *(HOST_CONTROL_REGISTRY if control else ()),
                    *(HOST_IDENTITY_REGISTRY if identity else ()), *(HOST_RUNTIME_REGISTRY if runtime else ()),
                    *(BACKUP_ARTIFACT_IDS if artifacts else ()),
                    *((*HOST_PERSONAL_REGISTRY, *PERSONAL_HEALTH_IDS) if personal else ()),
                    *(HOST_PERSONAL_EXTENDED_REGISTRY if extended else ()),
                    *(PERSONAL_USB_IDS if usb else ()),
                    *(PERSONAL_BACKUP_IDS if mounted_backup else ()), *_host_page_operations(pages, details))
        if not v2 or tuple(operations) != expected:
            raise LocalAuditError("Invalid fixed host domain plan")
        return tuple(operations)
    if type(operations) not in (list, tuple) or not operations or any(
            type(x) is not str or (x not in REGISTRY and not (v2 and x in PAGE_IDS)) for x in operations):
        raise LocalAuditError("Unknown operation")
    if len(set(operations)) != len(operations):
        raise LocalAuditError("Duplicate operation")
    pages = tuple(x for x in operations if x in PAGE_IDS)
    if pages and (pages != PAGE_IDS or tuple(operations[-len(PAGE_IDS):]) != PAGE_IDS):
        raise LocalAuditError("Fixed contiguous page plan required")
    return tuple(operations)


def _limits(timeout, whole_timeout, per_command_bytes, total_bytes, reserve, *, v2=False):
    for n, low, high in ((timeout, 1, 300), (whole_timeout, 1, 3600),
                         (per_command_bytes, 1, MAX_RAW), (total_bytes, 1, MAX_RUN_V2 if v2 else MAX_RAW),
                         (reserve, 0, MAX_RAW)):
        if type(n) is not int or not low <= n <= high:
            raise LocalAuditError("Invalid resource limit")


def _argv_digest(argv):
    return hashlib.sha256(json.dumps(list(argv), separators=(",", ":")).encode()).hexdigest()


def _registry_digest(v2=False, guest=False, partition=False, *, host_domains=False, host_extra=False, guest_metadata=False, host_inventory=False, host_control=False, guest_fair=False, guest_dynamic=False, host_identity=False, host_runtime=False, qga_metadata=False, adaptive_pages=False, task_details=False, guest_runtime=False, host_artifacts=False, host_personal=False, personal_backup=False, personal_extended=False, personal_usb=False, guest_appliance=False):
    contract = dict(REGISTRY)
    if host_domains:
        contract["host-domain-contract-v1"] = dict(HOST_DOMAIN_REGISTRY)
    if host_extra:
        contract["host-domain-extra-v2"] = dict(HOST_EXTRA_REGISTRY)
    if host_inventory:
        contract["host-inventory-v3"] = dict(HOST_INVENTORY_REGISTRY)
    if host_control:
        contract["host-control-v4"] = dict(HOST_CONTROL_REGISTRY)
    if host_identity:
        contract["host-identity-v5"] = dict(HOST_IDENTITY_REGISTRY)
    if host_runtime:
        contract["host-runtime-path-v1"] = dict(HOST_RUNTIME_REGISTRY)
    if host_artifacts:
        contract["host-backup-artifact-v1"] = [BACKUP_ARTIFACT_IDS, BACKUP_ARTIFACT_NAME, BACKUP_ARTIFACT_LIMIT, BACKUP_ARTIFACT_PROGRAM, "sealed-memory-backed-directory-no-activation"]
    if host_personal:
        contract["host-personal-v1"] = [dict(HOST_PERSONAL_REGISTRY), PERSONAL_HEALTH_IDS,
            PERSONAL_SMART, PERSONAL_HEALTH_PROGRAM, "internal-sat-explicit-power-and-nvme-runtime-guard-v1"]
    if personal_extended:
        contract["personal-host-extended-v2"] = dict(HOST_PERSONAL_EXTENDED_REGISTRY)
    if personal_usb:
        contract["personal-usb-opt-in-v1"] = [PERSONAL_USB_IDS, PERSONAL_USB_PROGRAM, "explicit-opt-in-may-wake"]
    if guest_appliance:
        contract["guest-appliance-v1"] = [dict(GUEST_APPLIANCE_REGISTRY), "debian-package-gated-fixed-local-metadata"]
    if personal_backup:
        contract["personal-mounted-backup-v1"] = [PERSONAL_BACKUP_IDS, BACKUP_ARTIFACT_NAME,
            BACKUP_ARTIFACT_LIMIT, BACKUP_ARTIFACT_PROGRAM, "explicit-opt-in-mounted-local-filesystem-metadata-may-wake"]
    if adaptive_pages:
        contract["adaptive-page-contract"] = [*ADAPTIVE_PAGE_IDS, PAGE_SIZE,
            "sealed-prefix-two-short-terminal-empty-no-duplicate-no-order-inversion-v1"]
    if task_details:
        contract["backup-detail-contract"] = [*TASK_DETAIL_IDS, TASK_DETAIL_LOG_LIMIT,
            "first-five-sealed-pages-unique-ordered-legacy-sample-pre-log-post-v1"]
    if v2:
        contract["page-contract"] = [*PAGE_IDS, PAGE_SIZE, "vzdump-all-90d-pinned-end-v1"]
        contract["resource-contract"] = ["prlimit", "as=1073741824", "nofile=256", "core=0", "cpu=300"]
    if guest:
        from .admin_readonly_runtime import _FIXED, _NODES, _RESOURCES, COMMAND_SECONDS, LINUX_DISTRIBUTION_MANAGERS
        contract["guest-contract"] = ["guard-v1-weighted-read4-qga-grace1", GUEST_LIMIT, GUEST_PROBES, GUEST_PHASES,
                                     _NODES, _RESOURCES, COMMAND_SECONDS, dict(LINUX_DISTRIBUTION_MANAGERS),
                                     {op.value: argv for op, argv in _FIXED.items()}]
    if partition:
        contract["guest-partition-contract"] = [PARTITION_PROFILE, DEB_GROUPS, DEB_ENV, DEB_PAGES]
    if guest_metadata:
        from .admin_readonly_projection import LINUX_METADATA_PACKAGES
        contract["guest-metadata-contract"] = [GUEST_METADATA_PROFILE, GUEST_METADATA_PROBES,
                                               dict(LINUX_METADATA_PACKAGES), "observed-debian-package-gate",
                                               "external-config-for-nonselected-v1"]
    if qga_metadata:
        contract["qga-direct-contract"] = [QGA_DIRECT_PROFILE, QGA_DIRECT_PROBES,
                                          "capability-first-guarded-direct-json-no-guest-exec"]
    if guest_runtime:
        contract["guest-runtime-contract"] = [GUEST_RUNTIME_PROFILE, GUEST_RUNTIME_PROBE,
            GUEST_RUNTIME_ARGV, "observed-debian-procps-guarded-fixed-local-only"]
    if guest_fair:
        contract["guest-fair-contract"] = [GUEST_FAIR_PROFILE, GUEST_FAIR_MAX_OPERATIONS,
            GUEST_FAIR_MIN_BYTES_PER_WEIGHT, "90-percent-time-headroom", "lxc-1-qga-3-second-weight",
            "alternating-kind-by-vmid", "probe-round-guard-contiguous"]
    if guest_dynamic:
        contract["guest-reentry-contract"] = [GUEST_DYNAMIC_PROFILE, "fixed-reserve-bundles",
            "initial-rounds-then-reserve-groups", "actual-first-slot-time-and-byte-share",
            "no-retry-on-denial", "allocation-window-per-bundle"]
    return hashlib.sha256(json.dumps(contract, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _segment_policy(size, per):
    if type(size) is not int or not 4096 <= size <= 16 * 1024 * 1024 or (per + size - 1) // size > 256:
        raise LocalAuditError("Invalid segment size or part count")


def _page_window(window, operations):
    if not any(op in ADAPTIVE_PAGE_IDS for op in operations):
        if window is not None:
            raise LocalAuditError("Unexpected page window")
        return
    if (type(window) is not dict or set(window) != {"node", "since", "until"} or
            (window["node"] is not None and (type(window["node"]) is not str or
             not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}", window["node"]))) or
            type(window["until"]) is not int or type(window["since"]) is not int or
            not 1420070400 <= window["since"] <= window["until"] <= 4102444800 or
            window["until"] - window["since"] != 90 * 86400):
        raise LocalAuditError("Invalid pinned page window")


def _allocation(per, remaining, available, jobs):
    # Fair remaining share; unused quota rolls forward. Never borrow reserve.
    return min(per, max(0, min(remaining, available)) // jobs)


def _weighted_share(operations, index, amount, guest):
    if not guest:
        return amount // (len(operations) - index)
    weights = [4 if op.endswith("-read") else 1 for op in operations[index:]]
    return amount * weights[0] // sum(weights)


def _operation_allocation(operations, index, per, remaining, available, guest):
    return min(per, _weighted_share(operations, index, max(0, min(remaining, available)), guest))


def _guest_min_timeout(argv):
    # Never deliberately start synchronous QGA with a shorter host budget
    # than the reviewed agent timeout and a small transport grace period.
    if tuple(argv[len(RESOURCE_WRAPPER):len(RESOURCE_WRAPPER)+3]) != (
            "/usr/sbin/qm", "guest", "exec"):
        return 0
    from .admin_readonly_runtime import COMMAND_SECONDS
    return COMMAND_SECONDS + 1


def _local_node():
    # pmxcfs local link and local hostname must agree; never infer remote route.
    try:
        link = os.readlink("/etc/pve/local")
    except OSError:
        return None
    name = socket.gethostname().split(".")[0]
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}", name) and link in (
            "nodes/" + name, "/etc/pve/nodes/" + name):
        return name
    return None


def _page_argv(op, window):
    from .command import allowed
    _page_window(window, PAGE_IDS)
    if op not in ADAPTIVE_PAGE_IDS or window["node"] is None:
        raise PermissionError("Local task route unavailable")
    argv = ("pvesh", "get", "/nodes/" + window["node"] + "/tasks",
            "--typefilter", "vzdump", "--source", "all", "--limit", str(PAGE_SIZE),
            "--start", str(ADAPTIVE_PAGE_IDS.index(op) * PAGE_SIZE), "--since", str(window["since"]),
            "--until", str(window["until"]), "--output-format", "json")
    # Legacy's independent allowlist remains at five pages. The new local
    # contract permits only the additional enumerated GET offsets, identical
    # filters and pinned window. No externally supplied offset or argv.
    if op in PAGE_IDS and not allowed(argv):
        raise PermissionError("Page outside existing reviewed GET contract")
    return ("/usr/bin/pvesh", *argv[1:])


def _control_argv(op, window):
    from .command import allowed
    argv = HOST_CONTROL_REGISTRY[op]
    if op == "pve-node-status":
        _page_window(window, PAGE_IDS)
        if window["node"] is None:
            raise PermissionError("Local node route unavailable")
        argv = (argv[0], argv[1], argv[2].format(node=window["node"]), *argv[3:])
    if argv[0] == "/usr/bin/pvesh" and not allowed(("pvesh", *argv[1:])):
        raise PermissionError("Control route outside reviewed GET contract")
    return argv


def _fixed_host_vectors(op, *, v2, window):
    """Pure fixed host vectors, including the reviewed Debian ip alias."""
    if op in ADAPTIVE_PAGE_IDS:
        argv = _page_argv(op, window)
    elif op in HOST_PERSONAL_EXTENDED_REGISTRY:
        argv = HOST_PERSONAL_EXTENDED_REGISTRY[op]
    elif op in HOST_PERSONAL_REGISTRY:
        argv = HOST_PERSONAL_REGISTRY[op]
    elif op in HOST_RUNTIME_REGISTRY:
        argv = HOST_RUNTIME_REGISTRY[op]
    elif op in HOST_IDENTITY_REGISTRY:
        argv = HOST_IDENTITY_REGISTRY[op]
    elif op in HOST_CONTROL_REGISTRY:
        argv = _control_argv(op, window)
    elif op in HOST_INVENTORY_REGISTRY:
        argv = HOST_INVENTORY_REGISTRY[op]
    elif op in HOST_EXTRA_REGISTRY:
        argv = HOST_EXTRA_REGISTRY[op]
    else:
        argv = HOST_DOMAIN_REGISTRY[op] if op in HOST_DOMAIN_REGISTRY else REGISTRY[op]
    variants = (argv, ("/usr/bin/ip", *argv[1:])) if op in ("interfaces", "ip-route", "ip-links") else (argv,)
    if op == "bridge-vlan-runtime":
        variants = (argv, ("/usr/bin/bridge", *argv[1:]))
    return tuple((*RESOURCE_WRAPPER, *item) if v2 else item for item in variants)


def _resource_argv(argv):
    # Fixed exec wrapper, per-process resource ceilings; not a cgroup or an
    # aggregate descendant limit. Missing wrapper is a known unavailable route.
    wrapper = _trusted_vector(RESOURCE_WRAPPER)
    return (*wrapper, *argv)


def _source_digest():
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def _is_sha(value):
    return type(value) is str and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _run(base, operations, resolver, *, timeout, whole_timeout, per_command_bytes, total_bytes, reserve,
         execution_mode="SYNTHETIC_FIXTURE", segment_bytes=None, page_window=None, guest_plan=None,
         host_argv_contract=False):
    v2 = segment_bytes is not None
    guest = guest_plan is not None
    if guest and not v2:
        raise LocalAuditError("Guest run requires segmented storage")
    operations = _validate_plan(operations, v2=v2, guest_plan=guest_plan)
    _limits(timeout, whole_timeout, per_command_bytes, total_bytes, reserve, v2=v2)
    if guest:
        _guest_schedule_binding(guest_plan, timeout, whole_timeout, total_bytes)
    if v2:
        _segment_policy(segment_bytes, per_command_bytes)
        _page_window(page_window, operations)
    elif page_window is not None:
        raise LocalAuditError("Page window requires segmented schema")
    if execution_mode not in {"SYNTHETIC_FIXTURE", "LOCAL_HOST"}:
        raise LocalAuditError("Invalid execution mode")
    if (type(host_argv_contract) is not bool or (host_argv_contract and (guest or execution_mode != "LOCAL_HOST")) or
            (_host_domain_plan(operations) and execution_mode == "LOCAL_HOST" and not host_argv_contract)):
        raise LocalAuditError("Invalid host argv contract")
    end = min(time.monotonic() + whole_timeout, _DEADLINE.get())
    boundary = _BOUNDARY.get()
    parent = _private_dir(base)
    folder = None
    name = "run-" + uuid.uuid4().hex
    try:
        _check_lock()
        # Same private output base, cooperating local runs only. The dirfd
        # lock creates no lock file and is released automatically on close.
        import fcntl
        try:
            fcntl.flock(parent, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise LocalAuditError("Output base already in use") from exc
        session_runs = _SESSION_RUNS.get()
        closure_required = execution_mode == "LOCAL_HOST" and session_runs is not None
        metadata_reserve = reserve + META_CAP * (2 * len(operations) + 2 + int(closure_required))
        if _free(parent) < metadata_reserve:
            raise LocalAuditError("Insufficient output reserve")
        folder = _new_dir(parent, name)
        if closure_required:
            session_runs.append((Path(base) / name, _directory_identity(folder)))
        def check_run():
            _check_lock()
            _check_path_binding(base, parent)
            _check_binding(parent, name, folder)
        check_run()
        _publish(folder, "manifest.json", {"schema": SCHEMA_GUEST if guest else SCHEMA_V2 if v2 else SCHEMA, "operations": list(operations),
                 "per_command_bytes": per_command_bytes, "total_bytes": total_bytes,
                 "timeout": timeout, "whole_timeout": whole_timeout, "reserve": reserve,
                 "execution_mode": execution_mode, "registry_sha256": _registry_digest(v2, guest, bool(guest_plan and guest_plan.get("partition_profile")),
                    host_domains=_host_domain_plan(operations), host_extra=_host_extra_plan(operations),
                    guest_metadata=bool(guest_plan and guest_plan.get("metadata_profile")),
                    host_inventory=_host_inventory_plan(operations), host_control=_host_control_plan(operations),
                    guest_fair=bool(guest_plan and guest_plan.get("schedule")),
                    guest_dynamic=_dynamic_schedule(guest_plan),
                    host_identity=_host_identity_plan(operations), host_runtime=_host_runtime_plan(operations),
                    qga_metadata=bool(guest_plan and guest_plan.get("qga_metadata_profile")),
                    guest_runtime=bool(guest_plan and guest_plan.get("runtime_profile")),
                    adaptive_pages=_backup_page_ids(operations) == ADAPTIVE_PAGE_IDS,
                    task_details=_task_detail_plan(operations), host_artifacts=_host_artifact_plan(operations),
                    host_personal=_host_personal_plan(operations), personal_backup=_personal_backup_plan(operations),
                    personal_extended=_personal_extended_plan(operations), personal_usb=_personal_usb_plan(operations),
                    guest_appliance=bool(guest_plan and guest_plan.get("appliance_profile"))),
                 "source_observed_sha256": _source_digest(), "started_unix_ns": time.time_ns(),
                 **({"segment_bytes": segment_bytes, "page_window": page_window} if v2 else {}),
                 **({"guest_plan": guest_plan} if guest else {}),
                 **({"host_argv_contract": "fixed-canonical-v1"} if host_argv_contract else {}),
                 **({"session_cleanup_required": True} if closure_required else {}),
                 **({"containment": CONTAINMENT, "cpu_start_usec": boundary.usage()} if boundary is not None else {})})
        used = discarded = 0
        stop_reason = "PLAN_EXHAUSTED"
        outcomes = []
        windows = _guest_allocation_boundaries(guest_plan, operations)
        for index, op in enumerate(operations):
            window = _allocation_window(operations, index, windows)
            check_run()
            if boundary is not None and boundary.exhausted():
                stop_reason = "CPU_BUDGET"
                break
            remaining = min(per_command_bytes, total_bytes - used)
            left = end - time.monotonic()
            if remaining <= 0:
                stop_reason = "TOTAL_RAW_LIMIT"
                break
            if left <= 0:
                stop_reason = "RUN_TIMEOUT"
                break
            if _free(folder) <= metadata_reserve:
                stop_reason = "STORAGE_RESERVE"
                break
            if (_page_early_stop_allowed(operations, op) and
                    _adaptive_page_end(folder, outcomes, page_window, segment_bytes)):
                stop_reason = PAGE_WINDOW_END
                break
            allocation = None
            operation_end = end
            if v2:
                available = max(0, _free(folder) - metadata_reserve)
                remaining = _operation_allocation(window, 0, per_command_bytes, total_bytes - used, available, guest)
                if remaining <= 0:
                    stop_reason = ("TOTAL_RAW_LIMIT" if _operation_allocation(window, 0, per_command_bytes,
                                   total_bytes - used, total_bytes - used, guest) == 0 else "STORAGE_RESERVE")
                    break
                allocation_sample = time.monotonic()
                remaining_ns = max(0, int((end - allocation_sample) * 1e9))
                allotted_ns = min(timeout * 10**9, _weighted_share(window, 0, remaining_ns, guest))
                if not allotted_ns:
                    stop_reason = "RUN_TIMEOUT"
                    break
                operation_end = min(end, allocation_sample + allotted_ns / 1e9)
                allocation = {"allocated_bytes": remaining, "available_bytes_observed": available,
                              "allocated_ns": allotted_ns, "remaining_ns_observed": remaining_ns}
            started = time.monotonic_ns()
            _publish(folder, op + ".start.json", {"operation": op, "started_unix_ns": time.time_ns(),
                     **(allocation or {})})
            argv_digest = None
            try:
                if guest and _dynamic_route_reason(folder, guest_plan, op) not in (None, "READMITTED"):
                    raise PermissionError("Dynamic guest budget admission denied")
                argv = resolver(op, folder) if guest or op in (*TASK_DETAIL_IDS, *BACKUP_ARTIFACT_IDS, *PERSONAL_BACKUP_IDS, *PERSONAL_HEALTH_IDS, *PERSONAL_USB_IDS) else resolver(op)
            except (FileNotFoundError, PermissionError) as exc:
                result = {"state": "TOOL_MISSING" if isinstance(exc, FileNotFoundError) else "ACCESS_UNAVAILABLE",
                          "returncode": None, "execution_uncertain": False, "streams": {}}
            else:
                if op in TASK_DETAIL_IDS:
                    try:
                        detail_argv = _task_detail_argv(folder, op, page_window, segment_bytes)
                    except PermissionError as exc:
                        raise LocalAuditError("Task detail execution without qualified source") from exc
                    if host_argv_contract and tuple(argv) != (*RESOURCE_WRAPPER, *detail_argv):
                        raise LocalAuditError("Task detail command contradicts source")
                elif op in (*PERSONAL_HEALTH_IDS, *PERSONAL_USB_IDS):
                    try:
                        vectors = _personal_health_vectors(folder, op, segment_bytes)
                    except PermissionError as exc:
                        raise LocalAuditError("Health execution without qualified source") from exc
                    if host_argv_contract and tuple(argv) not in vectors:
                        raise LocalAuditError("Health command contradicts sealed target")
                elif op in (*BACKUP_ARTIFACT_IDS, *PERSONAL_BACKUP_IDS):
                    try:
                        vectors = _storage_artifact_vectors(folder, op, page_window, segment_bytes)
                    except PermissionError as exc:
                        raise LocalAuditError("Backup artifact execution without qualified source") from exc
                    if host_argv_contract and tuple(argv) not in vectors:
                        raise LocalAuditError("Backup artifact command contradicts source")
                elif host_argv_contract and tuple(argv) not in _fixed_host_vectors(op, v2=v2, window=page_window):
                    raise LocalAuditError("Host command outside fixed canonical vector")
                check_run()
                capture_sample = time.monotonic()
                capture_end = min(operation_end, capture_sample + timeout)
                left = capture_end - capture_sample
                if left <= 0 or (guest and left < _guest_min_timeout(argv)):
                    result = {"state": "DEADLINE_NOT_STARTED", "returncode": None,
                              "execution_uncertain": False, "streams": {}}
                else:
                    argv_digest = _argv_digest(argv)
                    capture_deadline = _DEADLINE.set(capture_end)
                    try:
                        result = _capture(folder, op, argv, timeout=left, cap=remaining, reserve=metadata_reserve,
                                          **({"segment_bytes": segment_bytes} if v2 else {}))
                    finally:
                        _DEADLINE.reset(capture_deadline)
            used += sum(v["bytes"] for v in result["streams"].values())
            discarded += sum(v["discarded_bytes"] for v in result["streams"].values())
            check_run()
            _publish(folder, op + ".result.json", {"operation": op, **result,
                     "argv_sha256": argv_digest, "elapsed_ns": time.monotonic_ns() - started,
                     "ended_unix_ns": time.time_ns()})
            outcomes.append([op, result["state"]])
            if result["execution_uncertain"]:
                stop_reason = "UNCERTAIN_EXECUTION"
                break  # no blind retries or continued work after uncertain process termination
        check_run()
        _publish(folder, "summary.json", {"outcomes": outcomes, "raw_bytes": used,
                 "discarded_bytes_observed": discarded, "stop_reason": stop_reason,
                 "complete": len(outcomes) == len(operations) and all(s == "SUCCESS" for _, s in outcomes),
                 **({"cpu_end_usec": boundary.usage()} if boundary is not None else {})})
        check_run()
        return Path(base) / name
    finally:
        try:
            if folder is not None:
                os.close(folder)
        finally:
            # Release the cooperating output lock even if folder close fails.
            os.close(parent)


@_guarded_local
def run_local(base, operations=None, *, timeout=30, whole_timeout=900,
              per_command_bytes=64 * 1024 * 1024, total_bytes=512 * 1024 * 1024,
              reserve=64 * 1024 * 1024):
    """Candidate v1 local root entrypoint retained for compatibility."""
    if os.name != "posix" or os.geteuid() != 0 or not Path("/etc/pve").is_dir():
        raise LocalAuditError("PVE root environment required")
    _trusted_argv("pve-version")
    def resolver(op):
        argv = _trusted_argv(op)
        if argv not in _fixed_host_vectors(op, v2=False, window=None):
            raise PermissionError("Noncanonical host executable path")
        return argv
    return _run(base, tuple(REGISTRY) if operations is None else operations, resolver,
                timeout=timeout, whole_timeout=whole_timeout, per_command_bytes=per_command_bytes,
                total_bytes=total_bytes, reserve=reserve, execution_mode="LOCAL_HOST", host_argv_contract=True)


@_guarded_local
def run_segmented_local(base, *, timeout=30, whole_timeout=900,
                        per_command_bytes=256 * 1024 * 1024, total_bytes=MAX_RAW,
                        reserve=64 * 1024 * 1024, segment_bytes=SEGMENT_BYTES, host_domains=False, adaptive_backup_pages=False,
                        backup_task_details=False, host_runtime_paths=False, host_backup_artifacts=False,
                        host_personal=False, mounted_backup_metadata=False, personal_extended=False, usb_smart=False):
    """Fixed host and bounded local backup-task window, not full inventory."""
    if (type(host_domains) is not bool or type(adaptive_backup_pages) is not bool or
            type(backup_task_details) is not bool or (adaptive_backup_pages and not host_domains) or
            (backup_task_details and not adaptive_backup_pages) or type(host_runtime_paths) is not bool or
            (host_runtime_paths and not host_domains) or type(host_backup_artifacts) is not bool or
            (host_backup_artifacts and not host_domains) or type(host_personal) is not bool or
            type(mounted_backup_metadata) is not bool or
            (host_personal and not (host_domains and host_runtime_paths)) or
            (mounted_backup_metadata and not host_personal) or (host_personal and host_backup_artifacts) or
            type(personal_extended) is not bool or type(usb_smart) is not bool or
            (personal_extended and not host_personal) or (usb_smart and not personal_extended)):
        raise LocalAuditError("Invalid host domain profile flag")
    # Fixture capture/replay is supported, but tmpfs and mount identity alone
    # do not prove absence of swap or ancestor lookup/device wake side effects.
    if host_backup_artifacts:
        raise LocalAuditError("Backup artifact live access blocked: power and backing safety unverified")
    if os.name != "posix" or os.geteuid() != 0 or not Path("/etc/pve").is_dir():
        raise LocalAuditError("PVE root environment required")
    _trusted_argv("pve-version")
    until = int(time.time())
    window = {"node": _local_node(), "since": until - 90 * 86400, "until": until}
    def resolver(op, folder=None):
        if (op in ADAPTIVE_PAGE_IDS or op in TASK_DETAIL_IDS or op == "pve-node-status") and (window["node"] is None or _local_node() != window["node"]):
            raise PermissionError("Local node route changed or unavailable")
        if op in TASK_DETAIL_IDS:
            if folder is None:
                raise PermissionError("Missing sealed task index")
            return _resource_argv(_trusted_vector(_task_detail_argv(folder, op, window, segment_bytes)))
        if op in (*PERSONAL_HEALTH_IDS, *PERSONAL_USB_IDS):
            if folder is None:
                raise PermissionError("Missing sealed health target context")
            vectors = _personal_health_vectors(folder, op, segment_bytes)
            if _trusted_vector((PERSONAL_SMART,)) != (PERSONAL_SMART,):
                raise PermissionError("Noncanonical smartctl executable")
            trusted = _resource_argv(_trusted_vector(vectors[0][len(RESOURCE_WRAPPER):]))
            if trusted not in vectors:
                raise PermissionError("Noncanonical health interpreter")
            return trusted
        if op in (*BACKUP_ARTIFACT_IDS, *PERSONAL_BACKUP_IDS):
            if folder is None or window["node"] is None or _local_node() != window["node"]:
                raise PermissionError("Missing local sealed artifact context")
            vectors = _storage_artifact_vectors(folder, op, window, segment_bytes)
            trusted = _resource_argv(_trusted_vector(vectors[0][len(RESOURCE_WRAPPER):]))
            if trusted not in vectors:
                raise PermissionError("Noncanonical backup artifact interpreter")
            return trusted
        if op in HOST_PERSONAL_EXTENDED_REGISTRY:
            argv = _trusted_vector(HOST_PERSONAL_EXTENDED_REGISTRY[op])
        elif op in HOST_PERSONAL_REGISTRY:
            argv = _trusted_vector(HOST_PERSONAL_REGISTRY[op])
        elif op in HOST_RUNTIME_REGISTRY:
            argv = _trusted_vector(HOST_RUNTIME_REGISTRY[op])
        elif op in HOST_IDENTITY_REGISTRY:
            argv = _trusted_vector(HOST_IDENTITY_REGISTRY[op])
        elif op in HOST_CONTROL_REGISTRY:
            argv = _trusted_vector(_control_argv(op, window))
        elif op in HOST_INVENTORY_REGISTRY:
            argv = _trusted_vector(HOST_INVENTORY_REGISTRY[op])
        elif op in HOST_EXTRA_REGISTRY:
            argv = _trusted_vector(HOST_EXTRA_REGISTRY[op])
        elif op in HOST_DOMAIN_REGISTRY:
            argv = _trusted_vector(HOST_DOMAIN_REGISTRY[op])
        else:
            argv = _trusted_vector(_page_argv(op, window)) if op in ADAPTIVE_PAGE_IDS else _trusted_argv(op)
        trusted = _resource_argv(argv)
        if trusted not in _fixed_host_vectors(op, v2=True, window=window):
            raise PermissionError("Noncanonical host executable path")
        return trusted
    operations = (*REGISTRY, *HOST_DOMAIN_REGISTRY, *HOST_EXTRA_REGISTRY, *HOST_INVENTORY_REGISTRY, *HOST_CONTROL_REGISTRY, *HOST_IDENTITY_REGISTRY, *(HOST_RUNTIME_REGISTRY if host_runtime_paths else ()), *(BACKUP_ARTIFACT_IDS if host_backup_artifacts else ()), *((*HOST_PERSONAL_REGISTRY, *PERSONAL_HEALTH_IDS) if host_personal else ()), *(HOST_PERSONAL_EXTENDED_REGISTRY if personal_extended else ()), *(PERSONAL_USB_IDS if usb_smart else ()), *(PERSONAL_BACKUP_IDS if mounted_backup_metadata else ()), *_host_page_operations(ADAPTIVE_PAGE_IDS if adaptive_backup_pages else PAGE_IDS, backup_task_details)) if host_domains else (*REGISTRY, *PAGE_IDS)
    return _run(base, operations, resolver, timeout=timeout, whole_timeout=whole_timeout,
                per_command_bytes=per_command_bytes, total_bytes=total_bytes, reserve=reserve,
                execution_mode="LOCAL_HOST", segment_bytes=segment_bytes, page_window=window, host_argv_contract=True)


def _file_stamp(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid,
            st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _file_snapshot(fd):
    return {name: _file_stamp(os.stat(name, dir_fd=fd, follow_symlinks=False))
            for name in os.listdir(fd)}


def _check_path_binding(path, fd):
    fresh = _private_dir(path)
    try:
        if not _same_inode(os.fstat(fresh), os.fstat(fd)):
            raise LocalAuditError("Private directory path changed")
    finally:
        os.close(fresh)


def _check_derived_deadline():
    # Cooperative boundary only: no claim to preempt a blocked syscall.
    deadline = _DERIVED_DEADLINE.get()
    if deadline != math.inf and time.monotonic() >= deadline:
        raise LocalAuditError("Derived report deadline exhausted; sealed raw retained")


def _finish_snapshot(path, fd, snapshot):
    _check_dir(fd, private=True)
    if _file_snapshot(fd) != snapshot:
        raise LocalAuditError("Evidence set changed during verification")
    _check_path_binding(path, fd)


@contextmanager
def _raw_inputs(*runs, allow_active=False):
    """Keep private input directory identities and read-set stamps until publication.

    This detects cooperative/concurrent drift, not hostile privileged mutation
    after the final check. Sealed and explicitly partial historic raw are readable.
    """
    _check_derived_deadline()
    with ExitStack() as stack:
        held = []
        for path in map(Path, runs):
            _check_derived_deadline()
            fd = _private_dir(path)
            stack.callback(os.close, fd)
            if not allow_active and _session_owns(path, fd):
                raise LocalAuditError("Session teardown not yet confirmed")
            held.append((path, fd, _file_snapshot(fd)))
        def check():
            _check_derived_deadline()
            for path, fd, snapshot in held:
                _finish_snapshot(path, fd, snapshot)
                _check_derived_deadline()
        check()
        yield check


def _session_closure_document(fd):
    # A local consistency receipt, not a signature or proof against hostile root.
    return {"schema": "pve-deepaudit-local-session-closure-v1",
            "state": "OWNED_BOUNDARY_CLOSED",
            "manifest_sha256": _read_blob(fd, "manifest.json", META_CAP)["sha256"],
            "summary_sha256": _read_blob(fd, "summary.json", META_CAP)["sha256"]}


def _seal_session_run(path, identity):
    fd = _private_dir(path)
    try:
        if _directory_identity(fd) != identity or not _session_owns(path, fd):
            raise LocalAuditError("Session run binding changed")
        snapshot = _file_snapshot(fd)
        verdict = verify_local(path)
        if not verdict["integrity_verified"] or verdict.get("session_cleanup") != "PENDING_ACTIVE_CONTEXT":
            raise LocalAuditError("Unsealed session run cannot certify teardown")
        closure = _session_closure_document(fd)
        _finish_snapshot(path, fd, snapshot)
        _publish(fd, _SESSION_CLOSURE, closure)
        _check_path_binding(path, fd)
    finally:
        os.close(fd)


def _read_blob(folder, name, cap, *, metadata=False):
    _check_derived_deadline()
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=folder)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or
                before.st_uid != os.geteuid() or stat.S_IMODE(before.st_mode) != 0o600 or before.st_size > cap):
            raise LocalAuditError("Unsafe or oversized evidence file")
        h, size, parts = hashlib.sha256(), 0, []
        while True:
            _check_derived_deadline()
            data = os.read(fd, CHUNK)
            if not data:
                break
            size += len(data)
            if size > cap:
                raise LocalAuditError("Evidence grew beyond cap")
            h.update(data)
            if metadata:
                parts.append(data)
        after = os.fstat(fd)
        named = os.stat(name, dir_fd=folder, follow_symlinks=False)
        if _file_stamp(named) != _file_stamp(after):
            raise LocalAuditError("Evidence path changed during read")
        if size != before.st_size or _file_stamp(before) != _file_stamp(after):
            raise LocalAuditError("Evidence changed during read")
        _check_derived_deadline()
        return b"".join(parts) if metadata else {"bytes": size, "sha256": h.hexdigest()}
    finally:
        os.close(fd)


def _unique_pairs(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise LocalAuditError("Duplicate metadata key")
        result[k] = v
    return result


def _invalid_constant(value):
    raise LocalAuditError("Nonfinite metadata")


def _finite_float(value):
    # JSON permits large exponents; the bounded local numeric representation
    # must not silently turn them into infinity and later fail serialization.
    number = float(value)
    if not math.isfinite(number):
        raise LocalAuditError("JSON number exceeds finite analysis range")
    return number


def _metadata_pending(folder, name):
    for suffix in (".pending", _CHECKPOINT_SUFFIX):
        try:
            os.stat(name + suffix, dir_fd=folder, follow_symlinks=False)
        except FileNotFoundError:
            continue
        return True
    return False


def _meta(folder, name):
    if _metadata_pending(folder, name):
        raise FileNotFoundError("Uncommitted metadata")
    doc = json.loads(_read_blob(folder, name, META_CAP, metadata=True).decode("utf-8", errors="strict"),
                     object_pairs_hook=_unique_pairs, parse_constant=_invalid_constant, parse_float=_finite_float)
    if _metadata_pending(folder, name):
        raise FileNotFoundError("Uncommitted metadata")
    return doc


def _segment_chunks(fd, prefix, info, size, cap, expected):
    parts = info.get("parts") if type(info) is dict else None
    if type(parts) is not list or len(parts) > 256 or type(info.get("bytes")) is not int or not 0 <= info["bytes"] <= cap:
        raise LocalAuditError("Invalid segment manifest")
    digest, offset = hashlib.sha256(), 0
    for i, part in enumerate(parts):
        if (type(part) is not dict or set(part) != {"index", "offset", "bytes", "sha256"} or
                type(part["index"]) is not int or part["index"] != i or
                type(part["offset"]) is not int or part["offset"] != offset or
                type(part["bytes"]) is not int or not 0 < part["bytes"] <= size or
                (i < len(parts) - 1 and part["bytes"] != size) or not _is_sha(part["sha256"]) or
                offset + part["bytes"] > cap):
            raise LocalAuditError("Invalid segment sequence")
        name = _part_name(prefix, i)
        data = _read_blob(fd, name, size, metadata=True)
        if len(data) != part["bytes"] or hashlib.sha256(data).hexdigest() != part["sha256"]:
            raise LocalAuditError("Segment hash or size mismatch")
        digest.update(data)
        offset += len(data)
        expected.add(name)
        yield data
    if offset != info["bytes"] or digest.hexdigest() != info.get("sha256"):
        raise LocalAuditError("Logical stream hash or size mismatch")


def _read_segments(fd, prefix, info, size, cap, expected, *, materialize=False):
    chunks = _segment_chunks(fd, prefix, info, size, cap, expected)
    if materialize:
        return b"".join(chunks)
    for _ in chunks:
        pass
    return {"bytes": info["bytes"], "sha256": info["sha256"]}


def _partial_segments(fd, prefix, size, cap, files, expected):
    names = sorted(n for n in files if n.startswith(prefix + ".part-"))
    if len(names) > 256:
        raise LocalAuditError("Too many unsealed segments")
    total = 0
    for i, name in enumerate(names):
        if name != _part_name(prefix, i):
            raise LocalAuditError("Unsealed segment sequence gap")
        amount = _read_blob(fd, name, size)["bytes"]
        if i < len(names) - 1 and amount != size:
            raise LocalAuditError("Short interior segment")
        total += amount
        if total > cap:
            raise LocalAuditError("Unsealed segment cap")
        expected.add(name)
    return total


def verify_local(path):
    """Verify local sealed files; incomplete/unsealed data is never called valid."""
    fd = _private_dir(path)
    try:
        snapshot = _file_snapshot(fd)
        actual_files = set(snapshot)
        guards = {name for name in actual_files if name.endswith(_CHECKPOINT_SUFFIX)}
        guarded = ({name[:-len(_CHECKPOINT_SUFFIX)] for name in guards} |
                   {name[:-8] for name in actual_files - guards if name.endswith(".pending")})
        for name in guards:
            if _read_blob(fd, name, 0)["bytes"] != 0:
                raise LocalAuditError("Invalid publication guard")
        # A final filename with an outstanding checkpoint is not committed.
        files = actual_files - guards - guarded
        if "manifest.json" not in files:
            # Crash before manifest publication: no operation may have started.
            # A pending record is never promoted or trusted as a plan.
            name = Path(path).name
            if (len(name) != 36 or not name.startswith("run-") or
                    any(c not in "0123456789abcdef" for c in name[4:]) or
                    actual_files - {"manifest.json", "manifest.json.pending", "manifest.json" + _CHECKPOINT_SUFFIX}):
                raise LocalAuditError("Missing manifest with unexpected layout")
            for filename in actual_files - guards:
                _read_blob(fd, filename, META_CAP)
            _finish_snapshot(path, fd, snapshot)
            return {"schema": SCHEMA, "integrity_verified": False, "complete": False,
                    "raw_bytes_sealed": 0, "raw_bytes_unsealed": 0,
                    "discarded_bytes_observed": 0, "stop_reason": "MANIFEST_UNCOMMITTED",
                    "execution_mode": None, "source_observed_sha256": None,
                    "source_matches_current": False, "outcomes": [], "sealed_evidence": {},
                    "unsealed": True, "scope": "local-raw-foundation-only"}
        plan = _meta(fd, "manifest.json")
        guest = type(plan) is dict and plan.get("schema") == SCHEMA_GUEST
        v2 = type(plan) is dict and plan.get("schema") in (SCHEMA_V2, SCHEMA_GUEST)
        if (type(plan) is not dict or set(plan) != ({"schema", "operations", "per_command_bytes",
                "total_bytes", "started_unix_ns", "timeout", "whole_timeout", "reserve",
                "execution_mode", "registry_sha256", "source_observed_sha256"} |
                ({"segment_bytes", "page_window"} if v2 else set()) |
                ({"guest_plan"} if guest else set()) |
                ({"host_argv_contract"} if "host_argv_contract" in plan else set()) |
                ({"session_cleanup_required"} if "session_cleanup_required" in plan else set()) |
                ({"containment", "cpu_start_usec"} if "containment" in plan else set())) or
                type(plan.get("schema")) is not str or plan["schema"] not in {SCHEMA, SCHEMA_V2, SCHEMA_GUEST} or
                type(plan.get("started_unix_ns")) is not int or plan["started_unix_ns"] <= 0 or
                type(plan.get("execution_mode")) is not str or plan["execution_mode"] not in {"SYNTHETIC_FIXTURE", "LOCAL_HOST"} or
                plan.get("registry_sha256") != _registry_digest(v2, guest, bool(guest and
                    type(plan.get("guest_plan")) is dict and plan["guest_plan"].get("partition_profile")),
                    host_domains=_host_domain_plan(plan.get("operations")),
                    host_extra=_host_extra_plan(plan.get("operations")), guest_metadata=bool(guest and
                    type(plan.get("guest_plan")) is dict and plan["guest_plan"].get("metadata_profile")),
                    host_inventory=_host_inventory_plan(plan.get("operations")),
                    host_control=_host_control_plan(plan.get("operations")), guest_fair=bool(guest and
                    type(plan.get("guest_plan")) is dict and plan["guest_plan"].get("schedule")),
                    guest_dynamic=guest and _dynamic_schedule(plan.get("guest_plan")),
                    host_identity=_host_identity_plan(plan.get("operations")), host_runtime=_host_runtime_plan(plan.get("operations")), qga_metadata=bool(guest and
                    type(plan.get("guest_plan")) is dict and plan["guest_plan"].get("qga_metadata_profile")),
                    guest_runtime=bool(guest and type(plan.get("guest_plan")) is dict and plan["guest_plan"].get("runtime_profile")),
                    adaptive_pages=_backup_page_ids(plan.get("operations")) == ADAPTIVE_PAGE_IDS,
                    task_details=_task_detail_plan(plan.get("operations")), host_artifacts=_host_artifact_plan(plan.get("operations")),
                    host_personal=_host_personal_plan(plan.get("operations")), personal_backup=_personal_backup_plan(plan.get("operations")),
                    personal_extended=_personal_extended_plan(plan.get("operations")), personal_usb=_personal_usb_plan(plan.get("operations")),
                    guest_appliance=bool(guest and type(plan.get("guest_plan")) is dict and plan["guest_plan"].get("appliance_profile"))) or not _is_sha(plan.get("source_observed_sha256"))):
            raise LocalAuditError("Unknown manifest")
        host_contract = "host_argv_contract" in plan
        if ((host_contract and (guest or plan["execution_mode"] != "LOCAL_HOST" or plan["host_argv_contract"] != "fixed-canonical-v1")) or
                (_host_domain_plan(plan.get("operations")) and plan["execution_mode"] == "LOCAL_HOST" and not host_contract)):
            raise LocalAuditError("Unknown host argv contract")
        closure_required = "session_cleanup_required" in plan
        if closure_required and (plan["session_cleanup_required"] is not True or plan["execution_mode"] != "LOCAL_HOST"):
            raise LocalAuditError("Invalid session cleanup requirement")
        contained = "containment" in plan
        if contained and (plan["containment"] != CONTAINMENT or
                          type(plan["containment"]["cpu_budget_usec"]) is not int or
                          plan["containment"]["guest_execution_contained"] is not False or
                          plan["execution_mode"] != "LOCAL_HOST" or
                          type(plan["cpu_start_usec"]) is not int or plan["cpu_start_usec"] < 0):
            raise LocalAuditError("Unknown containment contract")
        if guest and type(plan.get("guest_plan")) is not dict:
            raise LocalAuditError("Missing guest plan")
        ops = _validate_plan(plan.get("operations"), v2=v2, guest_plan=plan.get("guest_plan"))
        pending_targets = {"summary.json", *[op + suffix for op in ops for suffix in (".start.json", ".result.json")]}
        if closure_required:
            pending_targets.add(_SESSION_CLOSURE)
        if not guarded <= pending_targets:
            raise LocalAuditError("Unexpected publication guard")
        per, total = plan.get("per_command_bytes"), plan.get("total_bytes")
        _limits(plan["timeout"], plan["whole_timeout"], per, total, plan["reserve"], v2=v2)
        if guest:
            _guest_schedule_binding(plan["guest_plan"], plan["timeout"], plan["whole_timeout"], total)
        if v2:
            _segment_policy(plan["segment_bytes"], per)
            _page_window(plan["page_window"], ops)
        expected = {"manifest.json"}
        rows, sealed, raw_bytes, discarded, unsealed_bytes = [], [], 0, 0, 0
        sealed_evidence, allocations = {}, {}
        unsealed = False
        gap = False
        prior_remaining_ns = plan["whole_timeout"] * 10**9
        windows = _guest_allocation_boundaries(plan.get("guest_plan"), ops)
        for index, op in enumerate(ops):
            _check_derived_deadline()
            window = _allocation_window(ops, index, windows)
            start, result = op + ".start.json", op + ".result.json"
            streams = {s: op + "." + s + ".bin" for s in ("stdout", "stderr")}
            if start not in files:
                gap = True
                rows.append([op, "NOT_ATTEMPTED"])
                continue
            if (_page_early_stop_allowed(ops, op) and
                    _adaptive_page_end(fd, sealed, plan["page_window"], plan["segment_bytes"])):
                raise LocalAuditError("Started page after qualified window end")
            # The owned cgroup counter is monotonic. An exhausted manifest
            # observation cannot precede any valid operation start.
            if contained and plan["cpu_start_usec"] >= CPU_BUDGET_USEC:
                raise LocalAuditError("Started operation after CPU budget exhaustion")
            start_doc = _meta(fd, start)
            if (gap or type(start_doc) is not dict or set(start_doc) != ({"operation", "started_unix_ns"} |
                    ({"allocated_bytes", "available_bytes_observed", "allocated_ns", "remaining_ns_observed"} if v2 else set())) or
                    start_doc.get("operation") != op or type(start_doc.get("started_unix_ns")) is not int or
                    start_doc["started_unix_ns"] <= 0):
                raise LocalAuditError("Invalid operation sequence")
            expected.add(start)
            cap = min(per, total - raw_bytes)
            if cap <= 0:
                raise LocalAuditError("Started operation after raw budget exhaustion")
            if v2:
                available = start_doc["available_bytes_observed"]
                cap = start_doc["allocated_bytes"]
                allotted_ns, remaining_ns = start_doc["allocated_ns"], start_doc["remaining_ns_observed"]
                if (type(available) is not int or available < 0 or type(cap) is not int or cap <= 0 or
                        cap != _operation_allocation(window, 0, per, total - raw_bytes, available, guest) or
                        type(remaining_ns) is not int or not 0 < remaining_ns <= prior_remaining_ns or
                        type(allotted_ns) is not int or not 0 < allotted_ns == min(
                            plan["timeout"] * 10**9, _weighted_share(window, 0, remaining_ns, guest))):
                    raise LocalAuditError("Invalid dynamic allocation")
                prior_remaining_ns = remaining_ns
                allocations[op] = {k: start_doc[k] for k in ("allocated_bytes", "available_bytes_observed", "allocated_ns", "remaining_ns_observed")}
            if result not in files:
                gap = unsealed = True
                partial_bytes = 0
                for key, filename in streams.items():
                    if v2:
                        partial_bytes += _partial_segments(fd, op + "." + key, plan["segment_bytes"], cap, files, expected)
                    elif filename in files:
                        partial_bytes += _read_blob(fd, filename, per)["bytes"]
                        expected.add(filename)
                if partial_bytes > cap or raw_bytes + partial_bytes > total:
                    raise LocalAuditError("Unsealed evidence exceeds cap")
                unsealed_bytes = partial_bytes
                rows.append([op, "INTERRUPTED_UNSEALED"])
                continue
            doc = _meta(fd, result)
            if type(doc) is not dict:
                raise LocalAuditError("Invalid result metadata")
            state, uncertain, rc, saved = (doc.get(k) for k in ("state", "execution_uncertain", "returncode", "streams"))
            if (set(doc) != {"operation", "state", "execution_uncertain", "returncode", "streams",
                             "argv_sha256", "elapsed_ns", "ended_unix_ns"} or
                    type(doc.get("elapsed_ns")) is not int or doc["elapsed_ns"] < 0 or
                    type(doc.get("ended_unix_ns")) is not int or doc["ended_unix_ns"] <= 0 or
                    (doc.get("argv_sha256") is not None and not _is_sha(doc["argv_sha256"])) or
                    doc.get("operation") != op or type(state) is not str or state not in STATES or type(uncertain) is not bool or
                    (rc is not None and type(rc) is not int) or
                    (state in {"TOOL_MISSING", "ACCESS_UNAVAILABLE", "LAUNCH_UNCERTAIN", "DEADLINE_NOT_STARTED"} and rc is not None) or
                    type(saved) is not dict or set(saved) not in (set(), set(streams)) or
                    (not saved and state not in {"TOOL_MISSING", "ACCESS_UNAVAILABLE", "DEADLINE_NOT_STARTED"}) or
                    uncertain != (state in UNCERTAIN) or (state == "RESOURCE_LIMIT" and not contained) or
                    (saved and doc["argv_sha256"] is None) or (not saved and doc["argv_sha256"] is not None) or
                    (state == "SUCCESS" and (type(rc) is not int or rc != 0)) or
                    (state == "COMMAND_FAILED" and (type(rc) is not int or rc <= 0)) or
                    (state in {"OUTPUT_TRUNCATED", "STORAGE_LIMIT"} and (type(rc) is not int or rc < 0)) or
                    (state == "SIGNALLED" and (type(rc) is not int or rc >= 0)) or
                    (state == "PROCESS_GROUP_UNCERTAIN" and (type(rc) is not int or rc < 0))):
                raise LocalAuditError("Invalid result metadata")
            if v2:
                # Elapsed time is measured inside the interval between the
                # two remaining-budget samples. Allow 1us for historical
                # float-monotonic to integer-nanosecond rounding only.
                prior_remaining_ns = max(0, prior_remaining_ns - max(0, doc["elapsed_ns"] - 1000))
            if op in TASK_DETAIL_IDS and doc["argv_sha256"] is not None:
                try:
                    argv = _task_detail_argv(fd, op, plan["page_window"], plan["segment_bytes"])
                except PermissionError as exc:
                    raise LocalAuditError("Task detail execution without qualified source") from exc
                if host_contract and doc["argv_sha256"] != _argv_digest((*RESOURCE_WRAPPER, *argv)):
                    raise LocalAuditError("Task detail argv contradicts sealed index or guard")
            elif op in (*PERSONAL_HEALTH_IDS, *PERSONAL_USB_IDS) and doc["argv_sha256"] is not None:
                try:
                    vectors = _personal_health_vectors(fd, op, plan["segment_bytes"])
                except PermissionError as exc:
                    raise LocalAuditError("Health execution without qualified source") from exc
                if host_contract and doc["argv_sha256"] not in {_argv_digest(argv) for argv in vectors}:
                    raise LocalAuditError("Health argv contradicts sealed source")
            elif op in (*BACKUP_ARTIFACT_IDS, *PERSONAL_BACKUP_IDS) and doc["argv_sha256"] is not None:
                try:
                    vectors = _storage_artifact_vectors(fd, op, plan["page_window"], plan["segment_bytes"])
                except PermissionError as exc:
                    raise LocalAuditError("Backup artifact execution without qualified source") from exc
                if host_contract and doc["argv_sha256"] not in {_argv_digest(argv) for argv in vectors}:
                    raise LocalAuditError("Backup artifact argv contradicts sealed source")
            elif host_contract and doc["argv_sha256"] is not None:
                try:
                    vectors = _fixed_host_vectors(op, v2=v2, window=plan.get("page_window"))
                except PermissionError as exc:
                    raise LocalAuditError("Unavailable host route contradicts execution") from exc
                if doc["argv_sha256"] not in {_argv_digest(argv) for argv in vectors}:
                    raise LocalAuditError("Host argv digest contradicts fixed command")
            if guest and _dynamic_route_reason(fd, plan["guest_plan"], op) not in (None, "READMITTED") and (
                    state != "ACCESS_UNAVAILABLE" or doc["argv_sha256"] is not None or saved):
                raise LocalAuditError("Execution contradicts dynamic guest budget admission")
            if guest and doc["argv_sha256"] is not None:
                argv = _guest_expected_argv(fd, plan["guest_plan"], op, plan["segment_bytes"])
                if argv is None or (plan["execution_mode"] == "LOCAL_HOST" and
                                    doc["argv_sha256"] != _argv_digest((*RESOURCE_WRAPPER, *argv))):
                    raise LocalAuditError("Guest route or persisted guard contradicts execution")
            expected.add(result)
            subtotal = subdiscarded = 0
            for key, info in saved.items():
                filename = streams[key]
                if v2:
                    actual = _read_segments(fd, op + "." + key, info, plan["segment_bytes"], cap, expected)
                else:
                    actual = _read_blob(fd, filename, cap)
                    expected.add(filename)
                if (type(info) is not dict or set(info) != ({"bytes", "sha256", "discarded_bytes"} |
                        ({"parts"} if v2 else set())) or
                        type(info.get("bytes")) is not int or type(info.get("discarded_bytes")) is not int or
                        info["discarded_bytes"] < 0 or actual != {k: info[k] for k in ("bytes", "sha256")}):
                    raise LocalAuditError("Evidence hash or size mismatch")
                subtotal += actual["bytes"]
                subdiscarded += info["discarded_bytes"]
            if (state in {"OUTPUT_TRUNCATED", "STORAGE_LIMIT"} and subdiscarded == 0 or
                    state in {"SUCCESS", "COMMAND_FAILED", "TOOL_MISSING", "ACCESS_UNAVAILABLE", "LAUNCH_UNCERTAIN",
                              "DEADLINE_NOT_STARTED"}
                    and subdiscarded != 0):
                raise LocalAuditError("Discard count contradicts state")
            # Hash consistency alone does not qualify a reported outcome.
            # The capture opens empty streams before spawn, and freezes both
            # retained prefixes at the first limit. Reconstruct these state
            # constraints from independently verified byte counts.
            if state in {"TOOL_MISSING", "ACCESS_UNAVAILABLE", "LAUNCH_UNCERTAIN",
                         "DEADLINE_NOT_STARTED"} and subtotal:
                raise LocalAuditError("Unstarted operation contradicts retained bytes")
            if (state == "OUTPUT_TRUNCATED" and subtotal != cap or
                    state == "STORAGE_LIMIT" and subtotal >= cap):
                raise LocalAuditError("Retained bytes contradict capture limit")
            if subtotal > cap:
                raise LocalAuditError("Operation cap exceeded")
            raw_bytes += subtotal
            discarded += subdiscarded
            if raw_bytes > total:
                raise LocalAuditError("Run cap exceeded")
            sealed.append([op, state])
            sealed_evidence[op] = saved
            rows.append([op, state])
            gap = uncertain
        complete = False
        cpu_end = None
        stop_reason = "IN_PROGRESS_OR_INTERRUPTED"
        if "summary.json" in files:
            expected.add("summary.json")
            summary = _meta(fd, "summary.json")
            complete = len(sealed) == len(ops) and all(s == "SUCCESS" for _, s in sealed)
            if type(summary) is not dict:
                raise LocalAuditError("Invalid summary")
            stop_reason = summary.get("stop_reason")
            last_uncertain = bool(sealed and sealed[-1][1] in UNCERTAIN)
            if contained:
                cpu_end = summary.get("cpu_end_usec")
                if type(cpu_end) is not int or cpu_end < plan["cpu_start_usec"] or (
                        (stop_reason == "CPU_BUDGET" or (sealed and sealed[-1][1] == "RESOURCE_LIMIT")) and cpu_end < CPU_BUDGET_USEC):
                    raise LocalAuditError("Invalid aggregate CPU observation")
            elif stop_reason == "CPU_BUDGET":
                raise LocalAuditError("CPU budget stop without containment")
            if (type(stop_reason) is not str or stop_reason not in STOP_REASONS or
                    (stop_reason == "PLAN_EXHAUSTED") != (len(sealed) == len(ops) and not last_uncertain) or
                    (stop_reason == "UNCERTAIN_EXECUTION") != last_uncertain or
                    (stop_reason == PAGE_WINDOW_END and (
                        len(sealed) >= len(ops) or not _page_early_stop_allowed(ops, ops[len(sealed)]) or
                        not _adaptive_page_end(fd, sealed, plan["page_window"], plan["segment_bytes"]))) or
                    (contained and plan["cpu_start_usec"] >= CPU_BUDGET_USEC and stop_reason != "CPU_BUDGET") or
                    # The runner checks CPU, then exhausted raw bytes, before
                    # time or storage on the next iteration. A final operation
                    # or an uncertain execution does not reach that check.
                    (len(sealed) < len(ops) and raw_bytes == total and not last_uncertain and
                     stop_reason not in {"TOTAL_RAW_LIMIT", "CPU_BUDGET"}) or
                    (stop_reason == "TOTAL_RAW_LIMIT" and (
                        (len(sealed) >= len(ops) or _operation_allocation(_allocation_window(ops, len(sealed), windows), 0, per, total - raw_bytes,
                         total - raw_bytes, guest) > 0) if v2 else raw_bytes != total)) or
                    type(summary.get("complete")) is not bool or type(summary.get("raw_bytes")) is not int or
                    type(summary.get("discarded_bytes_observed")) is not int or unsealed or
                    summary != {"outcomes": sealed, "raw_bytes": raw_bytes, "complete": complete,
                                "discarded_bytes_observed": discarded, "stop_reason": stop_reason,
                                **({"cpu_end_usec": cpu_end} if contained else {})}):
                raise LocalAuditError("Summary contradicts evidence")
        else:
            unsealed = True
        session_cleanup = None
        if closure_required:
            if _SESSION_CLOSURE in files:
                if "summary.json" not in files or unsealed or _meta(fd, _SESSION_CLOSURE) != _session_closure_document(fd):
                    raise LocalAuditError("Session closure contradicts evidence")
                expected.add(_SESSION_CLOSURE)
                session_cleanup = "CLOSED"
            elif _session_owns(path, fd):
                session_cleanup = "PENDING_ACTIVE_CONTEXT"
            else:
                session_cleanup = "UNCONFIRMED"
                unsealed = True
        extras = actual_files - expected
        if not extras <= ({name + ".pending" for name in pending_targets} | guards | guarded):
            raise LocalAuditError("Unexpected evidence files")
        if extras:
            closure_pending = {_SESSION_CLOSURE, _SESSION_CLOSURE + ".pending", _SESSION_CLOSURE + _CHECKPOINT_SUFFIX}
            if "summary.json" in files and not (closure_required and session_cleanup != "CLOSED" and extras <= closure_pending):
                raise LocalAuditError("Pending files in finalized run")
            for filename in extras - guards:
                _read_blob(fd, filename, META_CAP)
            unsealed = True
        _finish_snapshot(path, fd, snapshot)
        return {"schema": plan["schema"], "integrity_verified": not unsealed,
                "complete": complete and not unsealed, "raw_bytes_sealed": raw_bytes,
                "raw_bytes_unsealed": unsealed_bytes, "discarded_bytes_observed": discarded,
                "stop_reason": stop_reason, "execution_mode": plan["execution_mode"],
                "source_observed_sha256": plan["source_observed_sha256"],
                "source_matches_current": plan["source_observed_sha256"] == _source_digest(),
                "outcomes": rows, "sealed_evidence": sealed_evidence,
                "unsealed": unsealed, "scope": "local-raw-foundation-only",
                **({"session_cleanup": session_cleanup} if closure_required else {}),
                **({"host_argv_contract_verified": True} if host_contract else {}),
                **({"segment_bytes": plan["segment_bytes"], "page_window": plan["page_window"], "allocations": allocations} if v2 else {}),
                **({"guest_plan": plan["guest_plan"]} if guest else {}),
                **({"containment": plan["containment"], "cpu_start_usec": plan["cpu_start_usec"],
                    "cpu_end_usec": cpu_end} if contained else {})}
    finally:
        os.close(fd)


# Initial independent normalization: bounded JSON shape observations, not a
# claim of inventory completeness, uniqueness, health or service absence.
REPORT_SCHEMA = "pve-deepaudit-local-coverage-v1"
PARSE_CAP = 4 * 1024 * 1024
ROW_PARSE_CAP = 1024 * 1024
JSON_ROWS = MappingProxyType({"cpu": "lscpu", "block-devices": "blockdevices",
                              "interfaces": None, "pve-guests": None,
                              "cluster-status": None, "ip-route": None, "ip-links": None})


def _observed_rows(raw, key):
    value = json.loads(raw.decode("utf-8", errors="strict"),
                       object_pairs_hook=_unique_pairs, parse_constant=_invalid_constant, parse_float=_finite_float)
    if key is not None:
        if type(value) is not dict or key not in value:
            raise LocalAuditError("Unexpected JSON envelope")
        value = value[key]
    if type(value) is not list or any(type(row) is not dict for row in value):
        raise LocalAuditError("Unexpected JSON rows")
    return len(value)


class _RowParseLimit(ValueError):
    pass


def _array_count(chunks):
    """Strict incremental top-level object array; no retained row inventory."""
    utf8 = codecs.getincrementaldecoder("utf-8")("strict")
    decoder = json.JSONDecoder(object_pairs_hook=_unique_pairs, parse_constant=_invalid_constant, parse_float=_finite_float)
    buffer, pos, count, state = "", 0, 0, "OPEN"
    for chunk in chain(chunks, (None,)):
        buffer = buffer[pos:] + utf8.decode(chunk if chunk is not None else b"", final=chunk is None)
        pos = 0
        while True:
            while pos < len(buffer) and buffer[pos] in " \t\r\n":
                pos += 1
            if pos == len(buffer):
                break
            char = buffer[pos]
            if state == "OPEN" and char == "[":
                pos += 1
                state = "FIRST"
            elif state in {"FIRST", "COMMA"} and char == "]":
                pos += 1
                state = "DONE"
            elif state == "COMMA" and char == ",":
                pos += 1
                state = "VALUE"
            elif state in {"FIRST", "VALUE"} and char == "{":
                try:
                    row, end = decoder.raw_decode(buffer, pos)
                except json.JSONDecodeError:
                    if len(buffer[pos:].encode("utf-8")) > ROW_PARSE_CAP:
                        raise _RowParseLimit("JSON row exceeds analysis budget") from None
                    break
                if len(buffer[pos:end].encode("utf-8")) > ROW_PARSE_CAP:
                    raise _RowParseLimit("JSON row exceeds analysis budget")
                if type(row) is not dict:
                    raise LocalAuditError("Unexpected array row")
                count += 1
                pos, state = end, "COMMA"
            else:
                raise LocalAuditError("Invalid JSON array framing")
    if state != "DONE" or pos != len(buffer):
        raise LocalAuditError("Incomplete JSON array")
    return count


def _verified_stdout(fd, op, info, verdict):
    if verdict["schema"] in (SCHEMA_V2, SCHEMA_GUEST):
        return _read_segments(fd, op + ".stdout", info, verdict["segment_bytes"], PARSE_CAP, set(), materialize=True)
    data = _read_blob(fd, op + ".stdout.bin", PARSE_CAP, metadata=True)
    if len(data) != info["bytes"] or hashlib.sha256(data).hexdigest() != info["sha256"]:
        raise LocalAuditError("Legacy local stream changed before consumption")
    return data


# Local-only qualification, reviewed against pve-common PVE/UPID.pm at
# 54925b0ac565c164355f154b7f97d9cc031005cc. Legacy task_response is unchanged.
_LOCAL_TASK_UPID = re.compile(
    r"UPID:([A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?):"
    r"([0-9A-Fa-f]{8}):([0-9A-Fa-f]{8,9}):([0-9A-Fa-f]{8}):"
    r"([^:\s/]+):([^:\s/]*):([^:\s/]+):"
)


def _local_task_pairs(pairs):
    # Preserve Legacy task decoding's case-ambiguous key rejection at every
    # nested object, without changing unrelated Local or Legacy consumers.
    result = _unique_pairs(pairs)
    if len({key.casefold() for key in result}) != len(result):
        raise LocalAuditError("Duplicate task metadata key")
    return result


def _local_task_keys(rows, window):
    """Qualified reported task keys, not independently authenticated process IDs."""
    if type(rows) is not list or len(rows) > PAGE_SIZE or window["node"] is None:
        return None
    keys = []
    for row in rows:
        if (type(row) is not dict or type(row.get("upid")) is not str or
                not 0 < len(row["upid"]) <= 1024 or row.get("node") != window["node"] or
                row.get("type") != "vzdump" or type(row.get("starttime")) is not int or
                not window["since"] <= row["starttime"] <= window["until"]):
            return None
        upid = row["upid"]
        if any(ord(c) < 32 or 127 <= ord(c) <= 159 or 0xD800 <= ord(c) <= 0xDFFF for c in upid):
            return None
        match = _LOCAL_TASK_UPID.fullmatch(upid)
        if match is None:
            return None
        node, pid, pstart, start, kind, target, principal = match.groups()
        stamp = int(start, 16)
        if node != row["node"] or kind != row["type"] or stamp != row["starttime"]:
            return None
        # Optional PVE process metadata must agree with the embedded UPID.
        # Agreement is a reported consistency check, not process authentication.
        for field, encoded in (("pid", pid), ("pstart", pstart)):
            if field in row and (type(row[field]) is not int or row[field] != int(encoded, 16)):
                return None
        # Preserve the previous technical decoder's optional status/time checks.
        end = row.get("endtime")
        if end is not None:
            if type(end) is str and re.fullmatch(r"[0-9]{1,10}", end):
                end = int(end)
            if type(end) is not int or not stamp <= end <= 4102444800:
                return None
        for field in ("status", "exitstatus"):
            if field in row and (type(row[field]) is not str or not row[field].strip() or len(row[field]) > 1024):
                return None
        if row.get("status", "").upper() == "RUNNING" and end is not None:
            return None
        # Numeric hex aliases do not denote additional observed tasks.
        keys.append((node, int(pid, 16), int(pstart, 16), stamp, kind, target, principal))
    return keys


def _adaptive_window_end(pages, window):
    """Only a qualified consecutive prefix ending short then empty may stop.

    Offset reads remain non-atomic. This proves no more than an observed
    terminal empty page in the requested window, never a complete snapshot.
    """
    seen, counts, previous = set(), [], None
    for index, (op, raw) in enumerate(pages):
        if index >= len(ADAPTIVE_PAGE_IDS) or op != ADAPTIVE_PAGE_IDS[index] or type(raw) is not bytes:
            return False
        try:
            rows = json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=_local_task_pairs,
                              parse_constant=_invalid_constant, parse_float=_finite_float)
            keys = _local_task_keys(rows, window)
        except (ValueError, UnicodeError, RecursionError):
            return False
        if keys is None or (counts and counts[-1] < PAGE_SIZE and rows):
            return False
        for row, key in zip(rows, keys):
            if key in seen or (previous is not None and row["starttime"] > previous):
                return False
            seen.add(key)
            previous = row["starttime"]
        counts.append(len(keys))
    return len(counts) >= 2 and counts[-2] < PAGE_SIZE and counts[-1] == 0


def _adaptive_page_end(fd, completed, window, size):
    # Only the prior sealed prefix can authorize early termination. The same
    # predicate is used by the offline verifier, without clock or host calls.
    def observations():
        for op, state in completed:
            if op not in ADAPTIVE_PAGE_IDS:
                continue
            captured, raw = _guest_saved(fd, op, size) if state == "SUCCESS" else (state, None)
            yield op, raw if captured == "SUCCESS" else None
    return _adaptive_window_end(observations(), window)


def _assess_pages(pages, window, page_ids=PAGE_IDS, stop_reason=None):
    # Offset pagination is not a snapshot. Do not infer completeness from a
    # short page alone; inspect all planned pages and detect visible drift.
    terminal = stop_reason == PAGE_WINDOW_END and _adaptive_window_end(pages.items(), window)
    seen, counts, short = set(), [], False
    status = "WINDOW_END_OBSERVED_NOT_SNAPSHOT" if window["node"] is not None else "PARTIAL"
    for op in page_ids:
        if op not in pages:
            if not terminal:
                status = "PARTIAL"
            counts.append(None)
            continue
        try:
            rows = json.loads(pages[op].decode("utf-8", errors="strict"), object_pairs_hook=_local_task_pairs, parse_constant=_invalid_constant, parse_float=_finite_float)
            keys = _local_task_keys(rows, window)
            if keys is None:
                raise LocalAuditError("Invalid task page")
        except (ValueError, UnicodeError, RecursionError):
            status = "PARTIAL"
            counts.append(None)
            continue
        counts.append(len(keys))
        for key in keys:
            if key in seen or short:
                status = "PARTIAL"
            seen.add(key)
        short = short or len(keys) < PAGE_SIZE
    if not short and status != "PARTIAL":
        status = "PAGE_LIMIT_REACHED"
    return {"status": status, "page_counts_observed": counts, "snapshot_complete": False}


def analyze_local(path):
    """Offline initial coverage report; never executes commands or mutates raw.

    Individually sealed observations can be analyzed even after a missing
    summary; the run-level integrity/completeness verdict remains unchanged.
    Raw bytes are not included in this report. Evidence hashes are private.
    """
    # Internal collection may analyze its own active run; never certify teardown here.
    with _raw_inputs(path, allow_active=True) as check:
        report = _analyze_local(path)
        check()
        return report


def _local_memory(text):
    """Fixed C-locale free -b shape; no inferred health or reconstructed values."""
    lines = [line.split() for line in text.splitlines() if line.strip()]
    labels = ("total", "used", "free", "shared", "buff/cache", "available")
    if (len(lines) != 3 or tuple(lines[0]) != labels or len(lines[1]) != 7 or
            len(lines[2]) != 4 or lines[1][0] != "Mem:" or lines[2][0] != "Swap:"):
        return None
    cells = lines[1][1:] + lines[2][1:]
    if any(not re.fullmatch(r"[0-9]{1,20}", cell) or int(cell) >= 2**64 for cell in cells):
        return None
    mem = dict(zip(labels, map(int, lines[1][1:])))
    swap = dict(zip(labels[:3], map(int, lines[2][1:])))
    if (mem["total"] == 0 or any(value > mem["total"] for value in mem.values()) or
            swap["used"] + swap["free"] != swap["total"]):
        return None
    return {"memory_bytes": mem, "swap_bytes": swap, "evidence_id": "host-memory",
            "scope": "single-observed-free-snapshot-not-memory-health"}


def _local_network_counters(records):
    """Qualify the complete bounded netdev input before using the shared parser."""
    from .system_counters import counter_snapshot
    rec = records.get("host-netdev")
    if not rec or rec.get("status") != "ok" or rec.get("truncated"):
        return None
    lines = rec["_stdout"].splitlines()
    if (not 3 <= len(lines) <= 514 or lines[0].replace(" ", "") != "Inter-|Receive|Transmit" or
            tuple(lines[1].replace("|", " ").split()) != (
                "face", "bytes", "packets", "errs", "drop", "fifo", "frame", "compressed", "multicast",
                "bytes", "packets", "errs", "drop", "fifo", "colls", "carrier", "compressed")):
        return None
    seen = set()
    for line in lines[2:]:
        name, sep, data = line.partition(":")
        name, cells = name.strip(), data.split()
        if (not sep or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}", name) or
                name in seen or len(cells) != 16 or any(not re.fullmatch(r"[0-9]{1,20}", cell) or
                    int(cell) >= 2**64 for cell in cells)):
            return None
        seen.add(name)
    rows = counter_snapshot(records, [])["interfaces"]
    if set(rows) != seen:
        return None
    return {"interfaces_observed": len(rows),
            **{key + "_sum": sum(row[key] for row in rows.values())
               for key in ("rx_bytes", "rx_errors", "tx_bytes", "tx_errors")},
            "evidence_id": "host-netdev", "rate_verified": False,
            "scope": "sum-of-observed-interface-counters-may-double-count-traffic"}


def _local_mdraid_qualify(raid, text):
    """Do not turn contradictory or overwritten member counts into a healthy result."""
    from .mdraid_state import HEADER
    sections, counts = {}, {}
    current = None
    for line in text.splitlines():
        header = HEADER.match(line)
        if header:
            current = "/dev/" + header.group(1)
            sections[current] = sections.get(current, 0) + 1
        elif not line.startswith((" ", "\t")):
            current = None
        elif current is not None and re.search(r"\[\d+/\d+\]", line):
            counts[current] = counts.get(current, 0) + 1
    for row in raid["arrays"]:
        required, sync, bitmap = (row[key] for key in ("required", "in_sync", "member_bitmap"))
        redundant = row["state"] == "active" and row["level"] in ("raid1", "raid4", "raid5", "raid6", "raid10")
        if (all(value is None for value in (required, sync, bitmap)) and not redundant and
                sections.get(row["device"]) == 1 and not counts.get(row["device"])):
            continue
        if (sections.get(row["device"]) != 1 or counts.get(row["device"]) != 1 or
                type(required) is not int or type(sync) is not int or type(bitmap) is not str or
                not 0 < required <= 128 or not 0 <= sync <= required or len(bitmap) != required or
                bitmap.count("U") != sync or row["degraded"] != required - sync):
            for key in ("required", "in_sync", "member_bitmap", "degraded"):
                row[key] = None
            raid["status"] = "partial"
    return raid


def _local_bridge_membership(data):
    """Bounded sealed Local membership, independent of Legacy export limits."""
    if type(data) is not list or len(data) > 512:
        return None
    mapped, entries = {}, 0
    for row in data:
        if type(row) is not dict:
            return None
        name, vlans = row.get("ifname"), row.get("vlans")
        if (type(name) is not str or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,63}", name)
                or type(vlans) is not list or len(vlans) > 4094):
            return None
        entries += len(vlans)
        if entries > 131072:
            return None
        bucket = mapped.setdefault(name, set())
        for item in vlans:
            if type(item) is not dict:
                return None
            low, high = item.get("vlan"), item.get("vlanEnd", item.get("vlan"))
            if type(low) is not int or type(high) is not int or not 1 <= low <= high <= 4094:
                return None
            bucket.add((low, high))
        if len(bucket) > 4094:
            return None
    return {name: sorted(ranges) for name, ranges in mapped.items()}


def _host_extra_detail(records, coverage):
    from .health import runtime_checks
    memory = _local_memory(records["host-memory"]["_stdout"]) if "host-memory" in records else None
    counters = _local_network_counters(records)
    bridge = None
    if "bridge-vlan-runtime" in records:
        # The caller has already strictly decoded and size-qualified the
        # sealed JSON. Never serialize the expanded membership into the report.
        try:
            text = records["bridge-vlan-runtime"]["_stdout"]
            data = (json.loads(text, object_pairs_hook=_unique_pairs,
                               parse_constant=_invalid_constant, parse_float=_finite_float)
                    if type(text) is str and len(text) <= PARSE_CAP else None)
        except (ValueError, RecursionError):
            data = None
        membership = _local_bridge_membership(data)
        if membership is not None:
            bridge = {"interface_count": len(membership),
                      "vlan_ranges_observed": sum(len(ranges) for ranges in membership.values()),
                      "packet_reachability_verified": False, "evidence_id": "bridge-vlan-runtime"}
    for op, observation in (("host-memory", memory), ("host-netdev", counters), ("bridge-vlan-runtime", bridge)):
        if op in records:
            coverage[op] = "VALIDATED_INPUT" if observation is not None else "PARSE_FAILED"
    log = records.get("kernel-warnings")
    if log is not None:
        coverage["kernel-warnings"] = "TEXT_OBSERVED"
    return {"memory": memory, "network_counters": counters, "bridge_vlans": bridge,
            "kernel_warning_window": {"evidence_id": "kernel-warnings", "maximum_entries_requested": 200,
                                      "complete_history_verified": False} if log is not None else None}, runtime_checks(
                                          {"kernel-warnings": log} if log is not None else {})


def _host_domain_detail(fd, verdict):
    from .pressure import pressure_metrics, pressure_checks
    from .mdraid_state import mdraid_metrics, mdraid_checks
    from .pve_status import cluster_status, cluster_checks
    from .privacy_projection import project_network_metadata
    records, coverage = {}, {}
    states = dict(verdict["outcomes"])
    extra_profile = _host_extra_plan(list(states))
    for op in (*HOST_DOMAIN_REGISTRY, *(HOST_EXTRA_REGISTRY if extra_profile else ())):
        state = states.get(op, "NOT_ATTEMPTED")
        coverage[op] = state
        if state != "SUCCESS":
            continue
        info = verdict["sealed_evidence"][op]["stdout"]
        # A bridge may report every VLAN individually. Only this typed JSON
        # source uses the existing Local parse budget, not the other domains.
        if info["bytes"] > (PARSE_CAP if op == "bridge-vlan-runtime" else 65536):
            coverage[op] = "DEFERRED_SIZE_LIMIT"
            continue
        raw = _verified_stdout(fd, op, info, verdict)
        try:
            value = raw.decode("utf-8", errors="strict")
            if op in ("cluster-status", "ip-route", "ip-links", "bridge-vlan-runtime"):
                obj = json.loads(value, object_pairs_hook=_unique_pairs,
                                 parse_constant=_invalid_constant, parse_float=_finite_float)
                if type(obj) is not list or any(type(row) is not dict for row in obj):
                    raise ValueError("Unexpected domain rows")
                if op == "cluster-status" and any(row.get("type") == "cluster" and
                        type(row.get("quorate")) not in (bool, int, str) for row in obj):
                    raise ValueError("Unexpected quorum type")
            if op.startswith("pressure-"):
                kinds = set()
                for line in value.splitlines():
                    words = line.split()
                    if not words:
                        continue
                    keys = [word.split("=", 1)[0] for word in words[1:]]
                    if words[0] in kinds or len(keys) != len(set(keys)):
                        raise ValueError("Duplicate pressure fields")
                    kinds.add(words[0])
        except (ValueError, UnicodeError, RecursionError):
            coverage[op] = "PARSE_FAILED"
            continue
        records[op] = {"id": op, "status": "ok", "truncated": False, "_stdout": value}
        coverage[op] = "VALIDATED_INPUT"
    pressure = pressure_metrics(records)
    for entry in pressure:
        op = "pressure-" + entry["resource"]
        if op in verdict["sealed_evidence"]:
            entry["evidence_id"] = op
        if op in records and entry["status"] != "observed":
            coverage[op] = "PARTIAL" if entry["status"] == "partial" else "PARSE_FAILED"
    cluster = cluster_status(records)
    if "cluster-status" in records and cluster["status"] == "unknown":
        coverage["cluster-status"] = "PARSE_FAILED"
    try:
        raid = _local_mdraid_qualify(mdraid_metrics(records), records.get("mdstat", {}).get("_stdout", ""))
        if raid["status"] == "partial":
            coverage["mdstat"] = "PARTIAL"
        elif "mdstat" in records and raid["status"] == "unknown":
            coverage["mdstat"] = "PARSE_FAILED"
        if len(raid["arrays"]) > 32 or len(_metadata_bytes(raid)) > 12000:
            raise ValueError("RAID detail exceeds bounded report")
        raid_findings = mdraid_checks(raid)
    except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
        raid = {"status": "unknown", "arrays": [], "evidence_id": "mdstat", "source": "kernel:/proc/mdstat"}
        raid_findings = []
        coverage["mdstat"] = "DEFERRED_OR_PARSE_FAILED"
    network = {}
    for op in ("ip-route", "ip-links"):
        projected = project_network_metadata(records[op]["_stdout"], op) if op in records else None
        network[op] = json.loads(projected) if projected is not None else None
        if op in records and projected is None:
            coverage[op] = "PARSE_FAILED"
    extra, runtime_findings = _host_extra_detail(records, coverage) if extra_profile else (None, [])
    return {"scope": "bounded-host-domain-observations-not-full-health",
            "source_states": coverage, "pressure": pressure, "cluster": cluster, "mdraid": raid,
            "network_structural": network, "findings": pressure_checks(pressure) + cluster_checks(cluster) + raid_findings + runtime_findings,
            **({"extended_observations": extra} if extra_profile else {}),
            "full_inventory_verified": False}


def _process_executable_observation(text):
    """Bounded lexical ps observation. No PID, path, args or env in projection."""
    roots = (("/usr/local/", "LOCAL"), ("/usr/", "SYSTEM"), ("/bin/", "SYSTEM"),
             ("/sbin/", "SYSTEM"), ("/opt/", "OPT"), ("/home/", "USER"),
             ("/root/", "USER"), ("/srv/", "SERVICE"), ("/var/lib/", "STATE"),
             ("/tmp/", "TEMPORARY"), ("/var/tmp/", "TEMPORARY"))
    labels = frozenset(("dockerd", "containerd", "podman", "conmon", "crio", "kubelet",
                        "runc", "crun", "java", "node", "python", "python3", "dotnet"))
    result = {"state": "PARSE_FAILED", "rows_observed": None, "qualified_paths": None,
              "unqualified_paths": None, "path_categories": {}, "runtime_basename_counts": {},
              "process_identity_verified": False, "application_binding_verified": False,
              "complete_inventory_verified": False}
    if type(text) is not str or not 0 < len(text) <= PARSE_CAP:
        return result
    rows = text.split("\n")
    if rows[-1] != "" or not 1 < len(rows) <= 8193:
        return result
    seen, counts, runtime = set(), {}, {}
    missing = 0
    for row in rows[:-1]:
        match = re.fullmatch(r" *([1-9][0-9]{0,9}) +(.+)", row)
        if match is None or int(match[1]) >= 2**31 or match[1] in seen:
            return result
        seen.add(match[1])
        path = match[2]
        # Ambiguous whitespace, replacement glyphs, deleted and escaped paths
        # remain unqualified. This is not a filesystem resolution or PID guard.
        if (not re.fullmatch(r"/[A-Za-z0-9_./+@:-]{1,4095}", path) or
                any(part in ("", ".", "..") for part in path[1:].split("/"))):
            missing += 1
            continue
        category = next((label for prefix, label in roots if path.startswith(prefix)), "OTHER")
        counts[category] = counts.get(category, 0) + 1
        name = path.rsplit("/", 1)[-1]
        if name in labels:
            runtime[name] = runtime.get(name, 0) + 1
    return {**result, "state": "PARTIAL" if missing else "OBSERVED", "rows_observed": len(seen),
            "qualified_paths": len(seen) - missing, "unqualified_paths": missing,
            "path_categories": counts, "runtime_basename_counts": runtime}


def _runtime_service_label_observation(executables, services):
    """Closed runtime basename/service labels; no PID, unit ownership or path access."""
    result = {"state": "SOURCE_UNAVAILABLE", "rows": [], "service_process_binding_verified": False,
              "application_binding_verified": False, "configuration_or_data_path_verified": False}
    if (type(executables) is not dict or executables.get("state") not in ("OBSERVED", "PARTIAL") or
            type(services) is not dict or services.get("runtime_status") != "observed" or
            services.get("malformed") != 0 or services.get("status") == "partial:unit-cap"):
        return result
    labels = (("docker", "dockerd", "docker.service"), ("containerd", "containerd", "containerd.service"),
              ("podman", "podman", "podman.service"), ("crio", "crio", "crio.service"),
              ("kubelet", "kubelet", "kubelet.service"))
    units = {row["unit"]: row for row in services["runtime"]}
    for label, basename, unit in labels:
        count = executables["runtime_basename_counts"].get(basename, 0)
        row = units.get(unit)
        if count or row is not None:
            result["rows"].append({"runtime_label": label, "reported_executable_count": count,
                "active_unit_label_observed": row is not None and row["load"] == "loaded" and row["active"] == "active",
                "both_labels_observed": count > 0 and row is not None})
    result["state"] = "OBSERVED" if executables["state"] == "OBSERVED" and services.get("status") == "observed" else "PARTIAL"
    return result


def _local_linux_metadata(operation, raw):
    """Count fixed ps comm rows without treating command names as identifiers."""
    from .admin_readonly_projection import project_admin_linux_metadata, _bounded_text
    if operation != "linux-process-names":
        return project_admin_linux_metadata(operation, raw)
    unknown = {"status": "unknown", "items_observed": None}
    if not _bounded_text(raw):
        return unknown
    # Linux comm can contain spaces, slashes and punctuation. The Local
    # projection publishes only a count; no name or executable is trusted.
    rows = raw.split("\n")
    if rows and rows[-1] == "":
        rows.pop()
    if not 1 <= len(rows) <= 1024 or any(not re.fullmatch(r"[ -~]{1,128}", row.strip(" ")) for row in rows):
        return unknown
    return {"status": "observed", "items_observed": len(rows)}


def _host_inventory_detail(fd, verdict):
    """Normalize sealed host package/service and namespace metadata only."""
    from .guest_readonly_collector import project_systemd_services
    from .technical_reports import _admin_linux_detail
    states, values = dict(verdict["outcomes"]), {}
    coverage = {}
    for op in HOST_INVENTORY_REGISTRY:
        state = states.get(op, "NOT_ATTEMPTED")
        value = None
        if state == "SUCCESS":
            info = verdict["sealed_evidence"][op]["stdout"]
            if info["bytes"] > PARSE_CAP:
                state = "DEFERRED_SIZE_LIMIT"
            else:
                raw = _verified_stdout(fd, op, info, verdict)
                try:
                    value = raw.decode("utf-8", errors="strict")
                    state = "OBSERVED"
                except UnicodeError:
                    state = "PARSE_FAILED"
        coverage[op] = state
        values[op] = (value, {"OBSERVED": "observed", "TIMEOUT": "timeout",
                            "OUTPUT_TRUNCATED": "truncated"}.get(state, "unavailable"))
    detail = {}
    packages = _qualify_local_packages(_project_local_packages("deb", *values["host-packages"]))
    # A successful empty package query is not a supported PVE host inventory.
    if packages["status"] == "observed" and not packages["packages"]:
        packages["status"] = "partial"
        packages["dependency_constraints_partial"] = True
    services = _qualify_local_systemd(project_systemd_services({
        "service": (values["host-service-files"], values["host-service-units"]),
        "timer": (values["host-timer-files"], values["host-timer-units"])}))
    for section, projection, ops in (("packages", packages, ("host-packages",)),
            ("systemd", services, ("host-service-files", "host-service-units", "host-timer-files", "host-timer-units"))):
        try:
            detail.update(_admin_linux_detail({section: projection}))
        except ValueError:
            for op in ops:
                if coverage[op] == "OBSERVED":
                    coverage[op] = "PROJECTION_REJECTED"
        else:
            if projection["status"] != "observed":
                for op in ops:
                    if coverage[op] == "OBSERVED":
                        coverage[op] = "PARTIAL"
    meta = {}
    for op in ("host-process-names", "host-listeners", "host-mountinfo"):
        value, state = values[op]
        item = _local_linux_metadata("linux-" + op.removeprefix("host-"),
                                            value if state == "observed" else None)
        meta[op] = {**item, "evidence_id": op if op in verdict["sealed_evidence"] else None}
        if coverage[op] == "OBSERVED" and item["status"] != "observed":
            coverage[op] = "PARSE_FAILED"
    if _host_runtime_plan(list(states)):
        op = "host-process-executables"
        state = states.get(op, "NOT_ATTEMPTED")
        projection = None
        if state == "SUCCESS":
            info = verdict["sealed_evidence"][op]["stdout"]
            if info["bytes"] > PARSE_CAP:
                state = "DEFERRED_SIZE_LIMIT"
            else:
                try:
                    projection = _process_executable_observation(_verified_stdout(fd, op, info, verdict).decode("utf-8", errors="strict"))
                    state = projection["state"]
                except UnicodeError:
                    state = "PARSE_FAILED"
        coverage[op] = state
        meta[op] = {"state": state, "observation": projection,
                    "evidence_id": op if op in verdict["sealed_evidence"] else None,
                    "service_label_observation": _runtime_service_label_observation(projection, detail.get("systemd"))}
    return {"scope": "observed-host-packages-services-and-namespace-metadata",
            "source_states": coverage, "observations": detail, "namespace_metadata": meta,
            "effective_permissions_verified": False, "full_inventory_verified": False}


def _control_rows(value, key, limit):
    from .storage_plugin_assurance import STORAGE
    if type(value) is not list or len(value) > limit:
        return None
    seen = set()
    for row in value:
        if (type(row) is not dict or type(row.get(key)) is not str or not STORAGE.fullmatch(row[key]) or
                row[key] in seen):
            return None
        seen.add(row[key])
    return value


def _storage_mount_observations(stores, text):
    """Correlate explicit configured paths with sealed host mountinfo only.

    Paths, device numbers and mount sources are not emitted. A covering mount
    is not proof that a directory exists or that a backend is accessible.
    """
    fs_families = {"nfs": {"nfs", "nfs4"}, "cifs": {"cifs", "smb3"},
                   "cephfs": {"ceph", "fuse.ceph"}, "glusterfs": {"fuse.glusterfs"},
                   "btrfs": {"btrfs"}}
    def canonical(path):
        return (type(path) is str and 0 < len(path) <= 4096 and path.startswith("/") and
                (path == "/" or all(p not in ("", ".", "..") for p in path[1:].split("/"))) and
                all(ord(c) >= 32 and ord(c) != 127 for c in path) and "\\" not in path)
    mounts = None
    if type(text) is str and len(text) <= PARSE_CAP:
        lines = text.splitlines()
        if 0 < len(lines) <= 8192:
            parsed, ids = {}, set()
            for line in lines:
                left, sep, right = line.partition(" - ")
                a, b = left.split(), right.split()
                if (not sep or len(a) < 6 or len(b) != 3 or
                        not all(re.fullmatch(r"[1-9][0-9]{0,9}", x) for x in a[:2]) or
                        a[0] in ids or not re.fullmatch(r"[0-9]{1,10}:[0-9]{1,10}", a[2]) or
                        not a[3].startswith("/") or not a[4].startswith("/") or
                        not re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", b[0])):
                    break
                ids.add(a[0])
                # Reject escaped mountpoints rather than confuse a literal
                # backslash or a decoded slash with a different selector.
                if not canonical(a[4]):
                    break
                parsed.setdefault(a[4], []).append(b[0])
            else:
                if "/" in parsed:
                    mounts = parsed
    rows = []
    for store in stores or []:
        plugin, path = store.get("type"), store.get("path")
        state, exact = "UNSUPPORTED_BACKEND_ROUTE", None
        if type(plugin) is str and (plugin == "dir" or plugin in fs_families):
            if not canonical(path):
                state = "UNQUALIFIED_CONFIGURED_PATH"
            elif mounts is None:
                state = "MOUNT_SOURCE_UNAVAILABLE"
            else:
                matches = [p for p in mounts if p == path or p == "/" or path.startswith(p + "/")]
                selected = max(matches, key=len)
                exact = selected == path
                # Stacked mounts on any relevant ancestor make the visible
                # hierarchy ambiguous; do not select an arbitrary row.
                if any(len(mounts[p]) != 1 for p in matches):
                    state = "AMBIGUOUS_MOUNT_HIERARCHY"
                elif plugin == "dir":
                    state = "EXACT_MOUNT_OBSERVED" if exact else "COVERING_MOUNT_OBSERVED"
                elif not exact:
                    state = "EXACT_MOUNT_NOT_OBSERVED"
                elif mounts[selected][0] not in fs_families[plugin]:
                    state = "FILESYSTEM_FAMILY_MISMATCH"
                else:
                    state = "EXPECTED_FILESYSTEM_MOUNT_OBSERVED"
        rows.append({"storage": store["storage"], "state": state, "exact_mountpoint_observed": exact,
                     "configured_path_exists_verified": False, "backend_access_verified": False,
                     "artifact_verified": False, "evidence_ids": ["pve-storage-config", "host-mountinfo"]})
    return {"mount_inventory_qualified": mounts is not None, "storage_inventory_qualified": stores is not None,
            "scope": "sealed-host-mount-namespace-path-correlation-not-backend-access-or-artifact",
            "rows": rows}


def _storage_backing_label_observation(stores, block, mount_text):
    """Passive configured VG/dataset label correlation, not membership or access."""
    stores = _control_rows(stores, "storage", 1024)
    volumes = None
    if _validated_block_tree(block):
        volumes = set()
        todo = list(block["blockdevices"])
        while todo:
            item = todo.pop()
            todo.extend(item.get("children", []))
            if item["type"] == "lvm":
                volumes.add(item["name"])
    mounts = _mount_relation_index(mount_text)
    datasets = None if mounts is None else {
        source for rows in mounts.values() if len(rows) == 1
        for _, root, fs, source in rows
        if fs == "zfs" and root == "/" and re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9_.-]*(?:/[A-Za-z0-9][A-Za-z0-9_.-]*)*", source)}
    rows = []
    name = r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,126}"
    for store in stores or ():
        _check_derived_deadline()
        plugin = store.get("type")
        if plugin not in ("lvm", "lvmthin", "zfspool"):
            continue
        row = {"storage": store["storage"], "plugin": plugin,
               "state": "DECLARATION_UNQUALIFIED", "observed_label_count": None,
               "thinpool_label_observed": None, "backend_membership_verified": False,
               "physical_backing_verified": False,
               "evidence_ids": ["pve-storage-config", "host-mountinfo" if plugin == "zfspool" else "host-block-transport"]}
        rows.append(row)
        if plugin == "zfspool":
            pool = store.get("pool")
            if (type(pool) is not str or len(pool) > 240 or
                    not all(re.fullmatch(name, part) for part in pool.split("/"))):
                continue
            matches = None if datasets is None else {
                value for value in datasets if value == pool or value.startswith(pool + "/")}
        else:
            vg, thin = store.get("vgname"), store.get("thinpool")
            if type(vg) is not str or not re.fullmatch(name, vg):
                continue
            if plugin == "lvmthin" and (type(thin) is not str or not re.fullmatch(name, thin)):
                continue
            prefix = vg.replace("-", "--") + "-"
            matches = None if volumes is None else {
                value for value in volumes if value.startswith(prefix) and
                re.fullmatch(r"[A-Za-z0-9_.+](?:[A-Za-z0-9_.+]|--)*", value[len(prefix):])}
            if matches is not None and plugin == "lvmthin":
                row["thinpool_label_observed"] = prefix + thin.replace("-", "--") in matches
        if matches is None:
            row["state"] = "PASSIVE_SOURCE_UNAVAILABLE"
        else:
            row.update(state="REPORTED_LABELS_OBSERVED" if matches else "NO_MATCHING_LABEL_OBSERVED",
                       observed_label_count=len(matches))
    return rows


def _storage_artifact_targets(stores, text, window, *, mounted_local=False):
    """Qualify only sealed, already-mounted, memory-backed dir storage.

    Disk-backed, remote, custom content paths and alternate mount selectors
    remain unadmitted until their access/power and backing contracts are proved.
    No storage activation API or directory creation is used.
    """
    stores = _control_rows(stores, "storage", 1024)
    if stores is None or type(window) is not dict or type(window.get("node")) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,62}", window["node"]):
        return None
    mounts = {}
    if type(text) is not str or not 0 < len(text) <= PARSE_CAP:
        return None
    lines = text.splitlines()
    if not 0 < len(lines) <= 8192:
        return None
    ids = set()
    for line in lines:
        left, sep, right = line.partition(" - ")
        a, b = left.split(), right.split()
        if (not sep or len(a) < 6 or len(b) != 3 or
                not re.fullmatch(r"[1-9][0-9]{0,9}", a[0]) or a[0] in ids or
                not re.fullmatch(r"[0-9]{1,10}:[0-9]{1,10}", a[2]) or not a[3].startswith("/") or not a[4].startswith("/")):
            return None
        ids.add(a[0])
        mounts.setdefault(a[4], []).append([a[0], a[2], a[3], b[0], b[1]])
    if "/" not in mounts:
        return None
    candidates = []
    paths = {}
    for store in sorted(stores, key=lambda row: row["storage"]):
        path, content = store.get("path"), store.get("content")
        row = {"storage": store["storage"], "selection_state": "BACKEND_ROUTE_NOT_REVIEWED"}
        candidates.append(row)
        if store.get("type") != "dir":
            continue
        if any(type(store.get(key, 0)) not in (bool, int, str) or
               store.get(key, 0) not in (0, "0", False) for key in ("disable", "shared")):
            row["selection_state"] = "DISABLED_OR_SHARED"
            continue
        nodes = store.get("nodes")
        if nodes is not None and (type(nodes) is not str or window.get("node") not in nodes.split(",")):
            row["selection_state"] = "LOCAL_NODE_UNQUALIFIED"
            continue
        if type(content) is not str or "backup" not in content.split(","):
            row["selection_state"] = "BACKUP_CONTENT_NOT_DECLARED"
            continue
        if (type(path) is not str or not re.fullmatch(r"/(?:[A-Za-z0-9_.@-]+/)*[A-Za-z0-9_.@-]+", path) or
                len(path) > 512 or len(path.split("/")) > 32 or any(p in (".", "..") for p in path.split("/")) or
                "content-dirs" in store):
            row["selection_state"] = "PATH_OR_CONTENT_OVERRIDE_UNREVIEWED"
            continue
        dump = path + "/dump"
        paths.setdefault(dump, []).append(row)
        matching = {p: v for p, v in mounts.items() if p == "/" or dump == p or dump.startswith(p + "/")}
        if any(len(v) != 1 for v in matching.values()):
            row["selection_state"] = "AMBIGUOUS_MOUNT"
            continue
        chain = {p: v[0] for p, v in matching.items()}
        base = max(chain, key=len)
        is_mountpoint = store.get("is_mountpoint", 0)
        if type(is_mountpoint) not in (bool, int, str) or (is_mountpoint not in (0, "0", "no", False) and (is_mountpoint not in (1, "1", "yes", True, path) or base != path)):
            row["selection_state"] = "REQUIRED_MOUNT_NOT_QUALIFIED"
            continue
        allowed_base = ("tmpfs", "ext4", "xfs", "btrfs", "zfs") if mounted_local else ("tmpfs",)
        # Do not scan a likely stale directory on the root filesystem when a
        # configured external mount is absent. The canonical PVE local store
        # is the only reviewed covering-root exception for this opt-in route.
        if mounted_local and base == "/" and path != "/var/lib/vz":
            row["selection_state"] = "REQUIRED_MOUNT_NOT_QUALIFIED"
            continue
        if (mounted_local and chain[base][3] in ("ext4", "xfs", "btrfs") and
                not chain[base][4].startswith("/dev/")):
            row["selection_state"] = "BACKING_OR_POWER_POLICY_UNVERIFIED"
            continue
        if base == dump or chain[base][3] not in allowed_base or any(
                v[3] not in ("tmpfs", "devtmpfs", "ext4", "xfs", "btrfs", "zfs", "overlay") for v in chain.values()):
            row["selection_state"] = "BACKING_OR_POWER_POLICY_UNVERIFIED"
            continue
        row.update(selection_state="QUALIFIED", path=dump, mounts=chain)
    for rows in paths.values():
        if len(rows) > 1:
            for row in rows:
                row["selection_state"] = "AMBIGUOUS_CONFIGURED_PATH"
    selected = 0
    operation_ids = PERSONAL_BACKUP_IDS if mounted_local else BACKUP_ARTIFACT_IDS
    for row in candidates:
        if row["selection_state"] == "QUALIFIED":
            if selected < len(operation_ids):
                row.update(selection_state="SELECTED", operation=operation_ids[selected])
                selected += 1
            else:
                row["selection_state"] = "TARGET_LIMIT"
    return candidates


def _storage_artifact_inputs(fd, window, size, *, mounted_local=False):
    stores = _guest_json(fd, "pve-storage-config", size)
    state, raw = _guest_saved(fd, "host-mountinfo", size)
    if state != "SUCCESS":
        return None
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeError:
        return None
    return _storage_artifact_targets(stores, text, window, mounted_local=mounted_local)


def _storage_artifact_vectors(fd, op, window, size):
    targets = _storage_artifact_inputs(fd, window, size, mounted_local=op in PERSONAL_BACKUP_IDS)
    row = next((r for r in targets or () if r.get("operation") == op), None)
    if row is None:
        raise PermissionError("No qualified sealed backup artifact target")
    payload = json.dumps([row["path"], row["mounts"], BACKUP_ARTIFACT_NAME, BACKUP_ARTIFACT_LIMIT],
                         sort_keys=True, separators=(",", ":"))
    return tuple((*RESOURCE_WRAPPER, executable, "-I", "-B", "-c", BACKUP_ARTIFACT_PROGRAM, payload)
                 for executable in ("/usr/bin/python3", "/usr/bin/python3.11", "/usr/bin/python3.13"))


def _storage_artifact_observation(value):
    """Strict private aggregate; file names and timestamps stay in Raw."""
    states = ("OBSERVED", "PARTIAL", "LIMIT_REACHED", "PATH_UNAVAILABLE", "ACCESS_UNAVAILABLE", "MOUNT_OR_PATH_CHANGED")
    if (type(value) is not dict or set(value) != {"state", "examined", "unqualified", "artifacts"} or
            value["state"] not in states or type(value["examined"]) is not int or type(value["unqualified"]) is not int or
            type(value["artifacts"]) is not list or not 0 <= value["unqualified"] <= value["examined"] <= BACKUP_ARTIFACT_LIMIT or
            len(value["artifacts"]) + value["unqualified"] > value["examined"]):
        return None
    state = value["state"]
    if ((state == "LIMIT_REACHED" and value["examined"] != BACKUP_ARTIFACT_LIMIT) or
            (state == "PARTIAL" and not value["unqualified"]) or (state == "OBSERVED" and value["unqualified"]) or
            (state not in ("OBSERVED", "PARTIAL", "LIMIT_REACHED") and value["examined"] != 0)):
        return None
    counts, names, total = {"qemu": 0, "lxc": 0}, set(), 0
    for item in value["artifacts"]:
        if (type(item) is not list or len(item) != 3 or type(item[0]) is not str or
                not re.fullmatch(BACKUP_ARTIFACT_NAME, item[0]) or item[0] in names or
                type(item[1]) is not int or not 0 <= item[1] < 2**63 or type(item[2]) is not int or not 0 <= item[2] < 2**63):
            return None
        names.add(item[0])
        counts[item[0].split("-")[1]] += 1
        total += item[1]
    qualified = state in ("OBSERVED", "PARTIAL", "LIMIT_REACHED")
    return {"state": state, "entries_examined": value["examined"], "unqualified_matching_entries": value["unqualified"],
            "regular_archive_files_observed": len(names) if qualified else None,
            "bytes_observed": total if qualified else None, "guest_kind_counts": counts if qualified else None,
            "backend_directory_access_observed": qualified, "snapshot_complete": False,
            "content_integrity_verified": False, "backup_task_link_verified": False, "restore_verified": False}


def _storage_artifact_report(fd, verdict):
    mounted = _personal_backup_plan([op for op, _ in verdict["outcomes"]])
    targets = _storage_artifact_inputs(fd, verdict["page_window"], verdict["segment_bytes"], mounted_local=mounted)
    rows = []
    states = dict(verdict["outcomes"])
    for target in targets or ():
        row = {k: target[k] for k in ("storage", "selection_state")}
        if "operation" in target:
            op = target["operation"]
            row.update(evidence_id=op, capture_state=states.get(op, "NOT_ATTEMPTED"), observation=None)
            if row["capture_state"] == "SUCCESS":
                value = _guest_json(fd, op, verdict["segment_bytes"])
                row["observation"] = _storage_artifact_observation(value)
                if row["observation"] is None:
                    row["normalization_state"] = "PARSE_FAILED"
        rows.append(row)
    return {"inventory_qualified": targets is not None, "target_limit": len(BACKUP_ARTIFACT_IDS),
            "entry_limit_per_target": BACKUP_ARTIFACT_LIMIT, "full_inventory_verified": False,
            "scope": "opt-in-mounted-local-directory-metadata-may-wake" if mounted else "memory-backed-directory-backup-metadata-only"}, rows


def _backup_archive_label_relation(log_paths, artifacts):
    """Compare exact reported archive paths; never open paths or infer creation.

    Each argument is derived from an independently qualified sealed source.
    Return only counts, never filenames, paths or task principals.
    """
    result = {"state": "SOURCE_UNAVAILABLE", "reported_archive_labels": None,
              "matching_nonempty_archive_labels": None, "task_creation_verified": False,
              "content_integrity_verified": False, "restore_verified": False}
    if log_paths is None or artifacts is None:
        return result
    labels = set(log_paths)
    # Duplicate paths across stores or logs are not qualified as unique matches.
    if len(labels) != len(log_paths) or len({path for path, _ in artifacts}) != len(artifacts):
        return {**result, "state": "AMBIGUOUS_LABELS"}
    matches = sum(path in labels and size > 0 for path, size in artifacts)
    return {**result, "state": "REPORTED_LABEL_MATCH" if matches else "NO_MATCH_OBSERVED",
            "reported_archive_labels": len(labels), "matching_nonempty_archive_labels": matches}


def _sealed_backup_archive_relations(fd, verdict, task_rows):
    size, window = verdict["segment_bytes"], verdict["page_window"]
    targets = _storage_artifact_inputs(fd, window, size, mounted_local=_personal_backup_plan([op for op, _ in verdict["outcomes"]]))
    states = dict(verdict["outcomes"])
    artifacts = []
    observed = False
    for target in targets or ():
        _check_derived_deadline()
        op = target.get("operation")
        if op is None or states.get(op) != "SUCCESS":
            continue
        value = _guest_json(fd, op, size)
        projection = _storage_artifact_observation(value)
        if projection is None or projection["state"] not in ("OBSERVED", "PARTIAL", "LIMIT_REACHED"):
            continue
        observed = True
        artifacts.extend((target["path"] + "/" + name, count) for name, count, _ in value["artifacts"])
    selected = {}
    counts = {}
    for row in task_rows:
        _check_derived_deadline()
        if not row["task_binding_verified"] or row["log_state"] != "OBSERVED":
            continue
        op = row["operations"][1]["operation"]
        logs = _guest_json(fd, op, size)
        if type(logs) is not list:
            continue
        paths = []
        for line in logs:
            match = re.fullmatch(r"(?:INFO: )?creating vzdump archive '(/[A-Za-z0-9_.@/-]{1,1023})'", line["t"])
            if (match is not None and all(x not in ("", ".", "..") for x in match[1][1:].split("/")) and
                    re.fullmatch(BACKUP_ARTIFACT_NAME, match[1].rsplit("/", 1)[-1])):
                paths.append(match[1])
                counts[match[1]] = counts.get(match[1], 0) + 1
        selected[row["slot"]] = paths
    result = []
    for row in task_rows:
        paths = selected.get(row["slot"])
        relation = _backup_archive_label_relation(paths, artifacts if observed else None)
        if paths is not None and any(counts[path] > 1 for path in paths):
            relation = _backup_archive_label_relation(paths + paths, artifacts if observed else None)
        result.append({"slot": row["slot"], **relation})
    return result


def _task_detail_candidates(fd, window, size):
    """Reuse legacy finite sampling, only after strict sealed index qualification.

    All first five pages must be qualified, ordered, unique; no selection from
    a contradictory or incomplete prefix. This is a sample, not all tasks.
    """
    from .collect import select_backup_task_sample_upids
    from .command import allowed
    records, sources, seen, previous, short = {}, {}, set(), None, False
    for page, op in enumerate(PAGE_IDS):
        state, raw = _guest_saved(fd, op, size)
        if state != "SUCCESS":
            return None
        try:
            rows = json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=_local_task_pairs,
                              parse_constant=_invalid_constant, parse_float=_finite_float)
            keys = _local_task_keys(rows, window)
        except (ValueError, UnicodeError, RecursionError):
            return None
        if keys is None or (short and rows):
            return None
        for index, (row, key) in enumerate(zip(rows, keys)):
            if key in seen or (previous is not None and row["starttime"] > previous):
                return None
            seen.add(key)
            previous = row["starttime"]
            upid = row["upid"]
            if allowed(("pvesh", "get", "/nodes/" + window["node"] + "/tasks/" + upid + "/status", "--output-format", "json")):
                sources[upid] = (op, index, key)
        records["backup-tasks" if page == 0 else op] = {"status": "ok", "truncated": False,
            "_private_task_index": rows}
        short = short or len(rows) < PAGE_SIZE
    return [(upid, *sources[upid]) for upid in select_backup_task_sample_upids(records) if upid in sources]


def _task_detail_status(fd, op, candidate, window, size):
    state, raw = _guest_saved(fd, op, size)
    if state != "SUCCESS":
        return state, None
    try:
        row = json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=_local_task_pairs,
                         parse_constant=_invalid_constant, parse_float=_finite_float)
        keys = _local_task_keys([row], window)
    except (ValueError, UnicodeError, RecursionError):
        return "PARSE_FAILED", None
    if keys != [candidate[3]] or row.get("upid") != candidate[0]:
        return "TARGET_UNVERIFIED_OR_CHANGED", None
    status, exitstatus = (row.get(k, "").strip().upper() for k in ("status", "exitstatus"))
    if status == "RUNNING" and not exitstatus:
        outcome = "RUNNING"
    elif status == "STOPPED" and exitstatus == "OK":
        outcome = "OK"
    elif status == "STOPPED" and re.fullmatch(r"WARNINGS:[ ]*[1-9][0-9]{0,8}", exitstatus):
        outcome = "WARNINGS"
    elif status == "STOPPED" and exitstatus.startswith(("ERROR", "FAIL", "ABORT", "TASK ERROR")):
        outcome = "FAILED"
    else:
        outcome = "UNKNOWN"
    return "OBSERVED", outcome


def _task_detail_argv(fd, op, window, size):
    from .command import allowed
    if op not in TASK_DETAIL_IDS:
        raise PermissionError("Unknown task detail slot")
    slot, phase = divmod(TASK_DETAIL_IDS.index(op), 3)
    candidates = _task_detail_candidates(fd, window, size)
    if candidates is None or slot >= len(candidates):
        raise PermissionError("No qualified task detail candidate")
    candidate = candidates[slot]
    if phase and _task_detail_status(fd, TASK_DETAIL_IDS[slot * 3], candidate, window, size)[0] != "OBSERVED":
        raise PermissionError("Task detail status guard unavailable")
    suffix = "log" if phase == 1 else "status"
    argv = ("pvesh", "get", "/nodes/" + window["node"] + "/tasks/" + candidate[0] + "/" + suffix,
            *(("--start", "0", "--limit", str(TASK_DETAIL_LOG_LIMIT)) if phase == 1 else ()), "--output-format", "json")
    if not allowed(argv):
        raise PermissionError("Task detail outside reviewed GET contract")
    return ("/usr/bin/pvesh", *argv[1:])


def _task_detail_log(fd, op, size):
    state, raw = _guest_saved(fd, op, size)
    if state != "SUCCESS":
        return state, None
    try:
        rows = json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=_local_task_pairs,
                          parse_constant=_invalid_constant, parse_float=_finite_float)
        if type(rows) is not list or len(rows) > TASK_DETAIL_LOG_LIMIT:
            raise ValueError("Log row bound")
        previous = None
        for row in rows:
            if (type(row) is not dict or type(row.get("n")) is not int or not 0 <= row["n"] < 2**31 or
                    (previous is not None and row["n"] != previous + 1) or
                    type(row.get("t")) is not str or len(row["t"]) > 65536):
                raise ValueError("Unqualified task log line")
            if previous is None and row["n"] not in (0, 1):
                raise ValueError("Unqualified task log beginning")
            previous = row["n"]
    except (ValueError, UnicodeError, RecursionError):
        return "PARSE_FAILED", None
    # Count only anchored PVE progress markers; no raw text or guest ID
    # copied into derived documents. These are observations, not backup proof.
    finished = sum(bool(re.match(r"(?:INFO: )?Finished Backup of (?:VM|CT) [1-9][0-9]{0,9}(?: |$)", row["t"])) for row in rows)
    failed = sum(bool(re.match(r"(?:ERROR: )?Backup of (?:VM|CT) [1-9][0-9]{0,9} failed(?: |:|$)", row["t"])) for row in rows)
    return "OBSERVED", {"lines_observed": len(rows), "finished_markers": finished, "failed_markers": failed,
                        "log_limit_reached": len(rows) == TASK_DETAIL_LOG_LIMIT, "log_complete_verified": False}


def _task_detail_observations(fd, verdict):
    window, size = verdict["page_window"], verdict["segment_bytes"]
    candidates = _task_detail_candidates(fd, window, size)
    states = dict(verdict["outcomes"])
    rows = []
    for slot in range(8):
        ops = TASK_DETAIL_IDS[slot * 3:slot * 3 + 3]
        candidate = candidates[slot] if candidates is not None and slot < len(candidates) else None
        row = {"slot": slot, "selection_state": "SELECTED" if candidate else
               "INDEX_UNQUALIFIED" if candidates is None else "NO_SAMPLE_CANDIDATE",
               "source": {"operation": candidate[1], "row_index": candidate[2]} if candidate else None,
               "operations": [{"operation": op, "capture_state": states[op]} for op in ops],
               "pre_state": None, "post_state": None, "task_outcome": None, "log_state": None,
               "log": None, "task_binding_verified": False, "artifact_verified": False, "restore_verified": False}
        if candidate:
            pre, pre_outcome = _task_detail_status(fd, ops[0], candidate, window, size)
            post, post_outcome = _task_detail_status(fd, ops[2], candidate, window, size)
            log_state, log = _task_detail_log(fd, ops[1], size)
            bound = pre == post == "OBSERVED"
            row.update(pre_state=pre, post_state=post, task_binding_verified=bound,
                       task_outcome=post_outcome if bound and (pre_outcome == post_outcome or pre_outcome == "RUNNING") else None,
                       log_state=log_state if bound else "TARGET_UNVERIFIED_OR_CHANGED",
                       log=log if bound else None)
        rows.append(row)
    return {"scope": "eight-sampled-local-UPID-bound-task-status-log-not-artifact-proof",
            "selected_count": len(candidates) if candidates is not None else None,
            "all_tasks_covered": False, "snapshot_complete": False, "artifact_verified": False, "restore_verified": False}, rows


def _local_backup_observations(pages, window, page_ids=PAGE_IDS, stop_reason=None):
    """Qualified index observations only; no job/VM outcome or artifact proof."""
    observed, duplicates, refs = {}, set(), []
    counts = {state: 0 for state in ("OK", "WARNINGS", "FAILED", "RUNNING", "UNKNOWN")}
    pagination = _assess_pages(pages, window, page_ids, stop_reason)
    previous, inversions = None, 0
    for op in page_ids:
        if op not in pages:
            continue
        try:
            rows = json.loads(pages[op].decode("utf-8", errors="strict"), object_pairs_hook=_local_task_pairs,
                              parse_constant=_invalid_constant, parse_float=_finite_float)
            keys = _local_task_keys(rows, window)
        except (ValueError, UnicodeError, RecursionError):
            continue
        if keys is None:
            continue
        refs.append(op)
        for index, (row, key) in enumerate(zip(rows, keys)):
            start = row["starttime"]
            if previous is not None and start > previous:
                inversions += 1
            previous = start
            if key in observed:
                duplicates.add(key)
                continue
            end = row.get("endtime")
            if type(end) is str:
                end = int(end)
            status, exitstatus = (str(row.get(k, "")).upper().strip() for k in ("status", "exitstatus"))
            state = "UNKNOWN"
            # The archived index may supply a final result in either field.
            # Require a coherent terminal timestamp; do not infer failure from arbitrary text.
            if end is None and status == "RUNNING" and not exitstatus:
                state = "RUNNING"
            elif end is not None and status != "RUNNING":
                outcome = exitstatus or status
                if exitstatus and status not in ("", "STOPPED", exitstatus):
                    outcome = ""
                if outcome == "OK":
                    state = "OK"
                elif re.fullmatch(r"WARNINGS:[ ]*[1-9][0-9]{0,8}", outcome):
                    state = "WARNINGS"
                elif outcome.startswith(("ERROR", "FAIL", "ABORT", "TASK ERROR")):
                    state = "FAILED"
            observed[key] = {"operation": op, "row_index": index, "starttime": start,
                             "endtime": end, "state": state}
    records = [dict(row, state="UNKNOWN") if key in duplicates else row for key, row in observed.items()]
    for row in records:
        counts[row["state"]] += 1
    return {"scope": "reported-vzdump-task-index-not-backup-artifact-or-restore",
            "coverage": "PARTIAL" if inversions or duplicates or pagination["status"] == "PARTIAL" else pagination["status"],
            "observed_distinct_task_keys": len(records) if refs else None,
            "outcomes": counts if refs else None, "duplicate_keys": len(duplicates),
            "order_inversions_observed": inversions, "evidence_ids": refs,
            "snapshot_complete": False, "guest_backup_verified": False, "restore_verified": False}, records


def _device_probe_candidates(block):
    """Inventory-only candidate qualification. No live device path authority."""
    from .metrics import _canonical_wwn
    if not _validated_block_tree(block):
        return None
    disks = [(index, row) for index, row in enumerate(block["blockdevices"]) if row["type"] == "disk"]
    names, identifiers = {}, {}
    keys = []
    for _, row in disks:
        name = row["name"]
        names[name] = names.get(name, 0) + 1
        serial = row.get("serial")
        serial = serial.strip().casefold() if type(serial) is str and re.fullmatch(r"[ -~]{1,256}", serial) else None
        if serial in ("", "unknown", "none", "n/a", "null", "not specified", "0", "0000000000000000"):
            serial = None
        wwn = _canonical_wwn(row.get("wwn"))
        ids = [(kind, value) for kind, value in (("serial", serial), ("wwn", wwn)) if value is not None]
        for key in ids:
            identifiers[key] = identifiers.get(key, 0) + 1
        keys.append(ids)
    result = []
    for (i, row), ids in zip(disks, keys):
        name, transport = row["name"], row.get("tran")
        transport = transport if type(transport) is str and transport in ("usb", "sata", "sas", "ata", "scsi", "nvme", "virtio") else "unknown"
        sd = re.fullmatch(r"sd[a-z]+", name) is not None
        nvme = re.fullmatch(r"nvme[0-9]+n[0-9]+", name) is not None
        family = ("NVME_HEALTH" if nvme and transport == "nvme" else
                  "USB_BRIDGE" if sd and transport == "usb" else
                  "ATA_SCSI_SMART" if sd and transport in ("sata", "sas", "ata", "scsi") else None)
        collision = names[name] != 1 or any(identifiers[key] > 1 for key in ids)
        state = ("AMBIGUOUS_REPORTED_IDENTITY" if collision else "UNSUPPORTED_DEVICE_ROUTE" if family is None else
                 "IDENTITY_GUARD_REQUIRED" if ids else "REPORTED_IDENTITY_UNAVAILABLE")
        result.append({"disk_row_index": i, "reported_name": name, "transport": transport,
            "candidate_family": family, "state": state, "reported_identifier_present": bool(ids),
            "physical_identity_verified": False, "execution_authorized": False,
            "evidence_id": "host-block-transport"})
    return result


def _backup_page_coverage(pages, verdict):
    """Distinguish planned, started, sealed and semantically qualified pages."""
    states = dict(verdict["outcomes"])
    window = verdict["page_window"]
    page_ids = _backup_page_ids(list(states))
    counts = _assess_pages(pages, window, page_ids, verdict["stop_reason"])["page_counts_observed"]
    rows = []
    for index, op in enumerate(page_ids):
        state = states.get(op, "NOT_ATTEMPTED")
        qualified = counts[index]
        reason = ("VALIDATED_INDEX_ROWS" if qualified is not None else
                  "DEFERRED_SIZE_LIMIT" if state == "SUCCESS" and op not in pages else
                  "PARSE_FAILED" if state == "SUCCESS" else
                  "WINDOW_END_DEFERRED" if state == "NOT_ATTEMPTED" and verdict["stop_reason"] == PAGE_WINDOW_END else state)
        rows.append({"operation": op, "offset": index * PAGE_SIZE, "limit": PAGE_SIZE,
                     "capture_state": state, "observation_state": reason,
                     "started": op in verdict["allocations"], "qualified_rows": qualified})
    return {"planned_pages": len(rows), "started_pages": sum(row["started"] for row in rows),
            "qualified_pages": sum(row["qualified_rows"] is not None for row in rows),
            "planned_row_capacity": len(rows) * PAGE_SIZE, "pages": rows,
            "stop_reason": verdict["stop_reason"], "additional_matching_tasks_unknown": True,
            "snapshot_complete": False}


def _kernel_disk_snapshot(value):
    """Require unique kernel disk identity and bounded flat lsblk rows."""
    if type(value) is not dict or set(value) != {"blockdevices"}:
        return None
    rows = value["blockdevices"]
    if type(rows) is not list or len(rows) > 1000:
        return None
    disks, numbers, sequences = {}, set(), set()
    for row in rows:
        if type(row) is not dict or type(row.get("type")) is not str or "children" in row:
            return None
        if row["type"] != "disk":
            continue
        name, kname = row.get("name"), row.get("kname")
        number, sequence, transport = row.get("maj:min"), row.get("disk-seq"), row.get("tran")
        if (type(name) is not str or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", name) or kname != name or
                type(number) is not str or not re.fullmatch(r"(?:0|[1-9][0-9]{0,3}):(?:0|[1-9][0-9]{0,6})", number) or
                not 0 < int(number.split(":")[0]) < 4096 or int(number.split(":")[1]) >= 2**20 or
                type(sequence) is not int or not 0 < sequence < 2**64 or
                (transport is not None and (type(transport) is not str or not re.fullmatch(r"[a-z0-9-]{1,24}", transport))) or
                name in disks or number in numbers or sequence in sequences):
            return None
        disks[name] = (number, sequence, transport)
        numbers.add(number)
        sequences.add(sequence)
    return disks


def _personal_health_targets(block, before, after, boot_before, boot_after, *, usb=False):
    """Only stable reported internal SATA/NVMe candidates, bounded to eight."""
    candidates = _device_probe_candidates(block)
    if candidates is None:
        return None
    left, right = _kernel_disk_snapshot(before), _kernel_disk_snapshot(after)
    boot_ok = (type(boot_before) is str and re.fullmatch(
        r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot_before) and
        boot_before != "00000000-0000-0000-0000-000000000000" and boot_before == boot_after)
    rows, selected = [], 0
    for candidate in candidates:
        name, transport = candidate["reported_name"], candidate["transport"]
        if usb and transport != "usb":
            continue
        row = {"reported_name": name, "transport": transport, "state": "TARGET_UNQUALIFIED"}
        rows.append(row)
        if (usb and candidate["candidate_family"] != "USB_BRIDGE") or (not usb and (
                transport not in ("ata", "sata", "nvme") or candidate["candidate_family"] not in ("ATA_SCSI_SMART", "NVME_HEALTH"))):
            row["state"] = "TRANSPORT_NOT_REVIEWED"
            continue
        instance = left.get(name) if left is not None else None
        if (not boot_ok or instance is None or right is None or right.get(name) != instance or
                instance[2] != transport or candidate["state"] != "IDENTITY_GUARD_REQUIRED"):
            continue
        ids = PERSONAL_USB_IDS if usb else PERSONAL_HEALTH_IDS
        if selected == len(ids):
            row["state"] = "TARGET_LIMIT"
            continue
        row.update(state="SELECTED", operation=ids[selected],
                   selector=[name, instance[0], instance[1], boot_before, transport])
        selected += 1
    return rows


def _personal_health_inputs(fd, size, *, usb=False):
    def boot(op):
        state, raw = _guest_saved(fd, op, size)
        if state != "SUCCESS" or len(raw) > 64:
            return None
        try:
            return raw.decode("ascii").strip()
        except UnicodeError:
            return None
    return _personal_health_targets(_guest_json(fd, "host-block-transport", size),
        _guest_json(fd, "device-instance-before", size), _guest_json(fd, "device-instance-after", size),
        boot("device-boot-before"), boot("device-boot-after"), usb=usb)


def _personal_health_vectors(fd, op, size):
    usb = op in PERSONAL_USB_IDS
    row = next((row for row in _personal_health_inputs(fd, size, usb=usb) or () if row.get("operation") == op), None)
    if row is None:
        raise PermissionError("No qualified sealed health target")
    payload = json.dumps(row["selector"], separators=(",", ":"))
    return tuple((*RESOURCE_WRAPPER, executable, "-I", "-B", "-c", PERSONAL_USB_PROGRAM if usb else PERSONAL_HEALTH_PROGRAM, payload)
                 for executable in ("/usr/bin/python3", "/usr/bin/python3.11", "/usr/bin/python3.13"))


def _personal_health_result(value, device):
    """Reuse Legacy SMART/NVMe metrics and findings from the fixed child envelope."""
    from .metrics import disk_metrics, _canonical_wwn, _smart_wwn
    from .health import smart_checks
    from .smart_state import smart_exit_bits, is_explicit_standby
    result = {"state": "PARSE_FAILED", "metrics": None, "findings": [],
              "no_wake_verified": False, "physical_identity_verified": False}
    allowed = ("TARGET_UNQUALIFIED", "POWER_STATE_UNQUALIFIED", "TOOL_UNAVAILABLE",
               "OUTPUT_LIMIT", "CAPTURED", "TOOL_SIGNALED", "TARGET_CHANGED")
    if (type(value) is not dict or set(value) != {"state", "returncode", "raw_b64"} or
            value["state"] not in allowed or type(value["raw_b64"]) is not str or
            len(value["raw_b64"]) > 699052):
        return result
    if value["state"] != "CAPTURED":
        return {**result, "state": value["state"]}
    rc = value["returncode"]
    if type(rc) is not int or not 0 <= rc <= 255:
        return result
    try:
        raw = base64.b64decode(value["raw_b64"], validate=True)
        if len(raw) > 524288:
            return result
        text = raw.decode("utf-8", errors="strict")
        obj = json.loads(text, object_pairs_hook=_unique_pairs, parse_constant=_invalid_constant,
                         parse_float=_finite_float)
        if type(obj) is not dict or type(obj.get("smartctl")) is not dict:
            return result
        if is_explicit_standby(obj):
            return {**result, "state": "STANDBY_REPORTED"}
        bits = smart_exit_bits(obj, rc)
        if bits is None or bits & 0x03 or (rc == 5 and device["tran"] in ("ata", "sata", "usb")):
            return {**result, "state": "SMART_QUERY_UNAVAILABLE"}
        protocol = obj.get("device", {}).get("protocol") if type(obj.get("device")) is dict else None
        if protocol != ("NVMe" if device["tran"] == "nvme" else "ATA"):
            return {**result, "state": "PROTOCOL_UNQUALIFIED"}
        serial, actual = device.get("serial"), obj.get("serial_number")
        serial_agrees = (type(serial) is str and type(actual) is str and serial.strip() and
                         serial.strip().casefold() == actual.strip().casefold())
        expected_wwn, actual_wwn = _canonical_wwn(device.get("wwn")), _smart_wwn(obj)
        if ((type(serial) is str and serial.strip() and type(actual) is str and actual.strip() and not serial_agrees) or
                (expected_wwn and actual_wwn and expected_wwn != actual_wwn)):
            return {**result, "state": "REPORTED_IDENTITY_DIFFERS"}
        if not serial_agrees and not (expected_wwn and expected_wwn == actual_wwn):
            return {**result, "state": "REPORTED_IDENTITY_UNQUALIFIED"}
        if "smart_status" in obj and type(obj["smart_status"]) is not dict:
            return result
        table = obj.get("ata_smart_attributes")
        if type(table) is dict and ("table" in table and (type(table["table"]) is not list or len(table["table"]) > 256)):
            return result
        key = "smart-" + device["name"]
        records = {"lsblk": {"id": "host-block-transport", "status": "ok", "truncated": False,
                            "_stdout": json.dumps({"blockdevices":[device]}, allow_nan=False)},
                   key: {"id": "personal-health", "status": "ok" if rc == 0 else "error",
                         "returncode": rc, "truncated": False, "_stdout": text}}
        metrics = disk_metrics(records)
        findings = smart_checks(records)
        if len(metrics) != 1 or len(_metadata_bytes(metrics)) > 20000 or len(_metadata_bytes(findings)) > 20000:
            return {**result, "state": "DEFERRED_SIZE_LIMIT"}
        return {**result, "state": "OBSERVED" if metrics[0]["smart_status"] in ("passed", "failed") else "PARTIAL",
                "metrics": metrics[0], "findings": findings}
    except (ValueError, TypeError, KeyError, OverflowError, UnicodeError, RecursionError):
        return result


def _personal_unit_observation(text, unit, executables):
    """Reported manager fields plus a prior PID/exe observation; no ownership proof."""
    result = {"unit": unit, "state": "PARSE_FAILED", "main_pid": None, "active_state": None,
              "load_state": None, "fragment_path": None, "control_group": None,
              "reported_executable_path": None, "process_binding_verified": False}
    if type(text) is not str or len(text) > 16384:
        return result
    fields = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if not sep or key not in PERSONAL_SERVICE_PROPERTIES.split(",") or key in fields:
            return result
        fields[key] = value
    if fields.get("Id") != unit or not re.fullmatch(r"(?:0|[1-9][0-9]{0,9})", fields.get("MainPID", "")):
        return result
    pid = int(fields["MainPID"])
    if pid >= 2**31 or fields.get("ActiveState") not in ("active","inactive","failed","activating","deactivating","reloading","maintenance","refreshing") or fields.get("LoadState") not in ("loaded","not-found","masked","error","bad-setting","merged","stub"):
        return result
    def path(value):
        return value if type(value) is str and re.fullmatch(r"/[A-Za-z0-9_./+@:-]{1,1023}", value) and all(p not in ("",".","..") for p in value[1:].split("/")) else None
    fragment = path(fields.get("FragmentPath"))
    if fragment is not None and not fragment.startswith(("/usr/lib/systemd/system/", "/lib/systemd/system/", "/etc/systemd/system/", "/run/systemd/system/")):
        fragment = None
    matches = []
    if pid and type(executables) is str and len(executables) <= PARSE_CAP:
        for line in executables.splitlines():
            match = re.fullmatch(r" *([1-9][0-9]{0,9}) +(.+)", line)
            if match is not None and int(match[1]) == pid:
                matches.append(path(match[2]))
    return {**result, "state":"OBSERVED", "main_pid":pid or None, "active_state":fields["ActiveState"],
            "load_state":fields["LoadState"], "fragment_path":fragment, "control_group":path(fields.get("ControlGroup")),
            "reported_executable_path":matches[0] if len(matches) == 1 else None}


def _personal_host_detail(fd, verdict):
    from .command import _safe_nft_tables
    from .health import storage_checks
    states = dict(verdict["outcomes"])
    def text(op):
        if states.get(op) != "SUCCESS":
            return None
        info = verdict["sealed_evidence"][op]["stdout"]
        if info["bytes"] > PARSE_CAP:
            return None
        try:
            return _verified_stdout(fd, op, info, verdict).decode("utf-8", errors="strict")
        except UnicodeError:
            return None
    block = _host_json(fd, verdict, "host-block-transport")
    devices = {row["name"]:row for row in block["blockdevices"] if row["type"] == "disk"} if _validated_block_tree(block) else {}
    targets = _personal_health_inputs(fd, verdict["segment_bytes"])
    if _personal_usb_plan(list(states)) and targets is not None:
        extra_targets = _personal_health_inputs(fd, verdict["segment_bytes"], usb=True)
        if extra_targets is not None:
            targets = [row for row in targets if row["transport"] != "usb"] + extra_targets
    health, findings = [], []
    for target in targets or ():
        _check_derived_deadline()
        row = {k:v for k,v in target.items() if k != "selector"}
        op = target.get("operation")
        if op is not None:
            state = states.get(op, "NOT_ATTEMPTED")
            observation = _personal_health_result(_host_json(fd, verdict, op), devices[target["reported_name"]]) if state == "SUCCESS" else {"state":state,"metrics":None,"findings":[],"no_wake_verified":False,"physical_identity_verified":False}
            metrics = observation.pop("metrics")
            if metrics is not None:
                metrics["evidence_id"] = op
            for finding in observation.pop("findings"):
                finding["evidence_ids"] = [op]
                findings.append(finding)
            row.update(capture_state=state, observation=observation, metrics=metrics, evidence_id=op)
        health.append(row)
    pool_text = text("personal-zpool-list")
    pools, seen = [], set()
    pool_state = states.get("personal-zpool-list", "NOT_ATTEMPTED")
    if pool_state == "SUCCESS":
        pool_state = "PARSE_FAILED"
        if pool_text is not None and len(pool_text) <= 65536 and len(pool_text.splitlines()) <= 128:
            for line in pool_text.splitlines():
                cols = line.split()
                if (len(cols) != 5 or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", cols[0]) or cols[0] in seen or
                        not all(re.fullmatch(r"(?:[0-9]+(?:\.[0-9]+)?[KMGTPEZY]?[B]?|-)", v) for v in cols[1:4]) or
                        cols[4] not in ("ONLINE","DEGRADED","FAULTED","OFFLINE","UNAVAIL","SUSPENDED","REMOVED")):
                    pools = []
                    break
                seen.add(cols[0])
                pools.append(dict(zip(("pool","size","allocated","free","health"),cols)))
            else:
                pool_state = "OBSERVED"
                findings.extend(storage_checks({"zpool-list":{"id":"personal-zpool-list","status":"ok","truncated":False,"_stdout":pool_text}}))
    nft = _host_json(fd, verdict, "personal-nft-tables")
    nft_projection = _safe_nft_tables(json.dumps(nft, allow_nan=False)) if nft is not None else None
    nft_state = states.get("personal-nft-tables", "NOT_ATTEMPTED")
    if nft_state == "SUCCESS":
        nft_state = "OBSERVED" if nft_projection is not None else "PARSE_FAILED"
    executables = text("host-process-executables")
    services = []
    for i, unit in enumerate(PERSONAL_UNITS):
        op = "personal-unit-" + str(i)
        row = _personal_unit_observation(text(op), unit, executables)
        if states.get(op) != "SUCCESS":
            row["state"] = states.get(op, "NOT_ATTEMPTED")
        row["evidence_id"] = op
        services.append(row)
    extended = _personal_extended_host_detail(text, states) if _personal_extended_plan(list(states)) else {}
    if extended:
        runtime = _personal_runtime_paths(executables,text("host-mountinfo"))
        extended["rows"]["runtime_paths"] = runtime.pop("process_paths")
        extended["rows"]["data_mount_paths"] = runtime.pop("data_mount_paths")
        extended["runtime_path_summary"] = runtime
    for row in extended.get("rows", {}).get("device_mapper_targets", []):
        if row["target"] != "thin-pool":
            continue
        for field, rule in (("metadata_blocks","LVM_THIN_METADATA_HIGH"),("data_blocks","LVM_THIN_DATA_HIGH")):
            pair = row.get(field)
            if pair and pair[0] * 100 >= pair[1] * 90:
                findings.append({"rule_id":rule,"severity":"critical" if pair[0]*100 >= pair[1]*95 else "warning",
                                 "title":"Kernel thin-pool usage near full","detail":field + " reported above threshold",
                                 "target":row["name"],"evidence_ids":["personal-dm-status"],"source":"native:deterministic"})
    return {"source_states": {"pools":pool_state,"nft":nft_state, **extended.get("source_states", {})},
            **({"usb_smart_power_policy":"EXPLICIT_OPT_IN_MAY_WAKE"} if _personal_usb_plan(list(states)) else {}),
            **({"runtime_path_summary":extended["runtime_path_summary"]} if extended else {}),
            "device_inventory_qualified": targets is not None,
            "nft_table_summary":json.loads(nft_projection) if nft_projection is not None else None,
            "observations":{"personal":{"device_health":health,"health_findings":findings,"zfs_pools":pools,"services":services, **extended.get("rows", {})}},
            "scope":"bounded-personal-host-observations-not-full-inventory",
            "full_inventory_verified":False}


def _personal_extended_host_detail(text, states):
    """Local kernel/backend metadata. No LVM disk scan or flush."""
    from .command import _safe_nft_ruleset
    from .storage_risk_assurance import _POOL, _VDEV
    rows, coverage = {}, {}
    def read(op, key, parse):
        data = text(op)
        state = states.get(op, "NOT_ATTEMPTED")
        value = None
        if state == "SUCCESS":
            try:
                value = parse(data) if type(data) is str and len(data) <= PARSE_CAP else None
            except (ValueError, TypeError, OverflowError, RecursionError):
                value = None
            state = "OBSERVED" if value is not None else "PARSE_FAILED"
        coverage[op] = state
        rows[key] = value if value is not None else []
    name = r"[A-Za-z0-9_./+@:-]{1,512}"
    def zpool(data):
        if len(data) > 300000 or len(data.splitlines()) > 4000:
            return None
        pool, out = None, []
        for line in data.splitlines():
            match = _POOL.match(line)
            if match:
                pool = match[1]
                if not re.fullmatch(name, pool):
                    return None
            match = _VDEV.match(line)
            if match:
                if pool is None or not re.fullmatch(name, match[1]) or len(out) >= 1024:
                    return None
                out.append({"pool":pool,"reported_vdev":match[1],"state":match[2],
                            "read_errors":int(match[3]),"write_errors":int(match[4]),"checksum_errors":int(match[5]),
                            "physical_membership_verified":False})
        return out if out or data.strip() == "no pools available" else None
    def datasets(data):
        out, seen = [], set()
        for line in data.splitlines():
            parts = line.split("\t")
            if (len(out) >= 1024 or len(parts) != 4 or not re.fullmatch(name,parts[0]) or parts[0] in seen or
                    not all(re.fullmatch(r"(?:[0-9]+(?:\.[0-9]+)?[KMGTPEZY]?|-)", v) for v in parts[1:3]) or
                    not (parts[3] in ("none","legacy","-") or
                         parts[3].startswith("/") and re.fullmatch(name, parts[3]))):
                return None
            seen.add(parts[0])
            out.append(dict(zip(("dataset","used","available","mountpoint"),parts)))
        return out
    def dm_info(data):
        out, seen = [], set()
        for line in data.splitlines():
            parts = [p.strip() for p in line.split("|")]
            if (len(out) >= 1024 or len(parts) != 5 or not re.fullmatch(r"[A-Za-z0-9_.+-]{1,255}",parts[0]) or
                    not all(re.fullmatch(r"[0-9]{1,10}",p) for p in parts[1:3]) or
                    parts[0] in seen or not re.fullmatch(r"[A-Za-z0-9_.+-]{0,256}",parts[3]) or
                    not re.fullmatch(r"[A-Za-z0-9-]{1,16}",parts[4])):
                return None
            seen.add(parts[0])
            out.append({"name":parts[0],"major":int(parts[1]),"minor":int(parts[2]),
                        "reported_lvm_uuid":parts[3] if parts[3].startswith("LVM-") else None,"attributes":parts[4]})
        return out
    def dm_status(data):
        out = []
        for line in data.splitlines():
            match = re.fullmatch(r"([A-Za-z0-9_.+-]{1,255}): ([0-9]{1,20}) ([0-9]{1,20}) ([A-Za-z0-9_-]{1,64})(?: (.*))?",line)
            if not match or len(out) >= 2048:
                return None
            row = {"name":match[1],"start_sector":int(match[2]),"sector_count":int(match[3]),"target":match[4]}
            if match[4] == "thin-pool":
                parts = (match[5] or "").split()
                if len(parts) >= 3:
                    for key, v in (("metadata_blocks",parts[1]),("data_blocks",parts[2])):
                        m = re.fullmatch(r"([0-9]{1,20})/([0-9]{1,20})",v)
                        if m and int(m[2]) > 0 and int(m[1]) <= int(m[2]):
                            row[key] = [int(m[1]),int(m[2])]
                row["reported_failure"] = any(p in ("Fail","Error","ro","out_of_data_space","needs_check") for p in parts)
            out.append(row)
        return out
    def dm_deps(data):
        out, seen = [], set()
        for line in data.splitlines():
            m = re.fullmatch(r"([A-Za-z0-9_.+-]{1,255}): ([0-9]{1,5}) dependencies\s*:\s*(.*)",line)
            if not m or len(out) >= 1024 or m[1] in seen:
                return None
            seen.add(m[1])
            pairs = re.findall(r"\(([0-9]{1,10}),\s*([0-9]{1,10})\)",m[3])
            if len(pairs) != int(m[2]) or len(pairs) > 256 or re.sub(r"\([0-9]{1,10},\s*[0-9]{1,10}\)|\s+","",m[3]):
                return None
            out.append({"name":m[1],"reported_dependencies":[[int(a),int(b)] for a,b in pairs]})
        return out
    def nft(data):
        projection = _safe_nft_ruleset(data)
        return [json.loads(projection)] if projection is not None else None
    for op,key,parser in (("personal-zpool-status","zfs_vdevs",zpool),("personal-zfs-list","zfs_datasets",datasets),
                         ("personal-dm-info","device_mapper",dm_info),("personal-dm-status","device_mapper_targets",dm_status),
                         ("personal-dm-deps","device_mapper_dependencies",dm_deps),("personal-nft-ruleset","nft_ruleset_summary",nft)):
        read(op,key,parser)
    return {"source_states":coverage,"rows":rows}


# Offline transport primitive: deliberately NOT registered as a collector.
# A power-safe, sealed-target admission route must supply the already-open fd.
# Linux x86_64 UAPI constants; other ABIs remain unqualified.
@contextmanager
def _bound_health_handle(fd, expected_dev, expected_sequence, expected_boot):
    import fcntl
    import platform
    import struct
    import sys

    if sys.platform != "linux" or platform.machine() != "x86_64" or sys.byteorder != "little":
        raise PermissionError("Unreviewed device ioctl ABI")
    if (type(fd) is not int or fd < 0 or type(expected_dev) is not tuple or len(expected_dev) != 2 or
            any(type(x) is not int or x < 0 for x in expected_dev) or
            not 0 < expected_dev[0] < 4096 or expected_dev[1] >= 2**20 or
            type(expected_sequence) is not int or not 0 < expected_sequence < 2**64 or
            type(expected_boot) is not str or not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", expected_boot) or
            expected_boot == "00000000-0000-0000-0000-000000000000"):
        raise PermissionError("Unqualified sealed device identity")

    def guard(handle):
        # A duplicate refers to the original open file description, not a path.
        st = os.fstat(handle)
        if (not stat.S_ISBLK(st.st_mode) or (os.major(st.st_rdev), os.minor(st.st_rdev)) != expected_dev or
                fcntl.fcntl(handle, fcntl.F_GETFL) & (os.O_ACCMODE | os.O_PATH) != os.O_RDONLY):
            raise PermissionError("Device handle identity or access changed")
        with open("/proc/sys/kernel/random/boot_id", "r", encoding="ascii") as stream:
            boot = stream.read(64).strip()
        if boot != expected_boot:
            raise PermissionError("Device boot identity changed")
        seq = bytearray(8)
        if fcntl.ioctl(handle, 0x80081280, seq, True) != 0 or struct.unpack("=Q", seq)[0] != expected_sequence:
            raise PermissionError("Device sequence changed")

    owned = os.dup(fd)
    try:
        guard(owned)
        yield owned
        guard(owned)
    finally:
        os.close(owned)


def _read_bound_nvme_health(fd, expected_dev, expected_sequence, expected_boot):
    import ctypes
    import fcntl
    import struct

    with _bound_health_handle(fd, expected_dev, expected_sequence, expected_boot) as owned:
        # Get Log Page 02h, 512 bytes, controller-wide NSID, retain async
        # event (RAE=1); no Set Features, reset, firmware or write command.
        data = ctypes.create_string_buffer(512)
        cmd = bytearray(72)
        cmd[0] = 0x02
        struct.pack_into("=I", cmd, 4, 0xffffffff)
        struct.pack_into("=Q", cmd, 24, ctypes.addressof(data))
        struct.pack_into("=I", cmd, 36, 512)
        struct.pack_into("=I", cmd, 40, (127 << 16) | (1 << 15) | 0x02)
        struct.pack_into("=I", cmd, 64, 5000)
        status = fcntl.ioctl(owned, 0xc0484e41, cmd, True)
        if status != 0:
            raise OSError("NVMe health command returned nonzero status")
        return data.raw


def _read_bound_sat_smart(fd, expected_dev, expected_sequence, expected_boot):
    """Fixed ATA SMART READ DATA via SAT-16. No live admission/bridge proof."""
    import ctypes
    import fcntl
    import struct

    with _bound_health_handle(fd, expected_dev, expected_sequence, expected_boot) as owned:
        # ATA PASS THROUGH (16), PIO data-in, one 512-byte sector, SMART
        # READ DATA feature D0h; no enable/disable, tests, reset or data-out.
        cdb = ctypes.create_string_buffer(bytes.fromhex("85 08 0e 00 d0 00 01 00 00 00 4f 00 c2 00 b0 00"), 16)
        sense = ctypes.create_string_buffer(64)
        data = ctypes.create_string_buffer(512)
        hdr = bytearray(88)
        struct.pack_into("=iiBBHI", hdr, 0, ord("S"), -3, 16, 64, 0, 512)
        struct.pack_into("=QQQI", hdr, 16, ctypes.addressof(data), ctypes.addressof(cdb), ctypes.addressof(sense), 5000)
        status = fcntl.ioctl(owned, 0x2285, hdr, True)
        # Conservatively refuse sense/status/residual anomalies; do not infer
        # SAT or USB physical identity from a successful command response.
        if status != 0 or any(hdr[64:76]) or struct.unpack_from("=I", hdr, 80)[0] != 0:
            raise OSError("SMART transport response unqualified")
        if data.raw[:2] in (b"\0\0", b"\xff\xff") or sum(data.raw) % 256:
            raise ValueError("SMART data revision/checksum unqualified")
        return data.raw


def _normalize_bound_health_payload(family, raw):
    """Decode only reviewed fixed 512-byte responses, not physical identity.

    NVMe offsets follow libnvme's nvme_smart_log; ATA attribute slots follow
    smartmontools ata_smart_attribute. Vendor-specific bytes stay in Raw.
    This pure parser does not confer collection or public export authority.
    """
    if type(raw) is not bytes or len(raw) != 512:
        return None
    if family == "NVME_HEALTH":
        if raw == bytes(512) or raw[0] & 0xc0 or raw[3] > 100 or raw[4] > 100:
            return None
        temp = int.from_bytes(raw[1:3], "little")
        counters = ("data_units_read", "data_units_written", "host_reads", "host_writes",
                    "controller_busy_minutes", "power_cycles", "power_on_hours",
                    "unsafe_shutdowns", "media_errors", "error_log_entries")
        return {"scope": "controller-wide-reported-health-log", "state": "PARTIAL" if temp in (0, 65535) else "OBSERVED",
                "critical_warning_bits": raw[0], "composite_temperature_kelvin": temp if temp not in (0, 65535) else None,
                "available_spare_percent": raw[3], "spare_threshold_percent": raw[4], "percentage_used": raw[5],
                "reported_counters": {key: int.from_bytes(raw[32+i*16:48+i*16], "little") for i, key in enumerate(counters)},
                "physical_identity_verified": False, "overall_health_verified": False}
    if family == "ATA_SAT_SMART":
        if raw[:2] in (b"\0\0", b"\xff\xff") or sum(raw) % 256:
            return None
        attrs, seen = [], set()
        for i in range(2, 362, 12):
            entry = raw[i:i+12]
            number = entry[0]
            if not number:
                continue
            if number in seen or number == 255:
                return None
            seen.add(number)
            attrs.append({"id": number, "reported_flags": int.from_bytes(entry[1:3], "little"),
                          "reported_current": entry[3], "reported_worst": entry[4]})
        return {"scope": "reported-ata-smart-attribute-table", "state": "OBSERVED" if attrs else "PARTIAL",
                "reported_revision": int.from_bytes(raw[:2], "little"), "attributes": attrs,
                "vendor_raw_values_interpreted": False, "threshold_status_verified": False,
                "physical_identity_verified": False, "overall_health_verified": False}
    return None


def _usb_tree_observation(text):
    """Count observed USB interfaces only; never infer a disk-to-bridge join."""
    lines = text.splitlines()
    if not 1 <= len(lines) <= 1000:
        return None
    root = re.compile(r"/: +Bus +[0-9]{1,3}\.Port +[0-9]{1,3}: +Dev +[0-9]{1,3}, +Class=root_hub, +Driver=[A-Za-z0-9_/-]+, +[0-9]+(?:\.[0-9]+)?M")
    child = re.compile(r" *\|__ +Port +[0-9]{1,3}: +Dev +[0-9]{1,3}, +If +[0-9]{1,3}, +Class=([A-Za-z0-9 _/-]+), +Driver=([A-Za-z0-9_/\[\]-]*), +[0-9]+(?:\.[0-9]+)?M")
    roots = interfaces = mass = uas = storage = 0
    for line in lines:
        if root.fullmatch(line):
            roots += 1
            continue
        match = child.fullmatch(line)
        if not roots or not match:
            return None
        interfaces += 1
        if match[1] == "Mass Storage":
            mass += 1
            uas += int(match[2] == "uas")
            storage += int(match[2] == "usb-storage")
    return {"root_hub_rows": roots, "interface_rows": interfaces, "mass_storage_interface_rows": mass,
            "uas_interface_rows": uas, "usb_storage_interface_rows": storage,
            "disk_attachment_verified": False, "evidence_id": "usb-tree"}


def _health_route_disposition(candidate, state):
    """Reported transport is not an execution or power-safety permit."""
    if state != "INSTANCE_MATCHED":
        return "INSTANCE_UNQUALIFIED"
    family, transport = candidate["candidate_family"], candidate["transport"]
    if family == "USB_BRIDGE" and transport == "usb":
        return "USB_MEDIA_AND_BRIDGE_UNVERIFIED"
    if family == "NVME_HEALTH" and transport == "nvme":
        return "NVME_CONTROLLER_AND_POWER_UNVERIFIED"
    if family == "ATA_SCSI_SMART" and transport in ("ata", "sata"):
        return "SAT_TRANSPORT_AND_POWER_UNVERIFIED"
    return "TRANSPORT_ROUTE_UNREVIEWED"


def _host_identity_detail(fd, verdict, candidates):
    states, coverage, values = dict(verdict["outcomes"]), {}, {}
    for op in HOST_IDENTITY_REGISTRY:
        state = states.get(op, "NOT_ATTEMPTED")
        if state == "SUCCESS":
            info = verdict["sealed_evidence"][op]["stdout"]
            if info["bytes"] > PARSE_CAP:
                state = "DEFERRED_SIZE_LIMIT"
            else:
                raw = _verified_stdout(fd, op, info, verdict)
                try:
                    text = raw.decode("utf-8", errors="strict")
                    if op.startswith("device-boot-"):
                        value = text.strip()
                        if not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", value) or value == "00000000-0000-0000-0000-000000000000":
                            value = None
                    elif op.startswith("device-instance-"):
                        value = _kernel_disk_snapshot(json.loads(text, object_pairs_hook=_unique_pairs,
                            parse_constant=_invalid_constant, parse_float=_finite_float))
                    else:
                        value = _usb_tree_observation(text)
                    if value is None:
                        raise ValueError("Unqualified identity observation")
                    values[op] = value
                    state = "OBSERVED"
                except (ValueError, UnicodeError, RecursionError):
                    state = "PARSE_FAILED"
        coverage[op] = state
    boot_before, boot_after = (values.get("device-boot-" + phase) for phase in ("before", "after"))
    boot_match = boot_before == boot_after if boot_before is not None and boot_after is not None else None
    before, after = (values.get("device-instance-" + phase) for phase in ("before", "after"))
    rows = []
    for candidate in candidates or []:
        name = candidate["reported_name"]
        left = before.get(name) if before is not None else None
        right = after.get(name) if after is not None else None
        state = "IDENTITY_UNVERIFIED"
        if boot_match is False or (before is not None and after is not None and left != right):
            state = "IDENTITY_CHANGED"
        elif (boot_match is True and left is not None and left == right and
              left[2] == candidate["transport"] and candidate["state"] == "IDENTITY_GUARD_REQUIRED"):
            state = "INSTANCE_MATCHED"
        rows.append({"disk_row_index": candidate["disk_row_index"], "reported_name": name,
                     "state": state, "health_route_disposition": _health_route_disposition(candidate, state),
                     "media_identity_verified": False, "execution_bound": False,
                     "execution_authorized": False,
                     "evidence_ids": ["host-block-transport", "device-boot-before", "device-instance-before",
                                      "device-instance-after", "device-boot-after"]})
    return {"source_states": coverage, "boot_observation_matches": boot_match,
            "source_inventory_available": candidates is not None, "instance_rows": rows,
            "usb": values.get("usb-tree"), "physical_identity_verified": False,
            "scope": "two-passive-kernel-snapshots-not-execution-or-media-binding"}


def _host_control_detail(fd, verdict):
    """Private declaration/observed metadata; not activation or restore evidence."""
    from .admin_readonly_runtime import _platform
    from .storage_plugin_assurance import TYPES, STORAGE
    from .metrics import disk_metrics
    states, values, coverage = dict(verdict["outcomes"]), {}, {}
    for op in HOST_CONTROL_REGISTRY:
        state = states.get(op, "NOT_ATTEMPTED")
        if state == "SUCCESS":
            info = verdict["sealed_evidence"][op]["stdout"]
            if info["bytes"] > PARSE_CAP:
                state = "DEFERRED_SIZE_LIMIT"
            else:
                raw = _verified_stdout(fd, op, info, verdict)
                try:
                    text = raw.decode("utf-8", errors="strict")
                    values[op] = (json.loads(text, object_pairs_hook=_unique_pairs,
                        parse_constant=_invalid_constant, parse_float=_finite_float)
                        if op.startswith("pve-") or op == "host-block-transport" else text)
                    state = "OBSERVED"
                except (ValueError, UnicodeError, RecursionError):
                    state = "PARSE_FAILED"
        coverage[op] = state
    platform = _platform(values.get("host-os-release"), values.get("host-platform"))
    for op in ("host-platform", "host-os-release"):
        if coverage[op] == "OBSERVED" and platform["status"] != "observed":
            coverage[op] = "PARTIAL"
    nodes, stores, jobs = (_control_rows(values.get(op), key, cap) for op, key, cap in (
        ("pve-nodes", "node", 256), ("pve-storage-config", "storage", 1024), ("pve-backup-jobs", "id", 500)))
    for op, rows in (("pve-nodes", nodes), ("pve-storage-config", stores), ("pve-backup-jobs", jobs)):
        if coverage[op] == "OBSERVED" and rows is None:
            coverage[op] = "PARSE_FAILED"
    def flag(value):
        return True if type(value) in (bool, int, str) and value in (True, 1, "1") else False if type(value) in (bool, int, str) and value in (False, 0, "0") else None
    node_status = values.get("pve-node-status")
    status = None
    if type(node_status) is dict:
        cpuinfo = node_status.get("cpuinfo")
        cpu_count = cpuinfo.get("cpus") if type(cpuinfo) is dict else None
        uptime = node_status.get("uptime")
        status = {"logical_cpus": cpu_count if type(cpu_count) is int and 0 < cpu_count < 1000000 else None,
                  "uptime_seconds": uptime if type(uptime) is int and 0 <= uptime < 2**63 else None}
        for key in ("memory", "swap", "rootfs"):
            obj = node_status.get(key)
            total = obj.get("total") if type(obj) is dict else None
            used = obj.get("used") if type(obj) is dict else None
            status[key] = ({"total_bytes": total, "used_bytes": used} if type(total) is int and type(used) is int and 0 <= used <= total < 2**63 else None)
    if coverage["pve-node-status"] == "OBSERVED" and (status is None or any(v is None for v in status.values())):
        coverage["pve-node-status"] = "PARTIAL" if status and any(v is not None for v in status.values()) else "PARSE_FAILED"
    store_names = {row["storage"] for row in stores} if stores is not None else None
    content_types = {"images", "rootdir", "vztmpl", "iso", "backup", "snippets", "import", "none"}
    def contents(row):
        value = row.get("content")
        if type(value) is not str or len(value) > 512:
            return None
        items = [item.strip() for item in value.split(",")]
        return sorted(set(items)) if items and all(item in content_types for item in items) else None
    storage_rows = [{"storage": row["storage"], "plugin": row["type"] if type(row.get("type")) is str and row["type"] in TYPES else "unknown",
                     "disabled": flag(row.get("disable")), "shared": flag(row.get("shared")), "content": contents(row),
                     "activation_verified": False} for row in stores] if stores is not None else []
    def job_storage(row):
        value = row.get("storage")
        return value if type(value) is str and STORAGE.fullmatch(value) else None
    backup_rows = [{"job_id": row["id"], "enabled": flag(row.get("enabled")), "all_guests_declared": flag(row.get("all")),
                    "storage": job_storage(row), "storage_config_reference_observed": (job_storage(row) in store_names if store_names is not None and job_storage(row) is not None else None),
                    "schedule": row["schedule"] if type(row.get("schedule")) is str and re.fullmatch(r"[A-Za-z0-9 :.,*/+~-]{1,128}", row["schedule"]) else None,
                    "inclusion_or_restore_verified": False} for row in jobs] if jobs is not None else []
    mount_text = None
    if states.get("host-mountinfo") == "SUCCESS":
        info = verdict["sealed_evidence"]["host-mountinfo"]["stdout"]
        if info["bytes"] <= PARSE_CAP:
            try:
                mount_text = _verified_stdout(fd, "host-mountinfo", info, verdict).decode("utf-8", errors="strict")
            except UnicodeError:
                pass
    mount_observation = _storage_mount_observations(stores, mount_text)
    mount_rows = mount_observation.pop("rows")
    block = values.get("host-block-transport")
    candidates = _device_probe_candidates(block)
    disks, omitted_disks = [], None
    if _validated_block_tree(block):
        try:
            reported = [row["name"] for row in block["blockdevices"] if row["type"] == "disk"]
            if len(reported) != len(set(reported)):
                raise ValueError("Duplicate reported disk path")
            records = {"lsblk": {"id": "host-block-transport", "status": "ok", "truncated": False, "_stdout": json.dumps(block, allow_nan=False)}}
            disks = disk_metrics(records)
            if any(type(row.get("transport")) is not str or row["transport"] not in ("usb", "sata", "sas", "nvme", "ata", "scsi", "virtio", "unknown") for row in disks):
                raise ValueError("Unreviewed transport")
            omitted_disks = len(reported) - len(disks)
            if omitted_disks:
                coverage["host-block-transport"] = "PARTIAL"
        except (ValueError, TypeError, OverflowError, KeyError, RecursionError):
            coverage["host-block-transport"] = "PARSE_FAILED"
            disks = []
    elif coverage["host-block-transport"] == "OBSERVED":
        coverage["host-block-transport"] = "PARSE_FAILED"
    return {"scope": "private-observed-platform-device-and-pve-configuration-only", "source_states": coverage,
            "platform": platform, "node_status": status, "unsupported_top_level_disk_rows": omitted_disks,
            "storage_mount_observation": mount_observation,
            "observations": {"control": {"nodes": [{"node": row["node"], "state": row.get("status") if row.get("status") in ("online", "offline") else "unknown"} for row in nodes] if nodes is not None else [],
                                         "storage": storage_rows, "backup_jobs": backup_rows, "reported_disks": disks,
                                         "storage_mount_rows": mount_rows,
                                         "storage_backing_labels": _storage_backing_label_observation(stores, block, mount_text),
                                         "device_probe_candidates": candidates}},
            "physical_identity_verified": False, "storage_activation_verified": False,
            "backup_restore_verified": False, "full_inventory_verified": False}


def _analyze_local(path):
    verdict = verify_local(path)
    if verdict["schema"] == SCHEMA_GUEST:
        return analyze_guest_local(path, verdict=verdict)
    fd = _private_dir(path)
    try:
        rows, pages = [], {}
        for op, state in verdict["outcomes"]:
            evidence = verdict["sealed_evidence"].get(op, {})
            row = {"operation": op, "collection_state": state,
                   "normalization_state": "UNKNOWN", "top_level_records_observed": None,
                   "evidence": evidence}
            if state == "SUCCESS":
                if op in ADAPTIVE_PAGE_IDS and evidence["stdout"]["bytes"] <= PARSE_CAP:
                    pages[op] = _verified_stdout(fd, op, evidence["stdout"], verdict)
                if op not in JSON_ROWS:
                    row["normalization_state"] = "DEFERRED"
                elif verdict["schema"] == SCHEMA_V2 and JSON_ROWS[op] is None:
                    try:
                        row["top_level_records_observed"] = _array_count(_segment_chunks(
                            fd, op + ".stdout", evidence["stdout"], verdict["segment_bytes"], MAX_RAW, set()))
                    except _RowParseLimit:
                        row["normalization_state"] = "DEFERRED_SIZE_LIMIT"
                    except (ValueError, UnicodeError, RecursionError):
                        row["normalization_state"] = "PARSE_FAILED"
                    else:
                        row["normalization_state"] = "OBSERVED"
                elif evidence["stdout"]["bytes"] > PARSE_CAP:
                    row["normalization_state"] = "DEFERRED_SIZE_LIMIT"
                else:
                    raw = _verified_stdout(fd, op, evidence["stdout"], verdict)
                    if (len(raw) != evidence["stdout"]["bytes"] or
                            hashlib.sha256(raw).hexdigest() != evidence["stdout"]["sha256"]):
                        raise LocalAuditError("Evidence changed before normalization")
                    try:
                        row["top_level_records_observed"] = _observed_rows(raw, JSON_ROWS[op])
                    except (ValueError, UnicodeError, RecursionError):
                        row["normalization_state"] = "PARSE_FAILED"
                    else:
                        row["normalization_state"] = "OBSERVED"
            rows.append(row)
        domain_detail = _host_domain_detail(fd, verdict) if _host_domain_plan([op for op, _ in verdict["outcomes"]]) else None
        inventory_detail = _host_inventory_detail(fd, verdict) if _host_inventory_plan([op for op, _ in verdict["outcomes"]]) else None
        control_detail = _host_control_detail(fd, verdict) if _host_control_plan([op for op, _ in verdict["outcomes"]]) else None
        if control_detail is not None:
            summary, task_rows = _local_backup_observations(pages, verdict["page_window"],
                _backup_page_ids([op for op, _ in verdict["outcomes"]]), verdict["stop_reason"])
            control_detail["backup_task_index"] = {**summary, "page_coverage": _backup_page_coverage(pages, verdict)}
            control_detail["observations"]["control"]["backup_tasks"] = task_rows
            if _task_detail_plan([op for op, _ in verdict["outcomes"]]):
                sample, detail_rows = _task_detail_observations(fd, verdict)
                control_detail["backup_task_detail"] = sample
                control_detail["observations"]["control"]["backup_task_details"] = detail_rows
            personal = _host_personal_plan([op for op, _ in verdict["outcomes"]])
            mounted = _personal_backup_plan([op for op, _ in verdict["outcomes"]])
            control_detail["live_route_limits"] = {
                "device_health": "GUARDED_INTERNAL_HEALTH_BEST_EFFORT" if personal else "NO_REVIEWED_POWER_SAFE_LIVE_ROUTE",
                "backup_artifacts": ("OPT_IN_MOUNTED_METADATA_MAY_WAKE" if mounted else "SEALED_ARTIFACT_PLAN_PRESENT" if
                    _host_artifact_plan([op for op, _ in verdict["outcomes"]]) else
                    "NO_REVIEWED_LIVE_BACKING_OR_POWER_ROUTE"),
                "remote_backend": "NOT_REQUESTED_BY_LOCAL_PROFILE",
                "scope": "coverage-limits-not-negative-health-or-backup-findings"}
            if personal:
                inventory_detail["personal_host"] = _personal_host_detail(fd, verdict)
            if mounted or _host_artifact_plan([op for op, _ in verdict["outcomes"]]):
                summary, artifact_rows = _storage_artifact_report(fd, verdict)
                control_detail["backup_artifact_inventory"] = summary
                control_detail["observations"]["control"]["backup_artifact_stores"] = artifact_rows
                if _task_detail_plan([op for op, _ in verdict["outcomes"]]):
                    control_detail["observations"]["control"]["backup_archive_label_relations"] = _sealed_backup_archive_relations(fd, verdict, detail_rows)
            if _host_identity_plan([op for op, _ in verdict["outcomes"]]):
                identity = _host_identity_detail(fd, verdict, control_detail["observations"]["control"]["device_probe_candidates"])
                control_detail["observations"]["control"]["kernel_identity_rows"] = identity.pop("instance_rows")
                control_detail["kernel_identity"] = identity
    finally:
        os.close(fd)
    if verify_local(path) != verdict:
        raise LocalAuditError("Run changed during normalization")
    return {"schema": REPORT_SCHEMA, "private_only": True,
            "integrity_verified": verdict["integrity_verified"], "complete": verdict["complete"],
            "stop_reason": verdict["stop_reason"], "execution_mode": verdict["execution_mode"],
            "source_observed_sha256": verdict["source_observed_sha256"],
            "analysis_source_sha256": _source_digest(), "parse_cap_bytes": PARSE_CAP,
            "operations": rows, "scope": "initial-coverage-not-health-or-full-inventory",
            "full_inventory_verified": False,
            **({"host_domain_detail": domain_detail} if domain_detail is not None else {}),
            **({"host_inventory_detail": inventory_detail} if inventory_detail is not None else {}),
            **({"host_control_detail": control_detail} if control_detail is not None else {}),
            **({"allocations": verdict["allocations"]} if verdict["schema"] == SCHEMA_V2 else {}),
            **({"pagination": _assess_pages(pages, verdict["page_window"], _backup_page_ids([op for op, _ in verdict["outcomes"]]),
                verdict["stop_reason"])} if verdict.get("page_window") is not None else {})}


def write_local_report(path, output):
    """Write a private derived report into a new disjoint owner-only directory."""
    raw, base = Path(path), Path(output)
    if raw.is_relative_to(base) or base.is_relative_to(raw):
        raise LocalAuditError("Report output must be separate from raw run")
    with _raw_inputs(raw) as check:
        report = analyze_local(raw)
        if report["schema"] == GUEST_REPORT_SCHEMA:
            return _write_guest_report(raw, base, report, check=check)
        return _write_local_documents(base, "report", _host_report_documents(report), check_inputs=check)


def verify_local_report(path, raw, *, personal_status=False, coverage_summary=False):
    """Recompute a private host coverage report, including explicit partial raw."""
    with _raw_inputs(raw) as check:
        before = verify_local(raw)
        if before["schema"] == SCHEMA_GUEST:
            result = verify_local_guest_report(path, raw)
            check()
            return result
        report = analyze_local(raw)
        fd = _private_dir(path)
        try:
            snapshot = _file_snapshot(fd)
            expected = set()
            for name, doc in _host_report_documents(report):
                expected.add(name)
                if name not in snapshot or _read_blob(fd, name, META_CAP, metadata=True) != _metadata_bytes(doc):
                    raise LocalAuditError("Host report differs from raw-derived projection")
            if set(snapshot) != expected or Path(path).name.startswith("pending-"):
                raise LocalAuditError("Host report layout changed")
            if verify_local(raw) != before:
                raise LocalAuditError("Raw changed during report verification")
            check()
            _finish_snapshot(path, fd, snapshot)
            return {"projection_verified": True, "raw_integrity_verified": before["integrity_verified"],
                    "full_inventory_verified": False,
                    **({"personal_outcome": _personal_audit_outcome(report, None)} if personal_status else {}),
                    **({"personal_coverage": _personal_coverage_summary(report, None)} if coverage_summary else {})}
        finally:
            os.close(fd)


def write_local_safe_bundle(path, output):
    """Explicit minimized coverage and typed guest inventory, no raw/free text."""
    raw, base = Path(path), Path(output)
    if raw.is_relative_to(base) or base.is_relative_to(raw):
        raise LocalAuditError("Safe output must be separate from raw run")
    with _raw_inputs(raw) as check:
        verdict = verify_local(raw)
        if not verdict["integrity_verified"] or verdict.get("session_cleanup") == "PENDING_ACTIVE_CONTEXT":
            raise LocalAuditError("Unsealed raw run cannot be exported")
        if verdict["schema"] == SCHEMA_GUEST:
            return _write_guest_safe(raw, base, verdict, check=check)
        doc = _host_safe_document(raw, verdict, os.urandom(32))
        return _write_local_documents(base, "safe", (("safe-coverage.json", doc),), check_inputs=check)


def _host_safe_document(raw, verdict, secret):
    from .privacy_projection import token
    # Construct rather than redact: only fixed operation/state enums and a
    # per-export pseudonym. Never include path, argv, raw hashes or data.
    rows = [{"operation": op, "state": state} for op, state in verdict["outcomes"]]
    doc = {"schema": "pve-deepaudit-local-safe-coverage-v1", "run_ref": token(secret, "local-run", raw.name),
           "scope": "coverage-and-minimized-guest-inventory", "raw_included": False,
           "planned_commands_succeeded": verdict["complete"], "full_inventory_verified": False,
           "operations": rows, "guest_inventory": _safe_guest_inventory(raw, verdict, secret)}
    _validate_safe_coverage(doc)
    if verify_local(raw) != verdict:
        raise LocalAuditError("Run changed before export")
    return doc


def _safe_guest_inventory(raw, verdict, secret):
    from .privacy_projection import token
    states = dict(verdict["outcomes"])
    if states.get("pve-guests") != "SUCCESS":
        return {"state": "UNKNOWN" if "pve-guests" in states else "NOT_ATTEMPTED", "rows": []}
    info = verdict["sealed_evidence"]["pve-guests"]["stdout"]
    if info["bytes"] > 120000:
        return {"state": "DEFERRED_SIZE_LIMIT", "rows": []}
    fd = _private_dir(raw)
    try:
        payload = _verified_stdout(fd, "pve-guests", info, verdict)
    finally:
        os.close(fd)
    if len(payload) != info["bytes"] or hashlib.sha256(payload).hexdigest() != info["sha256"]:
        raise LocalAuditError("Guest evidence changed before export")
    try:
        text = payload.decode("utf-8", errors="strict")
        source = json.loads(text, object_pairs_hook=_unique_pairs, parse_constant=_invalid_constant, parse_float=_finite_float)
        if type(source) is dict and set(source) == {"data"}:
            source = source["data"]
        if type(source) is not list or len(source) > 4096 or any(type(row) is not dict for row in source):
            raise LocalAuditError("Guest safe projection failed")
        # Validate every structural identifier before the count deferral. A
        # duplicate selector is ambiguous even when no rows will be exported.
        # The raw byte limit above is intentionally retained. Avoid re-encoding
        # unused private fields or invoking the legacy name projector.
        seen = set()
        structural = []
        for row in source:
            vmid = row.get("vmid")
            if (row.get("type") not in ("qemu", "lxc") or
                    type(vmid) not in (int, str) or
                    not re.fullmatch(r"[1-9][0-9]{2,8}", str(vmid))):
                raise LocalAuditError("Guest safe projection failed")
            vmid = str(vmid)
            # Match the Local authoritative inventory's reported-identity
            # consistency gate. A contradictory optional resource ID cannot
            # qualify a guest pseudonym; the raw value is never published.
            if row.get("id") not in (None, row["type"] + "/" + vmid):
                raise LocalAuditError("Conflicting guest identifier")
            if vmid in seen:
                raise LocalAuditError("Duplicate guest identifier")
            seen.add(vmid)
            structural.append((vmid, row["type"], row.get("status") if row.get("status") in
                               ("running", "stopped", "paused", "suspended") else "unknown"))
        if len(structural) > 256:
            return {"state": "DEFERRED_SIZE_LIMIT", "rows": []}
        rows = [{"guest_ref": token(secret, "local-guest-id", vmid),
                 "type": kind, "state": state} for vmid, kind, state in structural]
    except (ValueError, TypeError, KeyError, UnicodeError, RecursionError):
        raise LocalAuditError("Guest safe projection failed") from None
    return {"state": "OBSERVED", "rows": rows}


def _validate_safe_coverage(doc):
    if (type(doc) is not dict or set(doc) != {"schema", "run_ref", "scope", "raw_included", "planned_commands_succeeded", "full_inventory_verified", "operations", "guest_inventory"} or
            doc["schema"] != "pve-deepaudit-local-safe-coverage-v1" or doc["scope"] != "coverage-and-minimized-guest-inventory" or
            doc["raw_included"] is not False or doc["full_inventory_verified"] is not False or type(doc["planned_commands_succeeded"]) is not bool or
            type(doc["run_ref"]) is not str or not re.fullmatch(r"[0-9a-f]{32}", doc["run_ref"]) or
            type(doc["operations"]) is not list or not doc["operations"]):
        raise LocalAuditError("Unsafe coverage document")
    rows = doc["operations"]
    for row in rows:
        if (type(row) is not dict or set(row) != {"operation", "state"} or type(row["operation"]) is not str or
                type(row["state"]) is not str or row["state"] not in STATES | {"NOT_ATTEMPTED"}):
            raise LocalAuditError("Unsafe coverage row")
    _validate_plan([row["operation"] for row in rows], v2=True)
    stopped = False
    for row in rows:
        if stopped and row["state"] != "NOT_ATTEMPTED":
            raise LocalAuditError("Safe coverage contradicts stop sequence")
        stopped = row["state"] in UNCERTAIN or row["state"] == "NOT_ATTEMPTED"
    if doc["planned_commands_succeeded"] != all(row["state"] == "SUCCESS" for row in rows):
        raise LocalAuditError("Unsafe coverage completeness")
    inv = doc["guest_inventory"]
    if (type(inv) is not dict or set(inv) != {"state", "rows"} or
            inv["state"] not in ("OBSERVED", "UNKNOWN", "NOT_ATTEMPTED", "DEFERRED_SIZE_LIMIT") or
            type(inv["rows"]) is not list or len(inv["rows"]) > 256 or
            (inv["state"] != "OBSERVED" and inv["rows"])):
        raise LocalAuditError("Unsafe guest inventory")
    guest_state = dict((row["operation"], row["state"]) for row in rows).get("pve-guests")
    expected = {"OBSERVED", "DEFERRED_SIZE_LIMIT"} if guest_state == "SUCCESS" else {"UNKNOWN"} if guest_state is not None else {"NOT_ATTEMPTED"}
    if inv["state"] not in expected:
        raise LocalAuditError("Guest coverage contradiction")
    seen = set()
    for row in inv["rows"]:
        if (type(row) is not dict or set(row) != {"guest_ref", "type", "state"} or
                type(row["guest_ref"]) is not str or not re.fullmatch(r"[0-9a-f]{32}", row["guest_ref"]) or row["guest_ref"] in seen or
                row["type"] not in ("lxc", "qemu") or row["state"] not in ("running", "stopped", "paused", "suspended", "unknown")):
            raise LocalAuditError("Unsafe guest row")
        seen.add(row["guest_ref"])


def verify_local_safe_bundle(path):
    fd = _private_dir(path)
    try:
        snapshot = _file_snapshot(fd)
        if set(snapshot) != {"safe-coverage.json"} or Path(path).name.startswith("pending-"):
            raise LocalAuditError("Unexpected safe export layout")
        doc = _meta(fd, "safe-coverage.json")
        if type(doc) is dict and doc.get("schema") in (GUEST_SAFE_SCHEMA, GUEST_SAFE_SCHEMA_V2, GUEST_SAFE_SCHEMA_V3, GUEST_SAFE_SCHEMA_V4, GUEST_SAFE_SCHEMA_V5):
            _validate_guest_safe(doc)
        else:
            _validate_safe_coverage(doc)
        _finish_snapshot(path, fd, snapshot)
        return doc
    finally:
        os.close(fd)


def qga_transport_state(raw, *, encoding="pve-text"):
    """Inspect persisted QGA completion envelope, never decode or execute it."""
    if type(raw) is not bytes or len(raw) > PARSE_CAP or encoding not in ("pve-text", "qga-base64"):
        return "UNKNOWN"
    try:
        text = raw.decode("utf-8", errors="strict")
        doc = json.loads(text, object_pairs_hook=_unique_pairs, parse_constant=_invalid_constant, parse_float=_finite_float)
    except (ValueError, UnicodeError, RecursionError):
        return "UNKNOWN"
    if type(doc) is not dict or type(doc.get("exited")) not in (bool, int) or doc["exited"] != 1:
        return "UNKNOWN"
    if any(type(doc.get(k)) not in (bool, int) or doc[k] not in (0, 1) for k in ("out-truncated", "err-truncated")):
        return "UNKNOWN"
    if (set(doc) - {"exited", "exitcode", "signal", "out-data", "err-data", "out-truncated", "err-truncated", "pid"} or
            type(doc.get("exitcode")) is not int or not 0 <= doc["exitcode"] <= 255 or "signal" in doc):
        return "UNKNOWN"
    # Validate optional fields before classifying even failed/truncated
    # completions. QAPI GuestExecStatus types and the PVE text conversion do
    # not allow objects, null or numbers in stdout/stderr. A malformed
    # completion cannot qualify the next operation on the affected route.
    if "pid" in doc and (type(doc["pid"]) is not int or not 0 < doc["pid"] < 2**63):
        return "UNKNOWN"
    for field in ("out-data", "err-data"):
        if field not in doc:
            continue
        if type(doc[field]) is not str:
            return "UNKNOWN"
        try:
            doc[field].encode("utf-8", errors="strict")
            if encoding == "qga-base64":
                # A truncated byte stream may end mid-character. Validate
                # the transport encoding, not the completeness of its text.
                base64.b64decode(doc[field], validate=True)
        except (ValueError, UnicodeError):
            return "UNKNOWN"
    if doc["out-truncated"] or doc["err-truncated"]:
        return "GUEST_OUTPUT_TRUNCATED"
    from .admin_readonly_projection import decode_qga_completion
    try:
        result = decode_qga_completion(text, encoding=encoding)
    except (ValueError, UnicodeError, RecursionError):
        return "UNKNOWN"
    return {"observed": "SUCCESS", "unavailable": "COMMAND_FAILED"}.get(result["status"], "UNKNOWN")


def guest_route_candidate(nodes, resources, node, vmid, operation, capabilities=frozenset()):
    """Reuse reviewed typed discovery/argv builders; no live transport authority.

    Caller-supplied observations are not authenticated or an incarnation proof.
    The future executor must bind raw config/status pre/post guards and persist
    each command. This helper cannot execute anything.
    """
    from .admin_readonly_runtime import (project_authoritative_inventory, fixed_lxc_argv,
                                         fixed_qga_argv, _registered_admin_argv)
    from .admin_readonly_projection import plan_admin_routes
    routes = plan_admin_routes(project_authoritative_inventory(nodes, resources, local_node=node))
    target = next((row for row in routes if row["vmid"] == vmid), None)
    if target is None:
        return {"state": "UNKNOWN", "argv": None}
    if target["state"] == "stopped":
        return {"state": "GUEST_STOPPED", "argv": None}
    if target["reason"] != "candidate-only":
        return {"state": "ACCESS_UNAVAILABLE", "argv": None}
    try:
        argv = fixed_lxc_argv(target, operation) if target["route"] == "pct" else fixed_qga_argv(target, operation, capabilities)
    except ValueError:
        return {"state": "UNSUPPORTED", "argv": None}
    if not _registered_admin_argv(argv):
        raise LocalAuditError("Unregistered guest candidate")
    return {"state": "CANDIDATE_ONLY", "argv": argv}


# UC local guest execution is deliberately separate from signed legacy runtime.
# All commands, including discovery and target guards, pass through the same
# segmented capture and durable start/result contract. No guest-side files.
GUEST_REPORT_SCHEMA = "pve-deepaudit-local-guest-report-v1"
GUEST_SAFE_SCHEMA = "pve-deepaudit-local-guest-safe-v1"
GUEST_SAFE_SCHEMA_V2 = "pve-deepaudit-local-guest-safe-v2"
GUEST_SAFE_SCHEMA_V3 = "pve-deepaudit-local-guest-safe-v3"
GUEST_SAFE_SCHEMA_V4 = "pve-deepaudit-local-guest-safe-v4"
GUEST_SAFE_SCHEMA_V5 = "pve-deepaudit-local-guest-safe-v5"
GUEST_OBSERVATION_STATES = frozenset({"OBSERVED", "PARTIAL", "UNKNOWN", "NOT_ATTEMPTED",
    "GUEST_STOPPED", "ACCESS_UNAVAILABLE", "DEFERRED_TARGET_LIMIT", "TARGET_CHANGED", "NOT_APPLICABLE",
    "GUEST_OUTPUT_TRUNCATED", "OUTPUT_TRUNCATED", "DEFERRED_SIZE_LIMIT", "COMMAND_FAILED",
    "TOOL_MISSING", "TIMEOUT", "UNSUPPORTED", "STORAGE_LIMIT", "PARSE_FAILED", "DEADLINE_NOT_STARTED"})


def _guest_routes(plan):
    from .admin_readonly_projection import plan_admin_routes
    if (type(plan) is not dict or set(plan) - {"partition_profile", "metadata_profile", "schedule", "qga_metadata_profile", "runtime_profile", "appliance_profile"} !=
            {"node", "inventory", "origin_run", "origin_inventory_sha256"} or
            ("metadata_profile" in plan and plan["metadata_profile"] != GUEST_METADATA_PROFILE) or
            ("partition_profile" in plan and plan["partition_profile"] != PARTITION_PROFILE) or
            ("qga_metadata_profile" in plan and (plan["qga_metadata_profile"] != QGA_DIRECT_PROFILE or
                plan.get("metadata_profile") != GUEST_METADATA_PROFILE)) or
            ("runtime_profile" in plan and (plan["runtime_profile"] != GUEST_RUNTIME_PROFILE or
                plan.get("qga_metadata_profile") != QGA_DIRECT_PROFILE)) or
            ("appliance_profile" in plan and (plan["appliance_profile"] != GUEST_APPLIANCE_PROFILE or plan.get("runtime_profile") != GUEST_RUNTIME_PROFILE)) or
            type(plan["node"]) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}", plan["node"]) or
            type(plan["origin_run"]) is not str or not re.fullmatch(r"run-[0-9a-f]{32}", plan["origin_run"]) or
            not _is_sha(plan["origin_inventory_sha256"]) or type(plan["inventory"]) is not list or
            len(plan["inventory"]) > 256):
        raise LocalAuditError("Invalid guest inventory plan")
    if "schedule" in plan:
        _validate_guest_schedule(plan)
    for row in plan["inventory"]:
        if (type(row) is not dict or set(row) != {"type", "vmid", "status", "lock"} or
                row["type"] not in ("lxc", "qemu") or type(row["vmid"]) is not str or
                not re.fullmatch(r"[1-9][0-9]{2,8}", row["vmid"]) or
                row["status"] not in ("running", "stopped", "paused", "suspended", "unknown") or
                row["lock"] not in (None, "locked")):
            raise LocalAuditError("Invalid guest inventory row")
    if plan["inventory"] != sorted(plan["inventory"], key=lambda row: int(row["vmid"])):
        raise LocalAuditError("Unordered guest inventory")
    return plan_admin_routes(plan["inventory"])


def _validate_guest_schedule(plan):
    schedule = plan.get("schedule")
    if (type(schedule) is not dict or set(schedule) != {"profile", "timeout", "whole_timeout", "total_bytes"} or
            schedule["profile"] not in (GUEST_FAIR_PROFILE, GUEST_DYNAMIC_PROFILE) or plan.get("metadata_profile") != GUEST_METADATA_PROFILE):
        raise LocalAuditError("Invalid budget guest schedule")
    _limits(schedule["timeout"], schedule["whole_timeout"], 1, schedule["total_bytes"], 0, v2=True)


def _guest_schedule_binding(plan, timeout, whole_timeout, total_bytes):
    if "schedule" in plan:
        _validate_guest_schedule(plan)
        if plan["schedule"] != {"profile": plan["schedule"]["profile"], "timeout": timeout,
                "whole_timeout": whole_timeout, "total_bytes": total_bytes}:
            raise LocalAuditError("Guest schedule contradicts manifest budget")


def _fair_guest_admission(plan, routes):
    """Deterministic admission; estimates are not execution or completeness proof.

    Reserve a nominal configuration slot for every discovered guest, then
    admit interior probe bundles in alternating type order. Existing actual
    byte/time/CPU/storage fences still dominate the estimate.
    """
    schedule = plan["schedule"]
    groups = {kind: [row for row in routes if row["type"] == kind and row["reason"] == "candidate-only"]
              for kind in ("lxc", "qemu")}
    kinds = sorted(groups, key=lambda kind: int(groups[kind][0]["vmid"]) if groups[kind] else 10**9)
    ordered = [groups[kind][i] for i in range(max(map(len, groups.values()), default=0))
               for kind in kinds if i < len(groups[kind])]
    selected, reasons = [], {}
    # Every unselected discovered guest retains a configuration operation.
    weight = operations = len(GUEST_DISCOVERY) + len(routes)
    has_qga = False
    for target in ordered:
        qga = target["type"] == "qemu"
        probes = len(_guest_probes(plan, target))
        added_weight = probes * (len(GUEST_PHASES) + 3) + int(qga) - 1
        added_operations = probes * len(GUEST_PHASES) + int(qga) - 1
        next_weight = weight + added_weight
        next_operations = operations + added_operations
        if qga and schedule["timeout"] < _guest_min_timeout((*RESOURCE_WRAPPER, "/usr/sbin/qm", "guest", "exec")):
            reason = "QGA_TIMEOUT_FLOOR"
        elif next_operations > GUEST_FAIR_MAX_OPERATIONS:
            reason = "PLAN_METADATA_BOUND"
        elif next_weight * (3 if has_qga or qga else 1) > schedule["whole_timeout"] * 9 // 10:
            reason = "TIME_ADMISSION_BUDGET"
        elif next_weight * GUEST_FAIR_MIN_BYTES_PER_WEIGHT > schedule["total_bytes"]:
            reason = "RAW_ADMISSION_BUDGET"
        else:
            selected.append(target)
            weight, operations = next_weight, next_operations
            has_qga = has_qga or qga
            reason = "ADMITTED"
        reasons[target["vmid"]] = reason
    return selected, reasons


def _dynamic_schedule(plan):
    return (type(plan) is dict and type(plan.get("schedule")) is dict and
            plan["schedule"].get("profile") == GUEST_DYNAMIC_PROFILE)


def _guest_candidate_groups(plan):
    routes = _guest_routes(plan)
    if "schedule" not in plan:
        return [r for r in routes if r["reason"] == "candidate-only"][:GUEST_LIMIT], []
    initial, reasons = _fair_guest_admission(plan, routes)
    if not _dynamic_schedule(plan):
        return initial, []
    # Preserve initial admission and external configuration slots. Only
    # estimates rejected for time/raw may be reconsidered, in the same
    # alternating kind order, without growing the sealed manifest at runtime.
    by_id = {r["vmid"]: r for r in routes}
    count = len(GUEST_DISCOVERY) + len(routes) - len(initial) + sum(
        len(_guest_probes(plan, t)) * len(GUEST_PHASES) + int(t["type"] == "qemu") for t in initial)
    reserve = []
    for vmid, reason in reasons.items():
        if reason not in ("TIME_ADMISSION_BUDGET", "RAW_ADMISSION_BUDGET"):
            continue
        target = by_id[vmid]
        extra = len(_guest_probes(plan, target)) * len(GUEST_PHASES) + int(target["type"] == "qemu")
        if count + extra <= GUEST_FAIR_MAX_OPERATIONS:
            reserve.append(target)
            count += extra
    return initial, reserve


def _guest_selected(plan):
    initial, reserve = _guest_candidate_groups(plan)
    return initial + reserve


def _guest_allocation_boundaries(plan, operations):
    if not _dynamic_schedule(plan):
        return ()
    initial, reserve = _guest_candidate_groups(plan)
    prefixes = {f"g{i:03d}-" for i in range(len(initial), len(initial) + len(reserve))}
    return tuple(i for i, op in enumerate(operations) if op[:5] in prefixes and
                 (i == 0 or operations[i-1][:5] != op[:5]))


def _allocation_window(operations, index, boundaries):
    end = next((i for i in boundaries if i > index), len(operations))
    return operations[index:end]


def _dynamic_route_reason(fd, plan, op):
    if not _dynamic_schedule(plan) or not op.startswith("g") or not re.fullmatch(r"g[0-9]{3}-.+", op):
        return None
    initial, reserve = _guest_candidate_groups(plan)
    index = int(op[1:4]) - len(initial)
    if not 0 <= index < len(reserve):
        return None
    target = reserve[index]
    probes = _guest_probes(plan, target)
    first = f"g{index + len(initial):03d}-{probes[0]}-pre-config"
    try:
        start = _meta(fd, first + ".start.json")
    except FileNotFoundError:
        return "REENTRY_NOT_ATTEMPTED"
    # First pre-config has weight one. Its replay-verified byte share
    # accounts for actual remaining raw, free space and the per-command cap.
    weight = len(probes) * (len(GUEST_PHASES) + 3) + int(target["type"] == "qemu")
    seconds = weight * (3 if target["type"] == "qemu" else 1)
    if start["remaining_ns_observed"] < seconds * 10**9:
        return "REENTRY_TIME_BUDGET"
    if start["allocated_bytes"] < GUEST_FAIR_MIN_BYTES_PER_WEIGHT:
        return "REENTRY_RAW_OR_STORAGE_BUDGET"
    return "READMITTED"


def _guest_probes(plan, target):
    base = ((*GUEST_PROBES[:3], *DEB_PAGES, *GUEST_PROBES[3:])
            if plan.get("partition_profile") == PARTITION_PROFILE and target["type"] == "qemu"
            else GUEST_PROBES)
    base = (*base, *GUEST_METADATA_PROBES) if plan.get("metadata_profile") == GUEST_METADATA_PROFILE else base
    if plan.get("runtime_profile") == GUEST_RUNTIME_PROFILE:
        base = (*base, GUEST_RUNTIME_PROBE)
    if plan.get("appliance_profile") == GUEST_APPLIANCE_PROFILE and target["type"] == "lxc":
        base = (*base, *GUEST_APPLIANCE_REGISTRY)
    return (*QGA_DIRECT_PROBES, *base) if target["type"] == "qemu" and plan.get("qga_metadata_profile") == QGA_DIRECT_PROFILE else base


def _guest_external_targets(plan):
    if plan.get("metadata_profile") != GUEST_METADATA_PROFILE:
        return []
    selected = {target["vmid"] for target in _guest_candidate_groups(plan)[0]}
    return [target for target in _guest_routes(plan) if target["vmid"] not in selected]


def _guest_operations(plan):
    ops = list(GUEST_DISCOVERY)
    ops.extend(f"e{index:03d}-config" for index, _ in enumerate(_guest_external_targets(plan)))
    initial, reserve = _guest_candidate_groups(plan)
    targets = [(i, target, _guest_probes(plan, target)) for i, target in enumerate(initial)]
    tail = [(i, target, probe) for i, target in enumerate(reserve, len(initial))
            for probe in _guest_probes(plan, target)]
    if "schedule" in plan:
        # Each read and its pre/post guards remain contiguous. Align rounds
        # by probe ordinal; never reorder dependencies within a target.
        order = ((i, target, probes[j]) for j in range(max((len(p) for _, _, p in targets), default=0))
                 for i, target, probes in targets if j < len(probes))
    else:
        order = ((i, target, probe) for i, target, probes in targets for probe in probes)
    from itertools import chain
    for index, target, probe in chain(order, tail):
        prefix = f"g{index:03d}-"
        for phase in GUEST_PHASES:
            if probe == _guest_probes(plan, target)[0] and phase == "read" and target["type"] == "qemu":
                ops.append(prefix + "capabilities")
            ops.append(prefix + probe + "-" + phase)
    if "schedule" in plan and (len(ops) > GUEST_FAIR_MAX_OPERATIONS or
            len(_metadata_bytes({"operations": ops, "guest_plan": plan})) > META_CAP - 8192 or
            len(_metadata_bytes({"outcomes": [[op, "PROCESS_GROUP_UNCERTAIN"] for op in ops]})) > META_CAP - 4096):
        raise LocalAuditError("Guest schedule exceeds metadata envelope")
    return tuple(ops)


def _guest_inventory(nodes, resources, node):
    from .admin_readonly_runtime import project_authoritative_inventory
    rows = project_authoritative_inventory(nodes, resources, local_node=node)
    return sorted(({**r, "status": r["status"] if r["status"] in
                   ("running", "stopped", "paused", "suspended") else "unknown"} for r in rows),
                  key=lambda r: int(r["vmid"]))


def _guest_source_plan(path, node, *, fixture=False, partition=False, metadata=False, schedule=None, qga_metadata=False, guest_runtime_paths=False):
    if type(guest_runtime_paths) is not bool or (guest_runtime_paths and not qga_metadata):
        raise LocalAuditError("Invalid guest runtime profile flag")
    if type(metadata) is not bool or type(qga_metadata) is not bool or (qga_metadata and not metadata):
        raise LocalAuditError("Invalid guest metadata profile flag")
    with _raw_inputs(path, allow_active=True) as check:
        verdict = verify_local(path)
        if (verdict["schema"] not in (SCHEMA, SCHEMA_V2) or not verdict["integrity_verified"] or
                verdict["stop_reason"] in {"UNCERTAIN_EXECUTION", "CPU_BUDGET"} or
                (not fixture and verdict["execution_mode"] != "LOCAL_HOST") or
                dict(verdict["outcomes"]).get("pve-guests") != "SUCCESS"):
            raise LocalAuditError("Sealed host inventory required")
        info = verdict["sealed_evidence"]["pve-guests"]["stdout"]
        if info["bytes"] > PARSE_CAP:
            raise LocalAuditError("Host inventory exceeds guest planning bound")
        fd = _private_dir(path)
        try:
            raw = _verified_stdout(fd, "pve-guests", info, verdict)
        finally:
            os.close(fd)
        if hashlib.sha256(raw).hexdigest() != info["sha256"] or verify_local(path) != verdict:
            raise LocalAuditError("Host inventory changed")
        # Shape validation only here. A real nodes GET is persisted in the new run
        # and both fresh observations must agree before any target route is used.
        resources = json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=_unique_pairs, parse_constant=_invalid_constant, parse_float=_finite_float)
        plan = {"node": node, "inventory": _guest_inventory([{"node": node, "status": "online"}], resources, node),
                "origin_run": Path(path).name, "origin_inventory_sha256": info["sha256"],
                **({"partition_profile": PARTITION_PROFILE} if partition else {}),
                **({"metadata_profile": GUEST_METADATA_PROFILE} if metadata else {}),
                **({"schedule": schedule} if schedule is not None else {}),
                **({"qga_metadata_profile": QGA_DIRECT_PROFILE} if qga_metadata else {}),
                **({"runtime_profile": GUEST_RUNTIME_PROFILE} if guest_runtime_paths else {}),
                **({"appliance_profile": GUEST_APPLIANCE_PROFILE} if guest_runtime_paths and _personal_extended_plan([op for op, _ in verdict["outcomes"]]) else {})}
        _guest_routes(plan)
        check()
        return plan


def _guest_saved(fd, op, size):
    """Only completed result metadata and verified raw stdout, never a live read."""
    if _metadata_pending(fd, op + ".result.json") or _metadata_pending(fd, op + ".start.json"):
        return "INTERRUPTED_UNSEALED", None
    try:
        start = _meta(fd, op + ".start.json")
    except FileNotFoundError:
        try:
            _meta(fd, op + ".result.json")
        except FileNotFoundError:
            return "NOT_ATTEMPTED", None
        return "INTERRUPTED_UNSEALED", None
    if type(start) is not dict or start.get("operation") != op:
        raise LocalAuditError("Invalid guest evidence start")
    try:
        doc = _meta(fd, op + ".result.json")
    except FileNotFoundError:
        return "INTERRUPTED_UNSEALED", None
    if type(doc) is not dict or doc.get("operation") != op or doc.get("state") not in STATES:
        raise LocalAuditError("Invalid guest evidence result")
    state = doc["state"]
    if state != "SUCCESS":
        return state, None
    if (type(doc.get("returncode")) is not int or doc["returncode"] != 0 or
            doc.get("execution_uncertain") is not False or not _is_sha(doc.get("argv_sha256"))):
        raise LocalAuditError("Guest success contradicts result metadata")
    info = doc["streams"]["stdout"]
    if info["bytes"] > PARSE_CAP:
        return "DEFERRED_SIZE_LIMIT", None
    return state, _read_segments(fd, op + ".stdout", info, size, PARSE_CAP, set(), materialize=True)


def _guest_json(fd, op, size):
    state, raw = _guest_saved(fd, op, size)
    if state != "SUCCESS":
        return None
    try:
        return json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=_unique_pairs, parse_constant=_invalid_constant, parse_float=_finite_float)
    except (ValueError, UnicodeError, RecursionError):
        return None


def _guest_fresh(fd, plan, size):
    nodes = _guest_json(fd, GUEST_DISCOVERY[0], size)
    resources = _guest_json(fd, GUEST_DISCOVERY[1], size)
    try:
        return _guest_inventory(nodes, resources, plan["node"]) == plan["inventory"]
    except ValueError:
        return False


def _guest_status_matches_target(status, target):
    # PVE QEMU/LXC vmstatus returns integer vmid. Retain compatibility with
    # historical captures that omit it, but never qualify a reported mismatch.
    return (type(status) is dict and ("vmid" not in status or
            (type(status["vmid"]) is int and status["vmid"] == int(target["vmid"]))))


def _guest_guard(fd, plan, target, prefix, phase, size):
    from .admin_readonly_runtime import _target_guard, _target_path
    # Reuse the legacy parser, but the adapter can only return already sealed
    # observations. It has no subprocess or transport method.
    class SavedGuard:
        target_warning = ""
        def json(self, argv):
            for suffix, endpoint in (("config", "config"), ("status", "status/current")):
                if argv == _target_path(plan["node"], target, endpoint):
                    data = _guest_json(fd, prefix + "-" + phase + "-" + suffix, size)
                    if suffix == "status" and not _guest_status_matches_target(data, target):
                        return None
                    return data
            raise LocalAuditError("Unexpected guard query")
    try:
        return _target_guard(SavedGuard(), plan["node"], target)[:3]
    except LocalAuditError:
        raise
    except ValueError:
        return None


def _guest_guard_parts(fd, target, prefix, phase, size):
    """Reported contradictions survive a missing component; no positive qualification."""
    config = _guest_json(fd, prefix + "-" + phase + "-config", size)
    status = _guest_json(fd, prefix + "-" + phase + "-status", size)
    digest = config.get("digest") if type(config) is dict else None
    if type(digest) is not str or not re.fullmatch(r"[0-9a-f]{40}", digest):
        digest = None
    pid = uptime = None
    if (_guest_status_matches_target(status, target) and status.get("status") == "running" and
            status.get("qmpstatus") in (None, "running")):
        pid, uptime = status.get("pid"), status.get("uptime")
        if type(pid) is not int or pid <= 0:
            pid = None
        if type(uptime) is not int or uptime < 0:
            uptime = None
    return digest, pid, uptime


def _guest_same(before, after):
    return before is not None and after is not None and before[:2] == after[:2] and before[2] <= after[2]


def _guest_read(fd, target, prefix, size):
    from .admin_readonly_projection import decode_qga_completion
    state, raw = _guest_saved(fd, prefix + "-read", size)
    if state != "SUCCESS":
        return ("UNKNOWN" if target["type"] == "qemu" and state in
                ("COMMAND_FAILED",) else state), None
    if target["type"] == "qemu" and any(prefix.endswith("-" + probe) for probe in QGA_DIRECT_PROBES):
        # qm guest cmd is a direct metadata reply, not an exec completion envelope.
        try:
            return "OBSERVED", raw.decode("utf-8", errors="strict")
        except UnicodeError:
            return "PARSE_FAILED", None
    if target["type"] == "qemu":
        state = qga_transport_state(raw)
        page = next((p for p in DEB_PAGES if prefix.endswith("-" + p)), None)
        if page is not None and state == "COMMAND_FAILED" and _empty_deb_partition(raw, page):
            return "OBSERVED", ""
        if state != "SUCCESS":
            return state, None
        return "OBSERVED", decode_qga_completion(raw.decode("utf-8"))["output"]
    try:
        return "OBSERVED", raw.decode("utf-8", errors="strict")
    except UnicodeError:
        return "PARSE_FAILED", None


def _guest_observation(fd, plan, target, prefix, size):
    state, value = _guest_read(fd, target, prefix, size)
    if state in ("NOT_ATTEMPTED", "ACCESS_UNAVAILABLE", "TOOL_MISSING", "DEADLINE_NOT_STARTED"):
        return state, None
    before = _guest_guard(fd, plan, target, prefix, "pre", size)
    after = _guest_guard(fd, plan, target, prefix, "post", size)
    if not _guest_same(before, after):
        return "TARGET_CHANGED" if before is not None and after is not None else "UNKNOWN", None
    return state, value


def _guest_platform(fd, plan, target, prefix, size):
    from .admin_readonly_runtime import _platform
    kernel = _guest_observation(fd, plan, target, prefix + "kernel", size)[1]
    os_text = _guest_observation(fd, plan, target, prefix + "os", size)[1]
    return _platform(os_text, kernel)


def _guest_metadata_eligibility(packages, probe):
    from .admin_readonly_projection import LINUX_METADATA_PACKAGES
    if (type(packages) is not dict or packages.get("manager") != "deb" or
            packages.get("status") != "observed"):
        return "PACKAGE_INVENTORY_UNVERIFIED"
    required = "procps" if probe == GUEST_RUNTIME_PROBE else LINUX_METADATA_PACKAGES["linux-" + probe]
    return ("ELIGIBLE" if any(row["name"].split(":", 1)[0] == required
                              for row in packages["packages"]) else "REQUIRED_PACKAGE_NOT_OBSERVED")


def _guest_metadata_packages(fd, plan, target, prefix, size, partition):
    probes = DEB_PAGES if partition else ("packages",)
    values = {}
    for probe in probes:
        state, value = _guest_observation(fd, plan, target, prefix + probe, size)
        values[probe] = (value, "observed" if state == "OBSERVED" else "unavailable")
    if partition:
        return _merge_deb_partitions(values)[0]
    return _qualify_local_packages(_project_local_packages("deb", *values["packages"]))


def _guest_operation(fd, plan, target, prefix, probe, size):
    from .admin_readonly_runtime import Operation, LINUX_DISTRIBUTION_MANAGERS, project_qga_capabilities
    if target["type"] == "qemu" and plan.get("qga_metadata_profile") == QGA_DIRECT_PROFILE:
        caps = project_qga_capabilities(_guest_json(fd, prefix + "capabilities", size))
        if probe in QGA_DIRECT_PROBES:
            command = probe[4:]
            return command if "guest-" + command in caps else None
        if not {"guest-exec", "guest-exec-status"} <= caps:
            return None
    if probe == "kernel":
        return Operation.KERNEL
    if probe == "os":
        kernel = _guest_observation(fd, plan, target, prefix + "kernel", size)[1]
        return Operation.OS if type(kernel) is str and kernel.startswith("Linux ") else None
    platform = _guest_platform(fd, plan, target, prefix, size)
    manager = LINUX_DISTRIBUTION_MANAGERS.get(platform["distribution_id"])
    partition = plan.get("partition_profile") == PARTITION_PROFILE and target["type"] == "qemu" and manager == "deb"
    if probe in DEB_PAGES:
        return Operation.DEB if partition else None
    if probe == "packages":
        return Operation("linux-" + manager) if manager and not partition else None
    if probe in GUEST_APPLIANCE_REGISTRY:
        if plan.get("appliance_profile") != GUEST_APPLIANCE_PROFILE or target["type"] != "lxc" or manager != "deb":
            return None
        packages = _guest_metadata_packages(fd, plan, target, prefix, size, partition)
        if type(packages) is not dict or packages.get("status") != "observed":
            return None
        names = {row["name"].split(":",1)[0] for row in packages["packages"]}
        required = {"docker-ce","docker.io","moby-engine"} if probe == "app-docker-unit" else {"proxmox-backup-server"}
        return probe if names & required else None
    if probe in (*GUEST_METADATA_PROBES, GUEST_RUNTIME_PROBE):
        if probe == GUEST_RUNTIME_PROBE and plan.get("runtime_profile") != GUEST_RUNTIME_PROFILE:
            return None
        if manager != "deb" or plan.get("metadata_profile") != GUEST_METADATA_PROFILE:
            return None
        packages = _guest_metadata_packages(fd, plan, target, prefix, size, partition)
        if _guest_metadata_eligibility(packages, probe) != "ELIGIBLE":
            return None
        return GUEST_RUNTIME_PROBE if probe == GUEST_RUNTIME_PROBE else Operation("linux-" + probe)
    if manager in ("deb", "rpm"):
        return Operation("linux-" + probe)
    return None


def _deb_pattern(page):
    if page not in DEB_PAGES:
        raise LocalAuditError("Unregistered package partition")
    return "[" + DEB_GROUPS[DEB_PAGES.index(page)] + "]*"


def _partition_argv(argv, page):
    from .admin_readonly_runtime import _FIXED, Operation, _registered_admin_argv
    if (not _registered_admin_argv(argv) or argv[:3] != ("/usr/sbin/qm", "guest", "exec") or
            argv[9:] != _FIXED[Operation.DEB]):
        raise LocalAuditError("Unregistered partition base command")
    return (*argv[:9], *DEB_ENV, *argv[9:], _deb_pattern(page))


def _registered_local_guest_argv(argv):
    from .admin_readonly_runtime import _registered_admin_argv
    if _registered_admin_argv(argv):
        return True
    if type(argv) is tuple:
        if (len(argv) >= 5 and argv[:2] == ("/usr/sbin/pct","exec") and
                type(argv[2]) is str and re.fullmatch(r"[1-9][0-9]{2,8}",argv[2]) and argv[3] == "--" and
                argv[4:] in GUEST_APPLIANCE_REGISTRY.values()):
            return True
        from .admin_readonly_runtime import COMMAND_SECONDS
        if (len(argv) == 4 + len(GUEST_RUNTIME_ARGV) and argv[:2] == ("/usr/sbin/pct", "exec") and
                type(argv[2]) is str and re.fullmatch(r"[1-9][0-9]{2,8}", argv[2]) and
                argv[3:] == ("--", *GUEST_RUNTIME_ARGV)):
            return True
        if (len(argv) == 9 + len(GUEST_RUNTIME_ARGV) and argv[:3] == ("/usr/sbin/qm", "guest", "exec") and
                type(argv[3]) is str and re.fullmatch(r"[1-9][0-9]{2,8}", argv[3]) and
                argv[4:] == ("--synchronous", "1", "--timeout", str(COMMAND_SECONDS), "--", *GUEST_RUNTIME_ARGV)):
            return True
    if type(argv) is not tuple or argv[9:13] != DEB_ENV or not argv:
        return False
    base = (*argv[:9], *argv[13:-1])
    try:
        return any(argv == _partition_argv(base, page) for page in DEB_PAGES)
    except LocalAuditError:
        return False


def _empty_deb_partition(raw, page):
    # Exit 1 can also mean an incomplete query. Only an explicit empty result
    # and exact C-locale no-match diagnostic for this single selector qualify.
    if qga_transport_state(raw) != "COMMAND_FAILED":
        return False
    doc = json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=_unique_pairs, parse_constant=_invalid_constant, parse_float=_finite_float)
    return (doc["exitcode"] == 1 and doc.get("out-data") == "" and
            doc.get("err-data") == "dpkg-query: no packages found matching " + _deb_pattern(page) + "\n")


def _guest_expected_argv(fd, plan, op, size):
    from .admin_readonly_runtime import (_NODES, _RESOURCES, _target_path, _registered_admin_argv,
        fixed_lxc_argv, fixed_qga_argv, project_qga_capabilities)
    if op in GUEST_DISCOVERY:
        return (_NODES, _RESOURCES)[GUEST_DISCOVERY.index(op)]
    if not _guest_fresh(fd, plan, size) or _dynamic_route_reason(fd, plan, op) not in (None, "READMITTED"):
        return None
    external = re.fullmatch(r"e(\d{3})-config", op)
    if external:
        targets = _guest_external_targets(plan)
        if int(external[1]) >= len(targets):
            raise LocalAuditError("Unregistered external config slot")
        return _target_path(plan["node"], targets[int(external[1])], "config")
    match = re.fullmatch(r"g(\d{3})-(.+)", op)
    if match is None or int(match[1]) >= len(_guest_selected(plan)):
        raise LocalAuditError("Unregistered guest slot")
    target = _guest_selected(plan)[int(match[1])]
    prefix = "g" + match[1] + "-"
    if match[2] == "capabilities":
        if target["type"] != "qemu" or _guest_guard(fd, plan, target, prefix + _guest_probes(plan, target)[0], "pre", size) is None:
            return None
        return ("/usr/sbin/qm", "guest", "cmd", target["vmid"], "info")
    probes = _guest_probes(plan, target)
    probe, phase = next(((probe, phase) for probe in probes for phase in GUEST_PHASES
                        if match[2] == probe + "-" + phase), (None, None))
    if probe is None:
        raise LocalAuditError("Unregistered guest probe")
    current = prefix + probe
    # Only read post guards if the guest read was actually attempted. This
    # preserves evidence of ordinary nonzero/truncated completion as well.
    if phase.startswith("post-"):
        try:
            read_doc = _meta(fd, current + "-read.result.json")
        except FileNotFoundError:
            return None
        if read_doc.get("argv_sha256") is None:
            return None
        return _target_path(plan["node"], target, "config" if phase.endswith("config") else "status/current")
    # Compare each prior attempted read's pre/post identity and uptime, then
    # compare the new pre guard to the most recent successful post guard.
    previous = None
    for prior in probes[:probes.index(probe)]:
        p = prefix + prior
        try:
            read_doc = _meta(fd, p + "-read.result.json")
        except FileNotFoundError:
            return None
        if read_doc.get("argv_sha256") is None:
            if _guest_operation(fd, plan, target, prefix, prior, size) is not None:
                return None
            continue
        before = _guest_guard(fd, plan, target, p, "pre", size)
        after = _guest_guard(fd, plan, target, p, "post", size)
        if not _guest_same(before, after) or (previous is not None and not _guest_same(previous, before)):
            return None
        if target["type"] == "qemu" and _guest_read(fd, target, p, size)[0] not in (
                "OBSERVED", "COMMAND_FAILED", "GUEST_OUTPUT_TRUNCATED", "TOOL_MISSING", "ACCESS_UNAVAILABLE"):
            return None
        previous = after
    # The first direct metadata pre-guard must precede capability discovery.
    if (target["type"] == "qemu" and probe == QGA_DIRECT_PROBES[0] and phase.startswith("pre-")):
        return _target_path(plan["node"], target, "config" if phase.endswith("config") else "status/current")
    operation = _guest_operation(fd, plan, target, prefix, probe, size)
    if operation is None:
        return None
    if phase.startswith("pre-"):
        return _target_path(plan["node"], target, "config" if phase.endswith("config") else "status/current")
    before = _guest_guard(fd, plan, target, current, "pre", size)
    if before is None or (previous is not None and not _guest_same(previous, before)):
        return None
    try:
        if isinstance(operation, str) and operation in GUEST_APPLIANCE_REGISTRY:
            if target["type"] != "lxc":
                return None
            argv = ("/usr/sbin/pct","exec",target["vmid"],"--",*GUEST_APPLIANCE_REGISTRY[operation])
        elif operation == GUEST_RUNTIME_PROBE:
            # Local-only fixed vector; do not widen signed legacy _FIXED.
            from .admin_readonly_runtime import COMMAND_SECONDS
            if target["type"] == "lxc":
                argv = ("/usr/sbin/pct", "exec", target["vmid"], "--", *GUEST_RUNTIME_ARGV)
            else:
                argv = ("/usr/sbin/qm", "guest", "exec", target["vmid"], "--synchronous", "1",
                        "--timeout", str(COMMAND_SECONDS), "--", *GUEST_RUNTIME_ARGV)
        elif target["type"] == "lxc":
            argv = fixed_lxc_argv(target, operation)
        else:
            caps = project_qga_capabilities(_guest_json(fd, prefix + "capabilities", size))
            argv = (("/usr/sbin/qm", "guest", "cmd", target["vmid"], operation)
                    if probe in QGA_DIRECT_PROBES else fixed_qga_argv(target, operation, caps))
            if probe in DEB_PAGES:
                argv = _partition_argv(argv, probe)
    except ValueError:
        return None
    if not _registered_local_guest_argv(argv):
        raise LocalAuditError("Unregistered guest argv")
    return argv


@_guarded_local
def run_guest_local(host_run, base, *, timeout=30, whole_timeout=1800,
                    per_command_bytes=256 * 1024 * 1024, total_bytes=MAX_RAW,
                    reserve=64 * 1024 * 1024, segment_bytes=SEGMENT_BYTES, qga_package_pages=False,
                    guest_metadata=False, fair_guest_schedule=False, qga_metadata=False, dynamic_guest_schedule=False, guest_runtime_paths=False):
    """Fixed guarded guest stage derived from a sealed host run; no user argv."""
    if os.name != "posix" or os.geteuid() != 0 or not Path("/etc/pve").is_dir():
        raise LocalAuditError("PVE root environment required")
    _trusted_argv("pve-version")
    node = _local_node()
    if node is None:
        raise LocalAuditError("Local PVE node identity unavailable")
    if type(qga_package_pages) is not bool:
        raise LocalAuditError("Invalid partition profile flag")
    if type(fair_guest_schedule) is not bool or (fair_guest_schedule and not guest_metadata):
        raise LocalAuditError("Fair guest schedule requires metadata profile")
    if type(dynamic_guest_schedule) is not bool or (dynamic_guest_schedule and not fair_guest_schedule):
        raise LocalAuditError("Dynamic guest schedule requires fair schedule")
    schedule = {"profile": GUEST_DYNAMIC_PROFILE if dynamic_guest_schedule else GUEST_FAIR_PROFILE, "timeout": timeout, "whole_timeout": whole_timeout,
                "total_bytes": total_bytes} if fair_guest_schedule else None
    plan = _guest_source_plan(host_run, node, partition=qga_package_pages, metadata=guest_metadata,
                              schedule=schedule, qga_metadata=qga_metadata, guest_runtime_paths=guest_runtime_paths)
    source, output = Path(host_run), Path(base)
    if output.is_relative_to(source):
        raise LocalAuditError("Guest output must not modify host run")
    def resolver(op, fd):
        if _local_node() != node:
            raise PermissionError("Local node changed")
        argv = _guest_expected_argv(fd, plan, op, segment_bytes)
        if argv is None:
            raise PermissionError("Guest route not applicable or guard unavailable")
        if not _registered_local_guest_argv(argv):
            raise LocalAuditError("Unregistered guest command")
        trusted = _resource_argv(_trusted_vector(argv))
        if trusted != (*RESOURCE_WRAPPER, *argv):
            raise PermissionError("Noncanonical guest executable path")
        return trusted
    return _run(base, _guest_operations(plan), resolver, timeout=timeout, whole_timeout=whole_timeout,
                per_command_bytes=per_command_bytes, total_bytes=total_bytes, reserve=reserve,
                execution_mode="LOCAL_HOST", segment_bytes=segment_bytes, guest_plan=plan)


def _project_local_packages(manager, output, state):
    from .guest_readonly_collector import project_os_packages, MAX_OUTPUT
    if manager != "deb" or state != "observed" or type(output) is not str or len(output) > MAX_OUTPUT:
        return project_os_packages(manager, output, state)
    # dpkg-query db:Status-Abbrev is wanted/actual/error. A hold or pending
    # removal selection is not absence. The shared historical parser expects
    # "ii "; adapt only qualified Local rows, never change sealed Raw.
    rows, malformed = [], 0
    for line in output.splitlines():
        fields = line.split("\t", 4)
        if len(fields) != 5 or not re.fullmatch(r"[uihrp][ncHUFWti][ R]", fields[3]):
            malformed += 1
            continue
        status = fields[3]
        if status[2] != " " or status[1] not in "nci":
            # The bounded installed-package projection cannot describe
            # transitional/error states as qualified installed or absent.
            malformed += 1
            continue
        if status[1] == "i":
            fields[3] = "ii "
            rows.append("\t".join(fields))
    result = project_os_packages(manager, "\n".join(rows), state)
    if malformed:
        result["malformed"] = min(120000, result["malformed"] + malformed)
        if result["status"] == "observed":
            result["status"] = "partial"
        result["dependency_constraints_partial"] = True
    return result


def _merge_deb_partitions(values):
    from .guest_readonly_collector import MAX_PACKAGES
    rows, states, observations, seen, duplicates = [], {}, [], set(), set()
    malformed = 0
    dependency_partial = False
    # Qualify the complete bounded set before selecting rows. A duplicate
    # reported identity is ambiguous even if one copy is in a wrong selector;
    # no arbitrary first occurrence may become qualified private evidence.
    for index, page in enumerate(DEB_PAGES):
        value, state = values[page]
        parsed = _project_local_packages("deb", value, state)
        states[page] = parsed["status"]
        dependency_partial |= parsed["dependency_constraints_partial"]
        malformed += parsed["malformed"]
        for row in parsed["packages"]:
            key = (row["name"], row["architecture"])
            if key in seen:
                duplicates.add(key)
            seen.add(key)
            observations.append((index, page, key, row))
    for index, page, key, row in observations:
        if (not row["name"] or row["name"][0] not in DEB_GROUPS[index] or key in duplicates or
                len(rows) >= MAX_PACKAGES):
            if states[page] == "observed":
                states[page] = "partial"
            malformed += 1
            continue
        rows.append(row)
    complete = all(state == "observed" for state in states.values())
    return ({"manager": "deb", "status": "observed" if complete else "partial",
             "packages": rows, "malformed": min(120000, malformed),
             "dependency_constraints_partial": dependency_partial or not complete},
            {"profile": PARTITION_PROFILE, "page_states": states, "all_selectors_observed": complete,
             "snapshot_complete": False})


def analyze_guest_local(path, *, verdict=None):
    """Reuse pure legacy parsers and pin the input across offline analysis."""
    with _raw_inputs(path, allow_active=True) as check:
        report = _analyze_guest_local(path, verdict=verdict)
        check()
        return report


def _qualify_local_packages(projection):
    # Qualify reported identities, not physical package instances. RPM's fixed
    # query includes epoch/version/release: multiple installed versions are
    # legitimate. Debian uses name/architecture; APK has no captured arch.
    def key(row):
        base = (row["name"], row["architecture"])
        return (*base, row["version"]) if projection["manager"] == "rpm" else base

    rows = projection["packages"]
    seen, duplicates = set(), set()
    for row in rows:
        ident = key(row)
        if ident in seen:
            duplicates.add(ident)
        seen.add(ident)
    if duplicates:
        valid = [row for row in rows if key(row) not in duplicates]
        projection["malformed"] = min(120000, projection["malformed"] + len(rows) - len(valid))
        projection["packages"] = valid
        if projection["status"] == "observed":
            projection["status"] = "partial"
        projection["dependency_constraints_partial"] = True
    return projection


def _qualify_local_systemd(projection):
    # The fixed single-guest systemctl sources enumerate named units. Repeated
    # identifiers within one source are ambiguous, not additional units.
    # Preserve the sealed Raw and unaffected rows; do not modify Legacy parsing.
    # Apply the existing technical-report row validator before section validation,
    # so an unpublishable label cannot erase otherwise useful observations.
    from .technical_reports import _entries
    for rows_key, status_key, keys in (
            ("installed", "unit_files_status", ("unit", "state")),
            ("runtime", "runtime_status", ("unit", "load", "active", "sub")),
            ("timers", "timer_files_status", ("unit", "state")),
            ("timer_runtime", "timer_runtime_status", ("unit", "load", "active", "sub"))):
        rows = projection[rows_key]
        seen, duplicates = set(), set()
        for row in rows:
            unit = row["unit"]
            if unit in seen:
                duplicates.add(unit)
            seen.add(unit)
        valid = []
        for row in rows:
            if row["unit"] in duplicates:
                continue
            try:
                valid.extend(_entries([row], keys))
            except ValueError:
                continue
        if len(valid) != len(rows):
            projection["malformed"] += len(rows) - len(valid)
            projection[rows_key] = valid
            if projection[status_key] == "observed":
                projection[status_key] = "partial"
            if projection["status"] == "observed":
                projection["status"] = "partial"
    projection["failed"] = sorted({row["unit"] for key in ("runtime", "timer_runtime")
                                   for row in projection[key] if row["active"] == "failed"})
    return projection


def _guest_declared_references(config, kind):
    """Private configuration references, never actual attachment or route authority."""
    from .storage_plugin_assurance import SLOT
    from .storage_detail_preview import volume_target
    from .network_topology import _name
    slots = []
    for key, value in sorted(config.items()):
        if SLOT.fullmatch(key):
            family = "storage"
            if kind == "lxc" and not (key == "rootfs" or key.startswith(("mp", "unused"))):
                continue
            if kind == "qemu" and (key == "rootfs" or key.startswith("mp")):
                continue
        elif re.fullmatch(r"net[0-9]{1,3}", key):
            family = "network"
        else:
            continue
        if len(slots) == 128:
            return {"state": "DEFERRED_SIZE_LIMIT", "rows": None}
        ref, state = None, "UNQUALIFIED_SELECTOR"
        if type(value) is str and 0 < len(value) <= 4096:
            parts = value.split(",")
            fields = [part.partition("=") for part in parts]
            keys = [k for k, sep, _ in fields if sep]
            if len(keys) == len(set(keys)):
                if family == "storage":
                    selector = parts[0]
                    prop = "volume" if kind == "lxc" else "file"
                    if selector.startswith(prop + "="):
                        selector = selector[len(prop)+1:]
                    if not any(k in ("file", "volume") for k, sep, _ in fields[1:] if sep):
                        parsed = volume_target(selector)
                        if parsed is not None:
                            ref, state = parsed[0], "DECLARED_REFERENCE"
                        elif selector == "none" or selector == "cdrom":
                            state = "NO_STORAGE_SELECTOR"
                        elif selector.startswith("/"):
                            state = "NON_STORAGE_PATH"
                else:
                    bridges = [v for k, sep, v in fields if sep and k == "bridge"]
                    if len(bridges) == 1 and _name(bridges[0]) is not None:
                        ref, state = bridges[0], "DECLARED_REFERENCE"
                    elif not bridges:
                        state = "NO_BRIDGE_SELECTOR"
        slots.append({"slot": key, "family": family, "reference": ref, "state": state,
                      "unused_slot": family == "storage" and key.startswith("unused")})
    return {"state": "OBSERVED", "rows": slots}


def _qemu_volume_label_owners(config, vmid):
    """Classify only explicit canonical disk-name owner labels, not LV ownership."""
    from .storage_detail_preview import volume_target
    result = {"state": "OBSERVED", "rows": [], "backend_membership_verified": False,
              "effective_attachment_verified": False}
    slots = sorted(k for k in config if re.fullmatch(r"(?:ide|sata|scsi|virtio|unused)[0-9]{1,3}|efidisk0|tpmstate0", k))
    if len(slots) > 128:
        return {**result, "state": "DEFERRED_SIZE_LIMIT"}
    selectors = {}
    for slot in slots:
        row = {"slot": slot, "state": "UNQUALIFIED_SELECTOR", "owner_label_agrees": None}
        result["rows"].append(row)
        value = config[slot]
        if type(value) is not str or not 0 < len(value) <= 4096:
            continue
        parts = value.split(",")
        fields = [x.partition("=") for x in parts[1:]]
        if any(not sep or not key or not val or key in ("file", "volume") for key, sep, val in fields) or len({k for k, _, _ in fields}) != len(fields):
            continue
        parsed = volume_target(parts[0].removeprefix("file="))
        if parsed is None:
            continue
        selectors.setdefault(parsed, []).append(row)
        volume = parsed[1]
        match = re.fullmatch(r"(?:([1-9][0-9]{2,8})/)?vm-([1-9][0-9]{2,8})-disk-[0-9]{1,9}(?:\.(?:raw|qcow2|vmdk))?", volume)
        if match is None:
            row["state"] = "OWNER_LABEL_NOT_REVIEWED"
            continue
        if match[1] is not None and match[1] != match[2]:
            row["state"] = "CONTRADICTORY_OWNER_LABELS"
            continue
        row["owner_label_agrees"] = match[2] == vmid
        row["state"] = "OWNER_LABEL_AGREES" if row["owner_label_agrees"] else "OTHER_OWNER_LABEL"
    for rows in selectors.values():
        if len(rows) > 1:
            for row in rows:
                row.update(state="AMBIGUOUS_DECLARED_SELECTOR", owner_label_agrees=None)
    return result


def _guest_config_observation(fd, target, operations, size):
    """Bounded PVE declaration only. Never render source paths, names or secrets."""
    from .lxc_mount_assurance import inspect_lxc_config
    result = {"state": "NOT_ATTEMPTED", "evidence_operations": [],
              "effective_configuration_verified": False, "detail": None, "declared_references": None}
    configs = []
    for op in operations:
        state, raw = _guest_saved(fd, op, size)
        if state != "NOT_ATTEMPTED":
            result["evidence_operations"].append(op)
        if state != "SUCCESS":
            result["state"] = state if state in GUEST_OBSERVATION_STATES else "UNKNOWN"
            return result
        config = _guest_json(fd, op, size)
        if (type(config) is not dict or len(config) > 1024 or
                type(config.get("digest")) is not str or not re.fullmatch(r"[0-9a-f]{40}", config["digest"]) or
                ("vmid" in config and (type(config["vmid"]) is not int or config["vmid"] != int(target["vmid"])))):
            result["state"] = "PARSE_FAILED"
            return result
        configs.append(config)
    if not configs:
        return result
    if any(config != configs[0] for config in configs[1:]):
        result["state"] = "TARGET_CHANGED"
        return result
    config = configs[0]
    if target["type"] == "lxc":
        result["detail"] = inspect_lxc_config({"type": "lxc", "vmid": target["vmid"], "config": config})
    else:
        # Known slot keys only. No arbitrary options, disk paths or device identifiers.
        disk_keys = [key for key in config if re.fullmatch(r"(?:ide|sata|scsi|virtio)[0-9]{1,2}", key)]
        passthrough_keys = [key for key in config if re.fullmatch(r"(?:hostpci|usb)[0-9]{1,2}", key)]
        result["detail"] = {"disk_slots_declared": len(disk_keys), "passthrough_slots_declared": len(passthrough_keys),
                            "scope": "declared-slot-keys-only-not-effective-attachments",
                            "volume_owner_labels": _qemu_volume_label_owners(config, target["vmid"])}
    result["declared_references"] = _guest_declared_references(config, target["type"])
    result["state"] = "OBSERVED"
    return result


def _qga_direct_projection(probe, value):
    from .admin_readonly_projection import project_admin_qga_metadata
    from .admin_readonly_runtime import QGA_OS_IDENTITIES
    try:
        data = json.loads(value, object_pairs_hook=_unique_pairs, parse_constant=_invalid_constant,
                          parse_float=_finite_float) if type(value) is str and len(value) <= PARSE_CAP else None
    except (ValueError, RecursionError):
        data = None
    if probe != QGA_DIRECT_PROBES[0]:
        return project_admin_qga_metadata(probe[4:], data)
    if type(data) is dict and set(data) in ({"data"}, {"result"}):
        data = next(iter(data.values()))
    # QEMU GuestOSInfo declares id optional. Recognize an otherwise valid
    # id-less response without inferring an OS or accepting an arbitrary dict.
    if type(data) is dict and "id" not in data:
        optional = {"kernel-release", "kernel-version", "machine", "name", "pretty-name",
                    "version", "version-id", "variant", "variant-id"}
        if set(data) <= optional and all(type(v) is str for v in data.values()):
            return {"status": "partial" if any(v.strip() for v in data.values()) else "unavailable",
                    "reported_os_id": None}
    identity = data.get("id") if type(data) is dict else None
    if type(identity) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", identity):
        return {"status": "unknown", "reported_os_id": None}
    return {"status": "observed", "reported_os_id": identity if identity in QGA_OS_IDENTITIES | {"mswindows", "windows"} else "other"}


def _analyze_guest_local(path, *, verdict=None):
    from .guest_readonly_collector import project_systemd_services
    from .admin_readonly_runtime import LINUX_DISTRIBUTION_MANAGERS
    from .technical_reports import _admin_linux_detail
    verdict = verify_local(path) if verdict is None else verdict
    if verdict["schema"] != SCHEMA_GUEST:
        raise LocalAuditError("Guest raw schema required")
    plan, size = verdict["guest_plan"], verdict["segment_bytes"]
    selected = {t["vmid"]: i for i, t in enumerate(_guest_selected(plan))}
    admission = _fair_guest_admission(plan, _guest_routes(plan))[1] if "schedule" in plan else None
    external = {t["vmid"]: i for i, t in enumerate(_guest_external_targets(plan))}
    expanded = plan.get("metadata_profile") == GUEST_METADATA_PROFILE
    rows = []
    capture_states = dict(verdict["outcomes"])
    fd = _private_dir(path)
    try:
        fresh = _guest_fresh(fd, plan, size)
        for target in _guest_routes(plan):
            row = {"vmid": target["vmid"], "type": target["type"], "inventory_state": target["state"],
                   "state": "UNKNOWN", "observations": {}, "operations": {}, "capture_states": {},
                   "bounded_stage_complete": False, "independent_incarnation_verified": False}
            rows.append(row)
            if admission is not None:
                row["budget_admission_reason"] = admission.get(target["vmid"],
                    "GUEST_STOPPED" if target["state"] == "stopped" else "TARGET_NOT_ELIGIBLE")
            if expanded:
                row["pve_configuration"] = _guest_config_observation(fd, target,
                    [f"e{external[target['vmid']]:03d}-config"] if fresh and target["vmid"] in external else [], size)
            if not fresh:
                continue
            if target["state"] == "stopped":
                row["bounded_stage_complete"] = not expanded or row["pve_configuration"]["state"] == "OBSERVED"
                row["state"] = "GUEST_STOPPED"
                continue
            if target["reason"] != "candidate-only":
                row["state"] = "ACCESS_UNAVAILABLE"
                continue
            if target["vmid"] not in selected:
                row["state"] = "DEFERRED_TARGET_LIMIT"
                continue
            prefix = f"g{selected[target['vmid']]:03d}-"
            reentry = _dynamic_route_reason(fd, plan, prefix + _guest_probes(plan, target)[0] + "-pre-config")
            if reentry is not None:
                row["budget_admission_reason"] = admission[target["vmid"]] = reentry
                if reentry != "READMITTED":
                    row["state"] = "DEFERRED_TARGET_LIMIT"
                    continue
            allocation = [v for op, v in verdict["allocations"].items() if op.startswith(prefix)]
            streams = [stream for op, evidence in verdict["sealed_evidence"].items() if op.startswith(prefix)
                       for stream in evidence.values()]
            row["budget"] = {"planned_operations": sum(op.startswith(prefix) for op in capture_states),
                             "started_operations": len(allocation),
                             "offered_bytes_sum": sum(v["allocated_bytes"] for v in allocation),
                             "offered_ns_sum": sum(v["allocated_ns"] for v in allocation),
                             "sealed_raw_bytes": sum(v["bytes"] for v in streams),
                             "discarded_bytes_observed": sum(v["discarded_bytes"] for v in streams)}
            obs = {}
            values = {}
            previous = None
            last_known = [None, None, None]
            changed = False
            for probe in _guest_probes(plan, target):
                p = prefix + probe
                state, value = _guest_observation(fd, plan, target, p, size)
                row["capture_states"][probe] = capture_states.get(p + "-read", "NOT_ATTEMPTED")
                before = _guest_guard(fd, plan, target, p, "pre", size)
                after = _guest_guard(fd, plan, target, p, "post", size)
                if previous is not None and before is not None and not _guest_same(previous, before):
                    state, value = "TARGET_CHANGED", None
                if before is not None and after is not None:
                    if not _guest_same(before, after):
                        state, value = "TARGET_CHANGED", None
                    previous = after
                # A missing digest must not hide a reported PID/uptime
                # contradiction, nor may a missing status hide digest drift.
                # This is negative evidence only; the full guard still gates
                # execution and positive observation, unchanged.
                for phase, sample in (("pre", before), ("post", after)):
                    parts = sample if sample is not None else _guest_guard_parts(fd, target, p, phase, size)
                    for index, current in enumerate(parts):
                        if current is None:
                            continue
                        prior = last_known[index]
                        if prior is not None and (current < prior if index == 2 else current != prior):
                            state, value = "TARGET_CHANGED", None
                        last_known[index] = current
                changed |= state == "TARGET_CHANGED"
                if state not in GUEST_OBSERVATION_STATES:
                    state = "UNKNOWN"
                row["operations"][probe] = state
                values[probe] = (value, {"OBSERVED": "observed", "TIMEOUT": "timeout",
                    "OUTPUT_TRUNCATED": "truncated", "GUEST_OUTPUT_TRUNCATED": "truncated"}.get(state, "unavailable"))
            from .admin_readonly_runtime import _platform
            obs["platform"] = _platform(values["os"][0], values["kernel"][0])
            manager = LINUX_DISTRIBUTION_MANAGERS.get(obs["platform"]["distribution_id"])
            if manager:
                if manager == "deb" and plan.get("partition_profile") == PARTITION_PROFILE and target["type"] == "qemu":
                    obs["packages"], row["package_partitions"] = _merge_deb_partitions(values)
                    row["package_partitions"]["page_observation_states"] = {page: row["operations"][page] for page in DEB_PAGES}
                    # Retain an identity contradiction when individual page
                    # probe states are collapsed into the package observation.
                    row["operations"]["packages"] = ("TARGET_CHANGED" if any(row["operations"][page] == "TARGET_CHANGED" for page in DEB_PAGES)
                                                     else "OBSERVED" if obs["packages"]["status"] == "observed" else "PARTIAL")
                else:
                    obs["packages"] = _qualify_local_packages(_project_local_packages(manager, *values["packages"]))
                if manager in ("deb", "rpm"):
                    obs["systemd"] = _qualify_local_systemd(project_systemd_services({
                        "service": (values["service-files"], values["service-units"]),
                        "timer": (values["timer-files"], values["timer-units"])}))
            for page in DEB_PAGES:
                row["operations"].pop(page, None)
            if manager == "apk":
                for probe in GUEST_PROBES[3:]:
                    # The reviewed APK profile has no systemd probe. Keep the
                    # raw capture state separately even if allocation stopped
                    # before these inapplicable slots were visited.
                    if (row["operations"][probe] in ("ACCESS_UNAVAILABLE", "NOT_ATTEMPTED", "UNKNOWN", "DEADLINE_NOT_STARTED") and
                            row["capture_states"][probe] in ("ACCESS_UNAVAILABLE", "NOT_ATTEMPTED", "DEADLINE_NOT_STARTED")):
                        row["operations"][probe] = "NOT_APPLICABLE"
            if plan.get("metadata_profile") == GUEST_METADATA_PROFILE:
                metadata, reasons = {}, {}
                for probe in GUEST_METADATA_PROBES:
                    eligibility = (_guest_metadata_eligibility(obs.get("packages"), probe)
                                   if manager == "deb" else "PLATFORM_NOT_REVIEWED")
                    reasons[probe] = eligibility
                    # Never normalize unqualified or failed reads, even if a
                    # synthetic/old capture returned bytes for an ineligible route.
                    value, state = values[probe]
                    metadata["linux-" + probe] = _local_linux_metadata(
                        "linux-" + probe, value if eligibility == "ELIGIBLE" and state == "observed" else None)
                    if row["operations"][probe] == "OBSERVED" and metadata["linux-" + probe]["status"] != "observed":
                        row["operations"][probe] = "PARSE_FAILED"
                    elif eligibility == "PLATFORM_NOT_REVIEWED" and row["operations"][probe] in (
                            "ACCESS_UNAVAILABLE", "NOT_ATTEMPTED", "DEADLINE_NOT_STARTED"):
                        row["operations"][probe] = "UNSUPPORTED"
                row["metadata_eligibility"] = reasons
                obs["linux_metadata"] = metadata
            if plan.get("runtime_profile") == GUEST_RUNTIME_PROFILE:
                probe = GUEST_RUNTIME_PROBE
                eligibility = (_guest_metadata_eligibility(obs.get("packages"), probe)
                               if manager == "deb" else "PLATFORM_NOT_REVIEWED")
                row["metadata_eligibility"][probe] = eligibility
                value, state = values[probe]
                projection = _process_executable_observation(value if eligibility == "ELIGIBLE" and state == "observed" else None)
                if row["operations"][probe] == "OBSERVED":
                    row["operations"][probe] = projection["state"]
                else:
                    projection = {**projection, "state": row["operations"][probe]}
                obs["runtime_executables"] = projection
            direct = plan.get("qga_metadata_profile") == QGA_DIRECT_PROFILE and target["type"] == "qemu"
            if direct:
                obs["qga_metadata"] = {}
                for probe in QGA_DIRECT_PROBES:
                    value, state = values[probe]
                    projection = _qga_direct_projection(probe, value if state == "observed" else None)
                    obs["qga_metadata"][probe] = projection
                    if row["operations"][probe] == "OBSERVED" and projection["status"] != "observed":
                        row["operations"][probe] = {"partial": "PARTIAL", "unavailable": "UNKNOWN"}.get(
                            projection["status"], "PARSE_FAILED")
                # Capability absence is distinct from an attempted but failed read.
                from .admin_readonly_runtime import project_qga_capabilities
                caps = project_qga_capabilities(_guest_json(fd, prefix + "capabilities", size))
                for probe in (*QGA_DIRECT_PROBES, *GUEST_PROBES, *GUEST_METADATA_PROBES,
                              *((GUEST_RUNTIME_PROBE,) if plan.get("runtime_profile") == GUEST_RUNTIME_PROFILE else ())):
                    unsupported = ("guest-" + probe[4:] not in caps if probe in QGA_DIRECT_PROBES else
                                   not {"guest-exec", "guest-exec-status"} <= caps)
                    if unsupported and row["operations"].get(probe) == "ACCESS_UNAVAILABLE" and caps:
                        row["operations"][probe] = "UNSUPPORTED"
                if "runtime_executables" in obs:
                    obs["runtime_executables"]["state"] = row["operations"][GUEST_RUNTIME_PROBE]
            if expanded:
                config_probe = next((p for p in QGA_DIRECT_PROBES if direct and
                    capture_states.get(prefix + p + "-read") == "SUCCESS"), "kernel")
                config = _guest_config_observation(fd, target,
                    [prefix + config_probe + "-pre-config", prefix + config_probe + "-post-config"], size)
                if changed or config["state"] == "TARGET_CHANGED":
                    config.update(state="TARGET_CHANGED", detail=None, declared_references=None)
                    changed = True
                    row["operations"]["kernel"] = "TARGET_CHANGED"
                row["pve_configuration"] = config
            if changed:
                # An incarnation contradiction takes precedence over detail
                # validation. Never let a private label hide target change.
                row["observations"] = {}
                row["state"] = "TARGET_CHANGED"
                row["evidence_operations"] = [op for op in verdict["sealed_evidence"] if op.startswith(prefix)]
                continue
            # The current Local Linux sections have independent sources and
            # validation contracts. A rejected private label in one section
            # must not erase other validated observations or their evidence.
            # Keep the legacy validator unchanged; never publish rejected data.
            section_probes = {"platform": GUEST_PROBES[:2],
                              "packages": GUEST_PROBES[2:3],
                              "systemd": GUEST_PROBES[3:], "linux_metadata": GUEST_METADATA_PROBES,
                              "qga_metadata": QGA_DIRECT_PROBES, "runtime_executables": (GUEST_RUNTIME_PROBE,)}
            failures = {}
            for section, detail in obs.items():
                if section not in section_probes:
                    raise LocalAuditError("Unregistered local guest detail section")
                if section in ("qga_metadata", "runtime_executables"):
                    # Each detail is a closed enum/count projection, not raw metadata.
                    row["observations"][section] = detail
                    continue
                try:
                    row["observations"].update(_admin_linux_detail({section: detail}))
                except ValueError:
                    failures[section] = "PROJECTION_REJECTED"
            if failures:
                row["normalization_failures"] = failures
            # Probe states still describe guarded capture, not normalization.
            # Only accepted sections can qualify a positive summary/count.
            accepted = row["observations"]
            if "runtime_executables" in accepted:
                row["runtime_service_label_observation"] = _runtime_service_label_observation(
                    accepted["runtime_executables"], accepted.get("systemd"))
            if plan.get("appliance_profile") == GUEST_APPLIANCE_PROFILE:
                exe, exe_state = values.get(GUEST_RUNTIME_PROBE,(None,"unavailable"))
                mount, mount_state = values.get("mountinfo",(None,"unavailable"))
                row["personal_runtime_paths"] = _personal_runtime_paths(
                    exe if exe_state == "observed" else None, mount if mount_state == "observed" else None)
            if plan.get("appliance_profile") == GUEST_APPLIANCE_PROFILE and target["type"] == "lxc":
                appliance = _personal_guest_appliance(values, accepted.get("packages"), prefix, plan["origin_inventory_sha256"])
                row["personal_appliance"] = appliance
                pbs = appliance.get("pbs")
                for probe, field in (("pbs-datastores","datastores"),("pbs-tasks","history"),
                                     ("pbs-verify","verify"),("pbs-prune","prune"),("pbs-gc","gc"),("pbs-sync","sync")):
                    if row["operations"][probe] == "OBSERVED":
                        detail = (pbs.get(field) if field in ("datastores","history") else pbs.get("jobs",{}).get(field)) if type(pbs) is dict else None
                        if type(detail) is not dict or detail.get("visible_count") is None:
                            row["operations"][probe] = "PARSE_FAILED"
                for probe, unit in (("app-docker-unit","docker.service"),("app-pbs-unit","proxmox-backup-proxy.service")):
                    if row["operations"][probe] == "OBSERVED" and not any(r["unit"] == unit and r["state"] == "OBSERVED" for r in appliance["services"]):
                        row["operations"][probe] = "PARSE_FAILED"
            if any(row["operations"][probe] == "OBSERVED"
                   for section in accepted for probe in section_probes[section]):
                row["state"] = "PARTIAL"  # bounded stage, not complete guest inventory
                required = GUEST_PROBES if manager in ("deb", "rpm") else GUEST_PROBES[:3]
                row["bounded_stage_complete"] = bool(not failures and manager and
                    accepted.get("platform", {}).get("status") == "observed" and
                    accepted.get("packages", {}).get("status") == "observed" and
                    (manager == "apk" or accepted.get("systemd", {}).get("status") == "observed") and
                    all(row["operations"][probe] == "OBSERVED" for probe in required) and
                    (not expanded or (row["pve_configuration"]["state"] == "OBSERVED" and all(
                        row["operations"][probe] == "OBSERVED" for probe in GUEST_METADATA_PROBES))) and
                    (not direct or all(row["operations"][probe] in ("OBSERVED", "UNSUPPORTED") for probe in QGA_DIRECT_PROBES)) and
                    (plan.get("runtime_profile") != GUEST_RUNTIME_PROFILE or row["operations"][GUEST_RUNTIME_PROBE] == "OBSERVED"))
            else:
                row["state"] = "PARSE_FAILED" if failures else "UNKNOWN"
            row["evidence_operations"] = [op for op in verdict["sealed_evidence"] if op.startswith(prefix)]
    finally:
        os.close(fd)
    if verify_local(path) != verdict:
        raise LocalAuditError("Guest run changed during analysis")
    return {"schema": GUEST_REPORT_SCHEMA, "private_only": True, "integrity_verified": verdict["integrity_verified"],
            "full_inventory_verified": False, "fresh_inventory_matched": fresh, "guests": rows,
            "bounded_stage_complete": verdict["integrity_verified"] and fresh and all(row["bounded_stage_complete"] for row in rows),
            "origin_cross_run_verified": False,
            "origin_run": plan["origin_run"], "origin_inventory_sha256": plan["origin_inventory_sha256"],
            "source_observed_sha256": verdict["source_observed_sha256"], "analysis_source_sha256": _source_digest(),
            "stop_reason": verdict["stop_reason"], "scope": "bounded-guarded-guest-observations",
            **({"schedule_coverage": {"profile": plan["schedule"]["profile"], "discovered": len(rows),
                "eligible": len(admission), "admitted": sum(r in ("ADMITTED", "READMITTED") for r in admission.values()),
                "deferred_by_admission": sum(r not in ("ADMITTED", "READMITTED") for r in admission.values()),
                "admission_reasons": {reason: sum(r == reason for r in admission.values()) for reason in sorted(set(admission.values()))},
                "planned_operations": len(capture_states), "started_operations": len(verdict["allocations"]),
                "not_attempted_operations": sum(state == "NOT_ATTEMPTED" for state in capture_states.values()),
                "stop_reason": verdict["stop_reason"], "full_inventory_verified": False}}
                if admission is not None else {})}


def _personal_runtime_paths(executables, mount_text):
    """Useful bounded private process/mount paths; no args, env, content or ownership."""
    result = {"process_source_state":"UNAVAILABLE","mount_source_state":"UNAVAILABLE",
              "process_paths":[],"data_mount_paths":[],"process_paths_observed":None,
              "data_mount_paths_observed":None,"application_ownership_verified":False}
    projection = _process_executable_observation(executables)
    if projection["state"] in ("OBSERVED","PARTIAL"):
        result["process_source_state"] = projection["state"]
        counts = {}
        for line in executables.splitlines():
            match = re.fullmatch(r" *([1-9][0-9]{0,9}) +(/[A-Za-z0-9_./+@:-]{1,511})",line)
            if match and all(p not in ("",".","..") for p in match[2][1:].split("/")):
                counts[match[2]] = counts.get(match[2],0)+1
        result["process_paths_observed"] = len(counts)
        result["process_paths"] = [{"path":p,"reported_process_count":counts[p]} for p in sorted(counts)[:24]]
        if len(counts)>24:
            result["process_source_state"]="PARTIAL_SAMPLE_LIMIT"
    mounts = _mount_relation_index(mount_text)
    if mounts is not None:
        selected=[]
        for path, entries in sorted(mounts.items()):
            if (len(entries)==1 and len(path)<=511 and
                    any(path==root or path.startswith(root+"/") for root in ("/var/lib","/srv","/opt","/mnt","/media","/data"))):
                selected.append({"mountpoint":path,"filesystem":entries[0][2],
                                 "scope":"reported-mount-not-application-data-ownership"})
        result["mount_source_state"]="OBSERVED" if len(selected)<=24 else "PARTIAL_SAMPLE_LIMIT"
        result["data_mount_paths_observed"]=len(selected)
        result["data_mount_paths"]=selected[:24]
    return result


def _personal_guest_appliance(values, packages, prefix, origin):
    """Reuse the PBS job/task projector; private configured paths only."""
    from .admin_readonly_projection import project_pbs_local
    rows = packages.get("packages", []) if type(packages) is dict and packages.get("status") == "observed" else []
    installed = next((row.get("version") for row in rows if row["name"].split(":",1)[0] == "proxmox-backup-server"), None)
    def data(probe):
        value, state = values.get(probe, (None,"unavailable"))
        if state != "observed" or type(value) is not str or len(value) > PARSE_CAP:
            return None
        try:
            obj = json.loads(value,object_pairs_hook=_unique_pairs,parse_constant=_invalid_constant,parse_float=_finite_float)
            return obj if type(obj) is list else None
        except (ValueError,TypeError,RecursionError):
            return None
    out = {"scope":"guarded-local-lxc-application-metadata-not-content-or-runtime-ownership",
           "pbs":None,"services":[],"restore_verified":False}
    if type(installed) is str:
        # Deterministic private-only correlation key, not a Safe pseudonym.
        secret = hashlib.sha256(("private-pbs:" + origin + ":" + prefix).encode()).digest()
        ds = data("pbs-datastores")
        try:
            detail = project_pbs_local(installed,None,None,ds,data("pbs-verify"),data("pbs-prune"),
                                       data("pbs-gc"),data("pbs-sync"),data("pbs-tasks"),secret=secret,detailed_jobs=True)
            paths = []
            if detail["datastores"]["visible_count"] is not None:
                for row in ds:
                    path = row.get("path")
                    if type(path) is str and re.fullmatch(r"/[A-Za-z0-9_./+@:-]{1,511}",path) and all(p not in ("",".","..") for p in path[1:].split("/")):
                        paths.append({"name":row["name"],"configured_path":path})
            detail["datastore_paths"] = paths[:16]
            detail["datastore_path_count"] = len(paths)
            out["pbs"] = detail
        except (ValueError,TypeError,KeyError,OverflowError,RecursionError):
            out["pbs"] = {"status":"projection-rejected"}
    executables, exe_state = values.get(GUEST_RUNTIME_PROBE,(None,"unavailable"))
    for probe, unit in (("app-docker-unit","docker.service"),("app-pbs-unit","proxmox-backup-proxy.service")):
        value, state = values.get(probe,(None,"unavailable"))
        if state == "observed":
            out["services"].append(_personal_unit_observation(value,unit,executables if exe_state == "observed" else None))
    return out


def _guest_report_pages(row, index):
    """Bound each private normalized document; explicit paging of large lists."""
    filename = f"guest-{index:03d}.json"
    if len(_metadata_bytes(row)) <= META_CAP:
        return [(filename, row)]
    detail = {**row, "observations": {k: dict(v) for k, v in row["observations"].items()},
              "observation_pages": {}}
    documents = []
    try:
        for section in ("packages", "systemd", "w3_docker"):
            metadata = detail["observations"].get(section, {})
            for field, items in list(metadata.items()):
                if type(items) is not list:
                    continue
                del metadata[field]
                refs = []
                offset = 0
                pending = []
                byte_count = 0
                def flush():
                    nonlocal offset, pending, byte_count
                    doc = {"schema": "pve-deepaudit-local-guest-detail-page-v1", "section": section,
                           "field": field, "offset": offset, "rows": pending}
                    data = _metadata_bytes(doc)
                    if len(data) > META_CAP:
                        raise _RowParseLimit("Technical detail page too large")
                    name = f"guest-{index:03d}-{section}-{field}-{len(refs):04d}.json"
                    refs.append({"file": name, "offset": offset, "rows": len(pending),
                                 "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
                    documents.append((name, doc))
                    offset += len(pending)
                    pending = []
                    byte_count = 0
                for item in items:
                    amount = len(_metadata_bytes(item))
                    if amount > META_CAP - 1024:
                        raise _RowParseLimit("Technical detail row too large")
                    if pending and byte_count + amount > META_CAP - 1024:
                        flush()
                    pending.append(item)
                    byte_count += amount
                if pending:
                    flush()
                detail["observation_pages"].setdefault(section, {})[field] = {"count": offset, "pages": refs}
        if len(_metadata_bytes(detail)) > META_CAP:
            raise _RowParseLimit("Technical detail index too large")
    except _RowParseLimit:
        # No pages have been written yet. Preserve raw and explicit deferral.
        return [(filename, {**row, "state": "DEFERRED_SIZE_LIMIT", "bounded_stage_complete": False,
                            "observations": {}})]
    return [*documents, (filename, detail)]


def _guest_report_documents(report):
    refs = []
    for index, row in enumerate(report["guests"]):
        documents = _guest_report_pages(row, index)
        for name, doc in documents:
            yield name, doc
        name, detail = documents[-1]
        data = _metadata_bytes(detail)
        refs.append({"file": name, "state": detail["state"], "bytes": len(data),
                     "sha256": hashlib.sha256(data).hexdigest()})
    yield "report.json", {**{k: v for k, v in report.items() if k != "guests"}, "guests": refs,
                          "publication_complete": not any(r["state"] == "DEFERRED_SIZE_LIMIT" for r in refs)}


def _write_guest_report(raw, base, report, *, check):
    return _write_local_documents(base, "report", _guest_report_documents(report), check_inputs=check)


def verify_local_guest_report(path, raw):
    """Offline exact deterministic recomputation against the sealed raw run."""
    with _raw_inputs(raw) as check:
        before = verify_local(raw)
        report = analyze_guest_local(raw, verdict=before)
        if not report["integrity_verified"] or before.get("session_cleanup") == "PENDING_ACTIVE_CONTEXT":
            raise LocalAuditError("Unsealed guest run cannot verify technical report")
        fd = _private_dir(path)
        try:
            snapshot = _file_snapshot(fd)
            files = set(snapshot)
            expected = set()
            for name, doc in _guest_report_documents(report):
                expected.add(name)
                if name not in files or _read_blob(fd, name, META_CAP, metadata=True) != _metadata_bytes(doc):
                    raise LocalAuditError("Technical report differs from raw-derived projection")
            if files != expected or Path(path).name.startswith("pending-"):
                raise LocalAuditError("Unexpected technical report layout")
            if verify_local(raw) != before:
                raise LocalAuditError("Raw changed during guest report verification")
            check()
            _finish_snapshot(path, fd, snapshot)
            return {"integrity_verified": True, "guest_count": len(report["guests"]),
                    "full_inventory_verified": False}
        finally:
            os.close(fd)


def _guest_safe_count(observations, key, field, status_key="status"):
    item = observations.get(key, {})
    return len(item[field]) if item.get("status") == "observed" and item.get(status_key) == "observed" and type(item.get(field)) is list else None


def _write_guest_safe(raw, base, verdict, *, check):
    doc = _guest_safe_document(raw, verdict, os.urandom(32))
    return _write_local_documents(base, "safe", (("safe-coverage.json", doc),), check_inputs=check)


def _guest_safe_document(raw, verdict, secret):
    from .privacy_projection import token
    report = analyze_guest_local(raw, verdict=verdict)
    expanded = verdict["guest_plan"].get("metadata_profile") == GUEST_METADATA_PROFILE
    rows = []
    for row in report["guests"]:
        obs = row["observations"]
        rows.append({"guest_ref": token(secret, "local-guest-id", row["vmid"]), "type": row["type"],
                     "state": row["state"], "platform_observed": obs.get("platform", {}).get("status") == "observed",
                     "probe_states": row["operations"], "bounded_stage_complete": row["bounded_stage_complete"],
                     "packages_observed": _guest_safe_count(obs, "packages", "packages"),
                     "services_observed": _guest_safe_count(obs, "systemd", "installed", "unit_files_status"),
                     **({"configuration_state": row["pve_configuration"]["state"]} if expanded else {})})
    doc = {"schema": GUEST_SAFE_SCHEMA_V5 if verdict["guest_plan"].get("appliance_profile") == GUEST_APPLIANCE_PROFILE else GUEST_SAFE_SCHEMA_V4 if verdict["guest_plan"].get("runtime_profile") == GUEST_RUNTIME_PROFILE else GUEST_SAFE_SCHEMA_V3 if verdict["guest_plan"].get("qga_metadata_profile") == QGA_DIRECT_PROFILE else GUEST_SAFE_SCHEMA_V2 if expanded else GUEST_SAFE_SCHEMA, "run_ref": token(secret, "local-guest-run", Path(raw).name),
           "raw_included": False, "full_inventory_verified": False, "fresh_inventory_matched": report["fresh_inventory_matched"],
           "bounded_stage_complete": report["bounded_stage_complete"], "guests": rows}
    _validate_guest_safe(doc)
    if verify_local(raw) != verdict:
        raise LocalAuditError("Guest evidence changed before export")
    return doc


def _validate_guest_safe(doc):
    if (type(doc) is not dict or set(doc) != {"schema", "run_ref", "raw_included", "full_inventory_verified", "fresh_inventory_matched", "bounded_stage_complete", "guests"} or
            doc["schema"] not in (GUEST_SAFE_SCHEMA, GUEST_SAFE_SCHEMA_V2, GUEST_SAFE_SCHEMA_V3, GUEST_SAFE_SCHEMA_V4, GUEST_SAFE_SCHEMA_V5) or doc["raw_included"] is not False or doc["full_inventory_verified"] is not False or
            type(doc["fresh_inventory_matched"]) is not bool or type(doc["bounded_stage_complete"]) is not bool or
            (doc["bounded_stage_complete"] and not doc["fresh_inventory_matched"]) or
            type(doc["run_ref"]) is not str or not re.fullmatch(r"[0-9a-f]{32}", doc["run_ref"]) or
            type(doc["guests"]) is not list or len(doc["guests"]) > 256):
        raise LocalAuditError("Unsafe guest bundle")
    seen = set()
    expanded = doc["schema"] in (GUEST_SAFE_SCHEMA_V2, GUEST_SAFE_SCHEMA_V3, GUEST_SAFE_SCHEMA_V4, GUEST_SAFE_SCHEMA_V5)
    for row in doc["guests"]:
        if (type(row) is not dict or set(row) != ({"guest_ref", "type", "state", "platform_observed", "packages_observed", "services_observed", "probe_states", "bounded_stage_complete"} |
                ({"configuration_state"} if expanded else set())) or
                (expanded and (type(row["configuration_state"]) is not str or row["configuration_state"] not in GUEST_OBSERVATION_STATES or
                 (row["bounded_stage_complete"] and row["configuration_state"] != "OBSERVED") or
                 (not doc["fresh_inventory_matched"] and row["configuration_state"] != "NOT_ATTEMPTED"))) or
                type(row["guest_ref"]) is not str or not re.fullmatch(r"[0-9a-f]{32}", row["guest_ref"]) or row["guest_ref"] in seen or
                row["type"] not in ("lxc", "qemu") or type(row["state"]) is not str or row["state"] not in {"PARTIAL", "UNKNOWN", "GUEST_STOPPED", "ACCESS_UNAVAILABLE",
                                     "DEFERRED_TARGET_LIMIT", "TARGET_CHANGED", "PARSE_FAILED"} or
                type(row["platform_observed"]) is not bool or type(row["bounded_stage_complete"]) is not bool or
                type(row["probe_states"]) is not dict or set(row["probe_states"]) not in (set(), set(GUEST_PROBES +
                    (GUEST_METADATA_PROBES if expanded else ()) +
                    (QGA_DIRECT_PROBES if doc["schema"] in (GUEST_SAFE_SCHEMA_V3, GUEST_SAFE_SCHEMA_V4, GUEST_SAFE_SCHEMA_V5) and row["type"] == "qemu" else ()) +
                    ((GUEST_RUNTIME_PROBE,) if doc["schema"] in (GUEST_SAFE_SCHEMA_V4, GUEST_SAFE_SCHEMA_V5) else ()) +
                    (tuple(GUEST_APPLIANCE_REGISTRY) if doc["schema"] == GUEST_SAFE_SCHEMA_V5 and row["type"] == "lxc" else ()))) or
                any(type(state) is not str or state not in GUEST_OBSERVATION_STATES for state in row["probe_states"].values()) or
                (row["bounded_stage_complete"] and row["state"] not in ("PARTIAL", "GUEST_STOPPED")) or
                (row["bounded_stage_complete"] and row["state"] == "PARTIAL" and (not row["platform_observed"] or row["packages_observed"] is None)) or
                any(row[k] is not None and (type(row[k]) is not int or not 0 <= row[k] <= 10000) for k in ("packages_observed", "services_observed")) or
                (not doc["fresh_inventory_matched"] and row["state"] != "UNKNOWN") or
                (doc["bounded_stage_complete"] and row["state"] not in ("PARTIAL", "GUEST_STOPPED")) or
                (row["state"] != "PARTIAL" and (row["platform_observed"] or row["packages_observed"] is not None or row["services_observed"] is not None))):
            raise LocalAuditError("Unsafe guest bundle row")
        probes = row["probe_states"]
        if ((not doc["fresh_inventory_matched"] or row["state"] in ("ACCESS_UNAVAILABLE", "DEFERRED_TARGET_LIMIT")) and probes or
                row["platform_observed"] and any(probes.get(p) != "OBSERVED" for p in ("kernel", "os")) or
                row["packages_observed"] is not None and probes.get("packages") != "OBSERVED" or
                row["services_observed"] is not None and any(probes.get(p) != "OBSERVED" for p in GUEST_PROBES[3:]) or
                row["state"] == "GUEST_STOPPED" and (probes or row["bounded_stage_complete"] != (not expanded or row["configuration_state"] == "OBSERVED")) or
                row["state"] == "PARTIAL" and "OBSERVED" not in probes.values() or
                row["state"] == "UNKNOWN" and "OBSERVED" in probes.values() or
                (row["state"] == "TARGET_CHANGED") != ("TARGET_CHANGED" in probes.values())):
            raise LocalAuditError("Guest observation contradicts probe states")
        if row["bounded_stage_complete"] and row["state"] == "PARTIAL":
            # The only bounded complete platform profiles are Debian/RPM with
            # all systemd probes observed, or APK with those probes inapplicable.
            service_states = {probes.get(p) for p in GUEST_PROBES[3:]}
            if (any(probes.get(p) != "OBSERVED" for p in GUEST_PROBES[:3]) or
                    (expanded and any(probes.get(p) != "OBSERVED" for p in GUEST_METADATA_PROBES)) or
                    (doc["schema"] in (GUEST_SAFE_SCHEMA_V4, GUEST_SAFE_SCHEMA_V5) and probes.get(GUEST_RUNTIME_PROBE) != "OBSERVED") or
                    (doc["schema"] in (GUEST_SAFE_SCHEMA_V3, GUEST_SAFE_SCHEMA_V4, GUEST_SAFE_SCHEMA_V5) and row["type"] == "qemu" and
                     any(probes.get(p) not in ("OBSERVED", "UNSUPPORTED") for p in QGA_DIRECT_PROBES)) or
                    not ((service_states == {"OBSERVED"} and row["services_observed"] is not None) or
                         (service_states == {"NOT_APPLICABLE"} and row["services_observed"] is None))):
                raise LocalAuditError("Guest bounded completion contradicts probe states")
        seen.add(row["guest_ref"])
    if doc["bounded_stage_complete"] != (doc["fresh_inventory_matched"] and all(row["bounded_stage_complete"] for row in doc["guests"])):
        raise LocalAuditError("Unsafe guest stage completeness")


def verify_guest_origin(guest_run, host_run):
    """Cross-check the recorded origin against the actual separately sealed run."""
    # Internal two-stage execution may verify its own active runs, but
    # standalone origin checks still pin both full private read sets.
    with _raw_inputs(guest_run, host_run, allow_active=True) as check:
        verdict = verify_local(guest_run)
        if verdict["schema"] != SCHEMA_GUEST or not verdict["integrity_verified"]:
            raise LocalAuditError("Sealed guest run required")
        host = verify_local(host_run)
        if host["execution_mode"] != verdict["execution_mode"]:
            raise LocalAuditError("Guest/host execution mode mismatch")
        expected = _guest_source_plan(host_run, verdict["guest_plan"]["node"],
                                      fixture=verdict["execution_mode"] == "SYNTHETIC_FIXTURE",
                                      partition=verdict["guest_plan"].get("partition_profile") == PARTITION_PROFILE,
                                      metadata=verdict["guest_plan"].get("metadata_profile") == GUEST_METADATA_PROFILE,
                                      schedule=verdict["guest_plan"].get("schedule"),
                                      qga_metadata=verdict["guest_plan"].get("qga_metadata_profile") == QGA_DIRECT_PROFILE,
                                      guest_runtime_paths=verdict["guest_plan"].get("runtime_profile") == GUEST_RUNTIME_PROFILE)
        if expected != verdict["guest_plan"]:
            raise LocalAuditError("Guest origin binding mismatch")
        if verify_local(guest_run) != verdict or verify_local(host_run) != host:
            raise LocalAuditError("Linked run changed during origin check")
        check()
        return True


@_guarded_local
def run_local_with_guests(base, *, timeout=30, whole_timeout=1800,
                          per_command_bytes=256 * 1024 * 1024, total_bytes=MAX_RAW,
                          reserve=64 * 1024 * 1024, segment_bytes=SEGMENT_BYTES, qga_package_pages=False,
                          host_domains=False, guest_metadata=False, fair_guest_schedule=False, qga_metadata=False, adaptive_backup_pages=False,
                          backup_task_details=False, dynamic_guest_schedule=False, host_runtime_paths=False, guest_runtime_paths=False, host_backup_artifacts=False,
                          host_personal=False, mounted_backup_metadata=False, personal_extended=False, usb_smart=False,
                          personal_standard=False):
    """Single explicit launch, two sealed stages, one shared raw/time budget.

    The host stage receives at most half initially; unused raw/time budget is
    available to guests. No automatic retries, no production activation.
    """
    _limits(timeout, whole_timeout, per_command_bytes, total_bytes, reserve, v2=True)
    _segment_policy(segment_bytes, per_command_bytes)
    if total_bytes < 2 or whole_timeout < 2:
        raise LocalAuditError("Insufficient two-stage budget")
    deadline = min(time.monotonic() + whole_timeout, _DEADLINE.get())
    host = run_segmented_local(base, timeout=timeout, whole_timeout=whole_timeout // 2,
                               per_command_bytes=per_command_bytes, total_bytes=total_bytes // 2,
                               reserve=reserve, segment_bytes=segment_bytes,
                               **({"host_domains": True} if host_domains else {}),
                               **({"adaptive_backup_pages": True} if adaptive_backup_pages else {}),
                               **({"backup_task_details": True} if backup_task_details else {}),
                               **({"host_runtime_paths": True} if host_runtime_paths else {}),
                               **({"host_backup_artifacts": True} if host_backup_artifacts else {}),
                               **({"host_personal": True} if host_personal else {}),
                               **({"mounted_backup_metadata": True} if mounted_backup_metadata else {}),
                               **({"personal_extended": True} if personal_extended else {}),
                               **({"usb_smart": True} if usb_smart else {}))
    result = {"host_run": str(host), "guest_run": None, "state": "HOST_INVENTORY_UNAVAILABLE"}
    verdict = _personal_verify_call(verify_local, host) if personal_standard else verify_local(host)
    if (not verdict["integrity_verified"] or verdict["stop_reason"] in {"UNCERTAIN_EXECUTION", "CPU_BUDGET"} or
            dict(verdict["outcomes"]).get("pve-guests") != "SUCCESS"):
        return result
    remaining = total_bytes - verdict["raw_bytes_sealed"]
    left = int(deadline - time.monotonic())
    if remaining <= 0 or left <= 0:
        return {**result, "state": "BUDGET_EXHAUSTED"}
    guest = run_guest_local(host, base, timeout=timeout, whole_timeout=left,
                           per_command_bytes=per_command_bytes, total_bytes=remaining,
                           reserve=reserve, segment_bytes=segment_bytes, qga_package_pages=qga_package_pages,
                           **({"guest_metadata": True} if guest_metadata else {}),
                           **({"fair_guest_schedule": True} if fair_guest_schedule else {}),
                            **({"dynamic_guest_schedule": True} if dynamic_guest_schedule else {}),
                           **({"qga_metadata": True} if qga_metadata else {}),
                            **({"guest_runtime_paths": True} if guest_runtime_paths else {}))
    report = _personal_verify_call(analyze_guest_local, guest) if personal_standard else analyze_guest_local(guest)
    if report["integrity_verified"]:
        if personal_standard:
            if not _personal_verify_call(verify_guest_origin, guest, host):
                raise PersonalAuditError("Personal audit guest origin unverified", 4)
        else:
            verify_guest_origin(guest, host)
    return {**result, "guest_run": str(guest), "state": "BOUNDED_STAGE_COMPLETE" if
            verdict["complete"] and report["bounded_stage_complete"] else "PARTIAL"}


def run_maximum_available_preview(base, report_output, *, safe_output=None, timeout=30, whole_timeout=1800,
                                  per_command_bytes=256 * 1024 * 1024, total_bytes=MAX_RAW,
                                  reserve=64 * 1024 * 1024, segment_bytes=SEGMENT_BYTES):
    """One bounded preview launch, with cooperative derived-output deadlines.

    Raw survives deadline failure; independently invoked offline replay is not
    subject to this launch budget. No hard I/O interruption guarantee.
    """
    _limits(timeout, whole_timeout, per_command_bytes, total_bytes, reserve, v2=True)
    _segment_policy(segment_bytes, per_command_bytes)
    deadline = min(_DEADLINE.get(), time.monotonic() + whole_timeout)
    token = _DEADLINE.set(deadline)
    try:
        return _preview_collect_and_report(base, report_output, safe_output=safe_output,
            timeout=timeout, whole_timeout=whole_timeout, per_command_bytes=per_command_bytes,
            total_bytes=total_bytes, reserve=reserve, segment_bytes=segment_bytes, deadline=deadline)
    finally:
        _DEADLINE.reset(token)


def run_personal_local_candidate(base, report_output, *, safe_output=None, timeout=30, whole_timeout=1800,
                                 per_command_bytes=256 * 1024 * 1024, total_bytes=MAX_RAW,
                                 reserve=64 * 1024 * 1024, segment_bytes=SEGMENT_BYTES,
                                 mounted_backup_metadata=False, extended=False, usb_smart=False):
    """UC-R2 one-launch candidate, not a promoted default or live authorization."""
    if type(mounted_backup_metadata) is not bool or type(extended) is not bool or type(usb_smart) is not bool or (usb_smart and not extended):
        raise LocalAuditError("Invalid personal profile flag")
    _limits(timeout, whole_timeout, per_command_bytes, total_bytes, reserve, v2=True)
    _segment_policy(segment_bytes, per_command_bytes)
    deadline = min(_DEADLINE.get(), time.monotonic() + whole_timeout)
    token = _DEADLINE.set(deadline)
    try:
        return _preview_collect_and_report(base, report_output, safe_output=safe_output,
            timeout=timeout, whole_timeout=whole_timeout, per_command_bytes=per_command_bytes,
            total_bytes=total_bytes, reserve=reserve, segment_bytes=segment_bytes, deadline=deadline,
            personal=True, mounted_backup_metadata=mounted_backup_metadata, extended=extended, usb_smart=usb_smart)
    finally:
        _DEADLINE.reset(token)


def _personal_coverage_summary(host, guest):
    """Fixed-domain counts from replayed report, never values or identities.

    Counts refer to source/probe observations, not healthy devices, complete
    inventory, backup restorability, or independently verified guest identity.
    """
    from collections import Counter
    allowed = STATES | GUEST_OBSERVATION_STATES | frozenset({
        "VALIDATED_INPUT", "RAW_CAPTURED", "MISSING", "STANDBY_REPORTED",
        "TRANSPORT_NOT_REVIEWED", "PARTIAL_SAMPLE_LIMIT", "WINDOW_END_OBSERVED_NOT_SNAPSHOT",
        "PARSE_FAILED", "DEFERRED_SIZE_LIMIT", "UNQUALIFIED", "SELECTED"})
    def count(values):
        return dict(sorted(Counter(v if type(v) is str and v in allowed else "UNKNOWN"
                                   for v in values).items()))
    rows = {row["operation"]: row for row in host.get("operations", [])}
    control = host.get("host_control_detail", {})
    inventory = host.get("host_inventory_detail", {})
    personal = inventory.get("personal_host", {})
    sources = {}
    for section in (host.get("host_domain_detail", {}), control, inventory, personal):
        sources.update(section.get("source_states", {}))
    def state(op):
        if op in sources:
            return sources[op]
        row = rows.get(op)
        if row is None:
            return "MISSING"
        if row["collection_state"] != "SUCCESS":
            return row["collection_state"]
        norm = row["normalization_state"]
        return norm if norm in ("OBSERVED", "PARSE_FAILED", "DEFERRED_SIZE_LIMIT") else "RAW_CAPTURED"
    health = personal.get("observations", {}).get("personal", {})
    runtime = personal.get("runtime_path_summary", {})
    host_counts = {
        "hardware": count(state(op) for op in ("kernel", "cpu", "block-devices", "host-memory", "host-block-transport")),
        "internal_storage_health": count((row.get("observation") or {}).get("state", row.get("state", "UNKNOWN"))
                                         for row in health.get("device_health", [])),
        "zfs_lvm_mapping": count(state(op) for op in ("pools", "personal-zpool-status", "personal-zfs-list",
                                                      "personal-dm-info", "personal-dm-status", "personal-dm-deps")),
        "pve_storage_backup": count([state("pve-storage-config"), state("pve-backup-jobs"),
                                     host.get("pagination", {}).get("status", "MISSING")]),
        "host_os_packages_services": count(state(op) for op in ("host-os-release", "host-packages",
                                                               "host-service-files", "host-service-units")),
        "network_firewall": count(state(op) for op in ("interfaces", "ip-route", "ip-links",
                                                       "bridge-vlan-runtime", "nft", "personal-nft-ruleset")),
        "host_application_runtime": count(runtime.get(key, "MISSING") for key in
                                           ("process_source_state", "mount_source_state")),
    }
    guest_counts = None
    if guest is not None:
        targets = guest["guests"]
        def probe_states(probes, kind=None):
            for row in targets:
                if kind is not None and row["type"] != kind:
                    continue
                for probe in probes:
                    yield row["operations"].get(probe, "GUEST_STOPPED" if row["state"] == "GUEST_STOPPED"
                                                else "NOT_ATTEMPTED")
        guest_counts = {
            "inventory": count(row["state"] for row in targets),
            "os_packages_services": count(probe_states(GUEST_PROBES)),
            "network_mounts": count(probe_states(GUEST_METADATA_PROBES)),
            "qga": count(probe_states(QGA_DIRECT_PROBES, "qemu")),
            "local_pbs": count(probe_states(tuple(p for p in GUEST_APPLIANCE_REGISTRY if p.startswith("pbs-")), "lxc")),
            "application_runtime": count(probe_states((GUEST_RUNTIME_PROBE, "app-docker-unit", "app-pbs-unit"))),
        }
    return {"host": host_counts, "device_inventory_qualified": personal.get("device_inventory_qualified") is True,
            "guest": guest_counts, "scope": "fixed-domain-source-probe-counts-not-health-or-completeness"}


def _personal_audit_outcome(host, guest):
    """Grade bounded, verified report coverage, never the health of the server."""
    if host.get("integrity_verified") is not True or (guest is not None and guest.get("integrity_verified") is not True):
        return {"audit_status": "INTEGRITY_UNVERIFIED", "exit_code": 4, "coverage_reasons": ["RAW_INTEGRITY_UNVERIFIED"]}
    rows = {row["operation"]: row for row in host["operations"]}
    control = host.get("host_control_detail", {})
    inventory = host.get("host_inventory_detail", {})
    personal = inventory.get("personal_host", {})
    # Failure of the minimum Host/PVE inventory is not a normal partial audit.
    required = ("kernel", "cpu", "block-devices", "interfaces", "pve-version", "pve-guests")
    essential = [op for op in required if rows.get(op, {}).get("collection_state") != "SUCCESS" or
                 (op in JSON_ROWS and rows.get(op, {}).get("normalization_state") != "OBSERVED")]
    essential += [op for op in ("pve-storage-config", "host-block-transport")
                  if control.get("source_states", {}).get(op) not in ("OBSERVED", "PARTIAL")]
    if essential:
        return {"audit_status": "REQUIRED_COLLECTION_FAILED", "exit_code": 3,
                "coverage_reasons": ["REQUIRED:" + op for op in essential]}
    reasons = []
    if host.get("stop_reason") not in ("PLAN_EXHAUSTED", PAGE_WINDOW_END):
        reasons.append("HOST_STAGE_STOPPED")
    dynamic = {*PERSONAL_HEALTH_IDS, *PERSONAL_USB_IDS, *PERSONAL_BACKUP_IDS, *TASK_DETAIL_IDS, *ADAPTIVE_PAGE_IDS}
    if any(row["collection_state"] != "SUCCESS" or row["normalization_state"] in ("PARSE_FAILED", "DEFERRED_SIZE_LIMIT")
           for op, row in rows.items() if op not in dynamic):
        reasons.append("HOST_COMMAND_OR_NORMALIZATION_PARTIAL")
    for key, section in (("HOST_DOMAIN", host.get("host_domain_detail", {})),
                         ("HOST_INVENTORY", inventory), ("HOST_CONTROL", control),
                         ("HOST_IDENTITY", control.get("kernel_identity", {})), ("PERSONAL_HOST", personal)):
        states = section.get("source_states")
        # A bounded kernel warning text window is an observation, not proof
        # of complete history or absence of faults. Do not generalize this
        # exception to other sources or unsuccessful captures.
        if not states or any(state not in ("OBSERVED", "VALIDATED_INPUT") and not (
                key == "HOST_DOMAIN" and op == "kernel-warnings" and state == "TEXT_OBSERVED"
                and rows.get(op, {}).get("collection_state") == "SUCCESS")
                for op, state in states.items()):
            reasons.append(key + "_PARTIAL")
    if host.get("pagination", {}).get("status") != "WINDOW_END_OBSERVED_NOT_SNAPSHOT":
        reasons.append("BACKUP_INDEX_PARTIAL")
    observations = control.get("observations", {}).get("control", {})
    details = observations.get("backup_task_details", [])
    if control.get("backup_task_detail", {}).get("selected_count") is None or any(
            row["selection_state"] == "SELECTED" and (not row["task_binding_verified"] or row["log_state"] != "OBSERVED")
            for row in details):
        reasons.append("BACKUP_DETAIL_PARTIAL")
    health = personal.get("observations", {}).get("personal", {})
    if personal.get("device_inventory_qualified") is not True or any(
            row["state"] != "TRANSPORT_NOT_REVIEWED" and (
                row["state"] != "SELECTED" or row.get("observation", {}).get("state") not in ("OBSERVED", "STANDBY_REPORTED"))
            for row in health.get("device_health", [])):
        reasons.append("DEVICE_HEALTH_PARTIAL")
    if not health.get("services") or any(row["state"] != "OBSERVED" for row in health["services"]):
        reasons.append("SERVICE_DETAIL_PARTIAL")
    runtime = personal.get("runtime_path_summary", {})
    if any(runtime.get(key) not in ("OBSERVED", "PARTIAL_SAMPLE_LIMIT") for key in ("process_source_state", "mount_source_state")):
        reasons.append("RUNTIME_PATH_PARTIAL")
    if "backup_artifact_inventory" in control and (
            control["backup_artifact_inventory"]["inventory_qualified"] is not True or any(
                row.get("selection_state") == "SELECTED" and (row.get("observation") or {}).get("state") != "OBSERVED"
                for row in observations.get("backup_artifact_stores", []))):
        reasons.append("BACKUP_METADATA_PARTIAL")
    if guest is None or guest.get("fresh_inventory_matched") is not True or guest.get("bounded_stage_complete") is not True:
        reasons.append("GUEST_STAGE_PARTIAL")
    elif any(state not in ("OBSERVED", "NOT_APPLICABLE", "UNSUPPORTED")
             for row in guest["guests"] if row["state"] != "GUEST_STOPPED"
             for probe, state in row["operations"].items() if probe in GUEST_APPLIANCE_REGISTRY):
        reasons.append("GUEST_APPLIANCE_PARTIAL")
    return {"audit_status": "PARTIAL" if reasons else "BOUNDED_SUCCESS",
            "exit_code": 1 if reasons else 0, "coverage_reasons": reasons}


def run_personal_local(base, report_output, *, safe_output=None, timeout=30, whole_timeout=1800,
                       per_command_bytes=256 * 1024 * 1024, total_bytes=MAX_RAW,
                       reserve=64 * 1024 * 1024, segment_bytes=SEGMENT_BYTES,
                       mounted_backup_metadata=False, usb_smart=False):
    """Standard personal profile; no external release or live authorization claim."""
    try:
        if type(mounted_backup_metadata) is not bool or type(usb_smart) is not bool:
            raise LocalAuditError("Invalid personal profile flag")
        _limits(timeout, whole_timeout, per_command_bytes, total_bytes, reserve, v2=True)
        _segment_policy(segment_bytes, per_command_bytes)
        if total_bytes < 2 or whole_timeout < 2:
            raise LocalAuditError("Insufficient two-stage budget")
    except LocalAuditError as exc:
        raise PersonalAuditError(str(exc), 2) from exc
    deadline = min(_DEADLINE.get(), time.monotonic() + whole_timeout)
    token = _DEADLINE.set(deadline)
    try:
        return _preview_collect_and_report(base, report_output, safe_output=safe_output,
            timeout=timeout, whole_timeout=whole_timeout, per_command_bytes=per_command_bytes,
            total_bytes=total_bytes, reserve=reserve, segment_bytes=segment_bytes, deadline=deadline,
            personal=True, mounted_backup_metadata=mounted_backup_metadata, extended=True, usb_smart=usb_smart,
            standard=True)
    finally:
        _DEADLINE.reset(token)


def _preview_collect_and_report(base, report_output, *, safe_output, timeout, whole_timeout,
                                per_command_bytes, total_bytes, reserve, segment_bytes, deadline,
                                personal=False, mounted_backup_metadata=False, extended=False, usb_smart=False,
                                standard=False):
    roots = [Path(base), Path(report_output)] + ([Path(safe_output)] if safe_output is not None else [])
    try:
        for index, path in enumerate(roots):
            _disjoint_output(path, *roots[:index])
            fd = _private_dir(path)
            os.close(fd)
    except (OSError, LocalAuditError) as exc:
        if standard:
            raise PersonalAuditError("Invalid or inaccessible private output directory", 2) from exc
        raise
    if time.monotonic() >= deadline:
        raise LocalAuditError("Preview deadline exhausted before collection")
    result = run_local_with_guests(base, timeout=timeout, whole_timeout=whole_timeout,
        per_command_bytes=per_command_bytes, total_bytes=total_bytes, reserve=reserve, segment_bytes=segment_bytes,
        host_domains=True, adaptive_backup_pages=True, guest_metadata=True,
        fair_guest_schedule=True, qga_package_pages=True, qga_metadata=True, backup_task_details=True,
        dynamic_guest_schedule=True, host_runtime_paths=True, guest_runtime_paths=True,
        **({"host_personal": True} if personal else {}),
        **({"mounted_backup_metadata": True} if mounted_backup_metadata else {}),
        **({"personal_extended": True} if extended else {}),
        **({"usb_smart": True} if usb_smart else {}),
        **({"personal_standard": True} if standard else {}))
    token = _DERIVED_DEADLINE.set(min(_DERIVED_DEADLINE.get(), deadline))
    try:
        _check_derived_deadline()
        return (_preview_derive(result, report_output, safe_output, personal=True,
                                mounted_backup_metadata=mounted_backup_metadata, extended=extended, usb_smart=usb_smart,
                                **({"standard": True} if standard else {})) if personal else
                _preview_derive(result, report_output, safe_output))
    finally:
        _DERIVED_DEADLINE.reset(token)


def _preview_derive(result, report_output, safe_output, *, personal=False, mounted_backup_metadata=False, extended=False, usb_smart=False, standard=False):
    host, guest = Path(result["host_run"]), result["guest_run"]
    hv = _personal_verify_call(verify_local, host) if standard else verify_local(host)
    _check_derived_deadline()
    expected = (*REGISTRY, *HOST_DOMAIN_REGISTRY, *HOST_EXTRA_REGISTRY, *HOST_INVENTORY_REGISTRY,
                *HOST_CONTROL_REGISTRY, *HOST_IDENTITY_REGISTRY, *HOST_RUNTIME_REGISTRY,
                *((*HOST_PERSONAL_REGISTRY, *PERSONAL_HEALTH_IDS) if personal else ()),
                *(HOST_PERSONAL_EXTENDED_REGISTRY if extended else ()), *(PERSONAL_USB_IDS if usb_smart else ()),
                *(PERSONAL_BACKUP_IDS if mounted_backup_metadata else ()), *_host_page_operations(ADAPTIVE_PAGE_IDS, True))
    if tuple(op for op, _ in hv["outcomes"]) != expected:
        if standard:
            raise PersonalAuditError("Personal audit host profile mismatch", 4)
        raise LocalAuditError("Preview host profile mismatch")
    if guest is not None:
        guest = Path(guest)
        gv = _personal_verify_call(verify_local, guest) if standard else verify_local(guest)
        if standard and (not hv["integrity_verified"] or not gv["integrity_verified"]):
            raise PersonalAuditError("Personal audit linked Raw integrity unverified", 4)
        plan = gv.get("guest_plan", {})
        if (plan.get("metadata_profile") != GUEST_METADATA_PROFILE or
                plan.get("partition_profile") != PARTITION_PROFILE or
                plan.get("qga_metadata_profile") != QGA_DIRECT_PROFILE or
                plan.get("schedule", {}).get("profile") != GUEST_DYNAMIC_PROFILE or
                plan.get("runtime_profile") != GUEST_RUNTIME_PROFILE or
                bool(plan.get("appliance_profile")) != extended):
            if standard:
                raise PersonalAuditError("Personal audit guest profile mismatch", 4)
            raise LocalAuditError("Preview guest profile mismatch")
        report = write_local_combined_report(host, guest, report_output)
        verified = (_personal_verify_call(verify_local_combined_report, report, host, guest, personal_status=True) if standard else
                    verify_local_combined_report(report, host, guest))
    else:
        report = write_local_report(host, report_output)
        verified = (_personal_verify_call(verify_local_report, report, host, personal_status=True) if standard else
                    verify_local_report(report, host))
    _check_derived_deadline()
    safe = None
    if safe_output is not None and hv["integrity_verified"]:
        if guest is None:
            safe = write_local_safe_bundle(host, safe_output)
            if standard:
                _personal_verify_call(verify_local_safe_bundle, safe)
            else:
                verify_local_safe_bundle(safe)
        else:
            safe = write_local_combined_safe(host, guest, safe_output)
            if standard:
                _personal_verify_call(verify_local_combined_safe, safe)
            else:
                verify_local_combined_safe(safe)
    _check_derived_deadline()
    if standard:
        return {**result, **verified["personal_outcome"], "profile": "personal-local-v2",
                "private_report": str(report), "safe_bundle": str(safe) if safe is not None else None,
                "safe_export_state": "VERIFIED_LOCAL" if safe is not None else
                    "NOT_REQUESTED" if safe_output is None else "UNSEALED_RAW",
                "full_inventory_verified": False, "default_profile_promoted": True,
                "step10_acceptance": "EXTERNAL_REGISTER"}
    return {**result, "profile": "personal-local-candidate-v2" if extended else "personal-local-candidate-v1" if personal else "maximum-available-preview-v5", "private_report": str(report),
            "safe_bundle": str(safe) if safe is not None else None,
            "safe_export_state": ("VERIFIED_LOCAL" if safe is not None else
                                  "NOT_REQUESTED" if safe_output is None else "UNSEALED_RAW"),
            "full_inventory_verified": False, "step10_complete": False,
            "default_profile_promoted": False}


# Offline combined documents: no legacy receipt, remote call, or live collector.
COMBINED_REPORT_SCHEMA = "pve-deepaudit-local-combined-report-v1"
COMBINED_SAFE_SCHEMA = "pve-deepaudit-local-combined-safe-v1"
COMPARE_SCHEMA = "pve-deepaudit-local-comparison-v1"
COMPARE_SCHEMA_V2 = "pve-deepaudit-local-comparison-v2"


def _write_local_documents(base, kind, documents, *, check_inputs=None):
    _check_derived_deadline()
    if kind not in ("report", "safe", "comparison"):
        raise LocalAuditError("Unregistered document kind")
    base = Path(base)
    parent = _private_dir(base)
    folder = None
    name = kind + "-" + uuid.uuid4().hex
    staging = "pending-" + name
    guard = "publication.pending"
    try:
        folder = _new_dir(parent, staging)
        guard_stamp = _publication_guard(folder, guard)
        expected = _file_snapshot(folder)
        if (set(expected) != {guard} or expected[guard] != guard_stamp or
                _read_blob(folder, guard, 0)["bytes"] != 0):
            raise LocalAuditError("Unexpected initial publication layout")
        for filename, doc in documents:
            _check_derived_deadline()
            if not re.fullmatch(r"[a-z0-9_-]{1,120}\.json", filename):
                raise LocalAuditError("Unregistered document filename")
            _publish(folder, filename, doc)
            stamp = _file_stamp(os.stat(filename, dir_fd=folder, follow_symlinks=False))
            if _read_blob(folder, filename, META_CAP, metadata=True) != _metadata_bytes(doc):
                raise LocalAuditError("Published document changed")
            expected[filename] = stamp
        if _file_snapshot(folder) != expected:
            raise LocalAuditError("Derived document set changed before publication")
        _check_path_binding(base, parent)
        _check_binding(parent, staging, folder)
        if check_inputs is not None:
            check_inputs()
        try:
            os.stat(name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise FileExistsError(name)
        # A partially published set always retains the guard, including when
        # the final directory rename succeeds but the parent fsync fails.
        _check_derived_deadline()
        _rename_noreplace(parent, staging, name)
        os.fsync(parent)
        _check_binding(parent, name, folder)
        _check_path_binding(base, parent)
        if check_inputs is not None:
            check_inputs()
        _finish_snapshot(base / name, folder, expected)
        # The final path-binding check may interleave with replacement of
        # the marker. Never unlink an observed foreign guard; this remains
        # a bounded check, not an atomic fence against a hostile writer.
        if _file_stamp(os.stat(guard, dir_fd=folder, follow_symlinks=False)) != guard_stamp:
            raise LocalAuditError("Derived publication guard changed before commit")
        _check_derived_deadline()
        os.unlink(guard, dir_fd=folder)
        # Guard removal can itself interleave with a namespace change.
        _check_binding(parent, name, folder)
        _check_path_binding(base, parent)
        return base / name
    finally:
        with ExitStack() as closing:
            closing.callback(os.close, parent)
            if folder is not None:
                closing.callback(os.close, folder)


def _disjoint_output(base, *runs):
    for run in runs:
        if Path(base).is_relative_to(Path(run)) or Path(run).is_relative_to(Path(base)):
            raise LocalAuditError("Derived output must be separate from every raw run")


def _host_json(fd, verdict, op):
    if dict(verdict["outcomes"]).get(op) != "SUCCESS":
        return None
    info = verdict["sealed_evidence"][op]["stdout"]
    if info["bytes"] > PARSE_CAP:
        return None
    raw = _verified_stdout(fd, op, info, verdict)
    if len(raw) != info["bytes"] or hashlib.sha256(raw).hexdigest() != info["sha256"]:
        raise LocalAuditError("Host evidence changed before analysis")
    try:
        return json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=_local_task_pairs if op in ADAPTIVE_PAGE_IDS else _unique_pairs, parse_constant=_invalid_constant, parse_float=_finite_float)
    except (ValueError, UnicodeError, RecursionError):
        return None


def _validated_block_tree(data):
    if type(data) is not dict or type(data.get("blockdevices")) is not list:
        return False
    todo = [(row, 0) for row in data["blockdevices"]]
    count = 0
    while todo:
        row, depth = todo.pop()
        count += 1
        if count > 1000 or depth > 20 or type(row) is not dict or not isinstance(row.get("name"), str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", row["name"]):
            return False
        if type(row.get("type")) is not str or not re.fullmatch(r"[a-z0-9_-]{1,40}", row["type"]):
            return False
        children = row.get("children", [])
        if type(children) is not list or len(children) > 1000:
            return False
        todo.extend((child, depth + 1) for child in children)
    return True


def _reported_disk_keys(block):
    """Bounded *reported* identifiers only; not physical identity or provenance."""
    if not _validated_block_tree(block):
        return None
    keys, ambiguous, names, kernel_names = {}, set(), set(), set()
    def label(value):
        if (type(value) is not str or not re.fullmatch(r"[ -~]{1,256}", value) or
                value.strip().lower() in ("", "unknown", "none", "n/a", "null", "not specified", "0", "0000000000000000")):
            return None
        return value.strip()
    for row in block["blockdevices"]:
        if row["type"] != "disk":
            continue
        name, serial, model = row["name"], label(row.get("serial")), label(row.get("model"))
        # A repeated device path makes the observation internally ambiguous.
        if name in names:
            return None
        names.add(name)
        # KNAME is already in the fixed lsblk vector. Distinct display names
        # can refer to one reported kernel device; never count them twice.
        # Missing KNAME (including historical Raw) supplies no new proof.
        kname = row.get("kname")
        if kname is not None:
            if type(kname) is not str or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", kname) or kname in kernel_names:
                return None
            kernel_names.add(kname)
        if serial is None:
            continue
        if serial in keys:
            ambiguous.add(serial)
        keys[serial] = model
    return keys, ambiguous


def _disk_identity_qualification(left, right):
    result = {"state": "UNAVAILABLE", "matching_candidates": None,
              "conflicting_model_candidates": None, "ambiguous_serials": None,
              "physical_identity_verified": False, "guest_incarnation_verified": False,
              "identity_qualified_deltas": None}
    if left is None or right is None:
        return result
    old, old_ambiguous = left
    new, new_ambiguous = right
    ambiguous = old_ambiguous | new_ambiguous
    shared = (old.keys() & new.keys()) - ambiguous
    comparable = [serial for serial in shared if old[serial] is not None and new[serial] is not None]
    return {**result, "state": "REPORTED_MODEL_SERIAL_ONLY",
            "matching_candidates": sum(old[serial] == new[serial] for serial in comparable),
            "conflicting_model_candidates": sum(old[serial] != new[serial] for serial in comparable),
            "ambiguous_serials": len(ambiguous)}


def _host_technical(host, verdict, *, identity_only=False):
    from .metrics import disk_metrics
    from .topology import build_topology, topology_checks
    from .pve_status import guest_lock_checks
    from .privacy_projection import project_network_metadata
    fd = _private_dir(host)
    try:
        block = _host_json(fd, verdict, "block-devices")
        if identity_only:
            return _reported_disk_keys(block)
        resources = _host_json(fd, verdict, "pve-guests")
        interfaces = _host_json(fd, verdict, "interfaces")
        disks, graph = [], {"status": "unavailable", "nodes": [], "edges": [], "arrays": [], "missing": ["validated lsblk unavailable"], "evidence_ids": []}
        findings = []
        if _validated_block_tree(block):
            records = {"lsblk": {"id": "block-devices", "status": "ok", "truncated": False, "_stdout": json.dumps(block, allow_nan=False)}}
            try:
                disks = disk_metrics(records)
                graph = build_topology(records, disks)
                findings.extend(topology_checks(graph))
            except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
                disks = []
                graph = {"status": "unavailable", "nodes": [], "edges": [], "arrays": [], "missing": ["block projection rejected"], "evidence_ids": ["block-devices"]}
        if type(resources) is list and len(resources) <= 256 and all(type(row) is dict and row.get("type") in ("qemu", "lxc") and type(row.get("vmid")) in (str, int) for row in resources):
            findings.extend(guest_lock_checks([{"type": row["type"], "vmid": row["vmid"],
                "lock": row.get("lock"), "inventory_source": "pve-guests"} for row in resources]))
        network = project_network_metadata(json.dumps(interfaces), "ip-address") if interfaces is not None else None
        window = verdict.get("page_window")
        task_counts = []
        if window is not None:
            for op in _backup_page_ids([op for op, _ in verdict["outcomes"]]):
                page = _host_json(fd, verdict, op)
                keys = _local_task_keys(page, window) if page is not None and len(json.dumps(page, allow_nan=False)) <= 120_000 else None
                if keys is not None and len(set(keys)) != len(keys):
                    keys = None
                task_counts.append({"operation": op, "validated_records": len(keys) if keys is not None else None})
        return {"disk_metrics": disks, "storage_topology": graph, "findings": findings,
                "network_structural": json.loads(network) if network is not None else None,
                "backup_page_validation": task_counts,
                "health_complete": False, "guest_storage_attachment_verified": False,
                "scope": "observed-lsblk-lock-network-task-structure-only"}
    finally:
        os.close(fd)


def _mount_relation_index(text):
    """Bounded mountinfo comparison input; never expose raw paths or sources."""
    def path_ok(path):
        return (type(path) is str and 0 < len(path) <= 4096 and path.startswith("/") and
                (path == "/" or all(p not in ("", ".", "..") for p in path[1:].split("/"))) and
                all(32 <= ord(c) != 127 and c != "\\" for c in path))
    if type(text) is not str or len(text) > PARSE_CAP:
        return None
    lines = text.splitlines()
    if not 0 < len(lines) <= 8192:
        return None
    rows, ids = {}, set()
    for line in lines:
        left, sep, right = line.partition(" - ")
        a, b = left.split(), right.split()
        if (not sep or len(a) < 6 or len(b) != 3 or
                not all(re.fullmatch(r"[1-9][0-9]{0,9}", x) for x in a[:2]) or a[0] in ids or
                not re.fullmatch(r"[0-9]{1,10}:[0-9]{1,10}", a[2]) or
                not path_ok(a[3]) or not path_ok(a[4]) or
                not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", b[0]) or
                not 0 < len(b[1]) <= 4096 or "\\" in b[1] or any(ord(c) < 32 or ord(c) == 127 for c in b[1])):
            return None
        ids.add(a[0])
        rows.setdefault(a[4], []).append((a[2], a[3], b[0], b[1]))
    return rows if "/" in rows else None


def _lv_snapshot(value):
    """Qualify flat lsblk LV identity rows, not VG or thin-pool membership."""
    if type(value) is not dict or set(value) != {"blockdevices"}:
        return None
    rows = value["blockdevices"]
    if type(rows) is not list or len(rows) > 1000:
        return None
    volumes, numbers, sequences = {}, set(), set()
    for row in rows:
        if type(row) is not dict or "children" in row or type(row.get("type")) is not str:
            return None
        number = row.get("maj:min")
        if (type(number) is not str or not re.fullmatch(r"[1-9][0-9]{0,3}:(?:0|[1-9][0-9]{0,6})", number) or
                int(number.split(":")[0]) >= 4096 or int(number.split(":")[1]) >= 2**20 or number in numbers):
            return None
        numbers.add(number)
        if row["type"] != "lvm":
            continue
        name, kname, seq = row.get("name"), row.get("kname"), row.get("disk-seq")
        if (type(name) is not str or not re.fullmatch(r"[A-Za-z0-9_.+-]{1,255}", name) or
                type(kname) is not str or not re.fullmatch(r"dm-(?:0|[1-9][0-9]{0,9})", kname) or
                type(seq) is not int or not 0 < seq < 2**64 or name in volumes or seq in sequences or
                any(v[0] == kname for v in volumes.values())):
            return None
        volumes[name] = (kname, number, seq)
        sequences.add(seq)
    return volumes


def _lv_mount_identity(expected, mount_number, snapshots):
    """Prior host pair plus guest dev_t; not temporal bracketing of the guest."""
    if snapshots is None:
        return "HOST_INSTANCE_SOURCE_UNAVAILABLE"
    boot_before, before, after, boot_after = snapshots
    if (type(boot_before) is not str or not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot_before) or
            boot_before == "00000000-0000-0000-0000-000000000000" or type(boot_after) is not str):
        return "HOST_BOOT_UNQUALIFIED"
    if boot_before != boot_after:
        return "HOST_BOOT_CHANGED"
    left, right = _lv_snapshot(before), _lv_snapshot(after)
    if left is None or right is None:
        return "HOST_LV_SNAPSHOT_UNQUALIFIED"
    if expected not in left or expected not in right:
        return "HOST_LV_NOT_OBSERVED_IN_BOTH"
    if left[expected] != right[expected]:
        return "HOST_LV_INSTANCE_CHANGED"
    return "PRIOR_HOST_LV_DEV_T_AGREES" if left[expected][1] == mount_number else "GUEST_DEV_T_DIFFERS"


def _process_stat_identity(text):
    """Parse Linux proc stat field 22 using the final comm delimiter."""
    if type(text) is not str or not 0 < len(text) <= 8192 or "\x00" in text or not text.endswith("\n"):
        return None
    match = re.fullmatch(r"([1-9][0-9]{0,9}) \((.*)\) ([RSDTtXxZPIKW]) ([0-9 -]+)\n", text, re.DOTALL)
    if match is None or match[3] in ("Z", "X", "x"):
        return None
    fields = match[4].split(" ")
    if len(fields) != 49 or any(not re.fullmatch(r"-?(?:0|[1-9][0-9]{0,19})", f) for f in fields):
        return None
    pid, start = int(match[1]), int(fields[18])
    return (pid, start) if 0 < pid < 2**31 and 0 < start < 2**64 else None


def _process_instance_sample(sample):
    """Offline normalized contract only; no proc access or collector admission."""
    if type(sample) is not dict or set(sample) != {"boot", "pidns", "cgroupns", "stat", "exe_dev", "exe_ino", "cgroup"}:
        return None
    boot, group = sample["boot"], sample["cgroup"]
    if (type(boot) is not str or not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot) or
            boot == "00000000-0000-0000-0000-000000000000" or
            any(type(sample[k]) is not int or not 0 < sample[k] < 2**64 for k in ("pidns", "cgroupns", "exe_ino")) or
            type(sample["exe_dev"]) is not int or not 0 <= sample["exe_dev"] < 2**64 or
            type(group) is not str or not re.fullmatch(r"(?:/[A-Za-z0-9_.@:-]{1,255}){1,32}", group) or
            any(p in (".", "..") for p in group.split("/"))):
        return None
    identity = _process_stat_identity(sample["stat"])
    if identity is None:
        return None
    return (boot, sample["pidns"], sample["cgroupns"], *identity, sample["exe_dev"], sample["exe_ino"], group)


def _service_instance_relation(before, after, unit_before, unit_after, expected_unit):
    """Independent offline main-process binding predicate; never a live proof."""
    result = {"state": "SOURCE_UNQUALIFIED", "reported_instance_agrees": None,
              "live_service_binding_verified": False, "application_binding_verified": False}
    if expected_unit not in ("docker.service", "containerd.service", "podman.service", "crio.service", "kubelet.service"):
        return result
    left, right = _process_instance_sample(before), _process_instance_sample(after)
    if left is None or right is None:
        return result
    if left != right:
        return {**result, "state": "PROCESS_INSTANCE_CHANGED", "reported_instance_agrees": False}
    for unit in (unit_before, unit_after):
        if (type(unit) is not dict or set(unit) != {"unit", "invocation", "main_pid", "control_group", "active", "boot", "pidns", "cgroupns"} or
                unit["unit"] != expected_unit or unit["active"] != "active" or
                type(unit["main_pid"]) is not int or not 0 < unit["main_pid"] < 2**31 or
                type(unit["invocation"]) is not str or not re.fullmatch(r"[0-9a-f]{32}", unit["invocation"]) or unit["invocation"] == "0" * 32 or
                type(unit["control_group"]) is not str or not 0 < len(unit["control_group"]) <= 8192 or
                type(unit["boot"]) is not str or type(unit["pidns"]) is not int or type(unit["cgroupns"]) is not int):
            return result
    if unit_before != unit_after:
        return {**result, "state": "SERVICE_INSTANCE_CHANGED", "reported_instance_agrees": False}
    if (unit_before["boot"], unit_before["pidns"], unit_before["cgroupns"], unit_before["main_pid"], unit_before["control_group"]) != (*left[:4], left[-1]):
        return {**result, "state": "PROCESS_SERVICE_RELATION_DIFFERS", "reported_instance_agrees": False}
    return {**result, "state": "REPORTED_MAIN_PROCESS_INSTANCE_AGREES", "reported_instance_agrees": True}


def _qemu_fd_instance_relation(before, after, guard_before, guard_after, expected_pid, kind, expected, fd_before, fd_after):
    """Offline FD-identity predicate, not a collector or a proof of provenance.

    Expected object must eventually come from an independent reviewed source.
    Normalized object keys: block (major, minor, diskseq), file (mountns,
    st_dev, inode), tap (netns, ifindex). No paths or fd numbers are exported.
    """
    result = {"state": "SOURCE_UNQUALIFIED", "reported_object_agrees": None,
              "effective_attachment_verified": False, "provenance_verified": False}
    if kind not in ("block", "file", "tap") or type(expected_pid) is not int or not 0 < expected_pid < 2**31:
        return result
    def object_key(key):
        if type(key) is not tuple or len(key) != (2 if kind == "tap" else 3) or any(type(n) is not int for n in key):
            return False
        if kind == "block":
            return 0 < key[0] < 4096 and 0 <= key[1] < 2**20 and 0 < key[2] < 2**64
        if kind == "file":
            return 0 < key[0] < 2**64 and 0 <= key[1] < 2**64 and 0 < key[2] < 2**64
        return 0 < key[0] < 2**64 and 0 < key[1] < 2**31
    if not object_key(expected):
        return result
    left, right = _process_instance_sample(before), _process_instance_sample(after)
    if left is None or right is None:
        return result
    if left != right:
        return {**result, "state": "PROCESS_INSTANCE_CHANGED", "reported_object_agrees": False}
    for guard in (guard_before, guard_after):
        if (type(guard) is not tuple or len(guard) != 3 or type(guard[0]) is not str or not re.fullmatch(r"[0-9a-f]{40}", guard[0]) or
                type(guard[1]) is not int or type(guard[2]) is not int or guard[2] < 0):
            return result
    if not _guest_same(guard_before, guard_after) or guard_before[1] != expected_pid or left[3] != expected_pid:
        return {**result, "state": "TARGET_GUARD_DIFFERS", "reported_object_agrees": False}
    for observation in (fd_before, fd_after):
        if (type(observation) is not tuple or len(observation) != 3 or type(observation[0]) is not int or
                not 0 <= observation[0] < 2**31 or observation[1] != kind or not object_key(observation[2])):
            return result
    if fd_before != fd_after:
        return {**result, "state": "FD_OBJECT_CHANGED", "reported_object_agrees": False}
    agrees = fd_before[2] == expected
    return {**result, "state": "REPORTED_FD_OBJECT_AGREES" if agrees else "FD_OBJECT_DIFFERS", "reported_object_agrees": agrees}


def _prior_zfs_mount_relation(expected, guest_number, host_mounts):
    """Prior host mount observation, not dataset GUID, pool membership or bracketing."""
    if host_mounts is None:
        return "HOST_MOUNT_SOURCE_UNAVAILABLE"
    rows = [(path, entry) for path, entries in host_mounts.items() for entry in entries
            if entry[3] == expected]
    if not rows:
        return "HOST_DATASET_NOT_OBSERVED"
    if len(rows) != 1:
        return "HOST_DATASET_MOUNT_AMBIGUOUS"
    path, entry = rows[0]
    if (entry[1:3] != ("/", "zfs") or
            any(len(entries) != 1 for ancestor, entries in host_mounts.items()
                if ancestor == "/" or ancestor == path or path.startswith(ancestor + "/"))):
        return "HOST_DATASET_MOUNT_UNQUALIFIED"
    return "PRIOR_HOST_ZFS_DEV_T_AGREES" if entry[0] == guest_number else "GUEST_ZFS_DEV_T_DIFFERS"


def _identity_namespace(value, kind):
    """Strict Linux proc namespace link decoder, not a namespace authority."""
    if type(value) is not str or len(value) > 64:
        return None
    match = re.fullmatch(kind + r":\[([1-9][0-9]{0,19})\]", value)
    return int(match[1]) if match is not None and int(match[1]) < 2**64 else None


def _raw_process_identity(raw):
    """Pure source decoder; caller must establish a reviewed source and order.

    No proc reads, path resolution, namespace entry or process control.
    """
    if type(raw) is not dict or set(raw) != {"boot_text", "stat_text", "pid_link", "cgroup_link",
            "mount_link", "net_link", "exe_stat", "cgroup_text"}:
        return None
    boot, cgroup, exe = raw["boot_text"], raw["cgroup_text"], raw["exe_stat"]
    if (type(boot) is not str or len(boot) != 37 or not boot.endswith("\n") or
            type(cgroup) is not str or not 0 < len(cgroup) <= 8192 or
            not cgroup.startswith("0::/") or not cgroup.endswith("\n") or cgroup.count("\n") != 1 or
            type(exe) is not tuple or len(exe) != 3 or any(type(n) is not int for n in exe) or
            not 0 <= exe[2] < 2**16 or not stat.S_ISREG(exe[2])):
        return None
    namespaces = [_identity_namespace(raw[k + "_link"], kind) for k, kind in
                  (("pid", "pid"), ("cgroup", "cgroup"), ("mount", "mnt"), ("net", "net"))]
    if None in namespaces:
        return None
    sample = {"boot": boot[:-1], "pidns": namespaces[0], "cgroupns": namespaces[1],
              "stat": raw["stat_text"], "exe_dev": exe[0], "exe_ino": exe[1], "cgroup": cgroup[3:-1]}
    if _process_instance_sample(sample) is None:
        return None
    return sample, namespaces[2], namespaces[3]


def _regular_fd_source(raw, mount_namespace):
    """Require a matching fdinfo inode and regular-file stat; no FD duplication."""
    if (type(raw) is not dict or set(raw) != {"fd", "fdinfo", "stat"} or
            type(raw["fd"]) is not int or not 0 <= raw["fd"] < 2**31 or
            type(mount_namespace) is not int or not 0 < mount_namespace < 2**64):
        return None
    info, observed = raw["fdinfo"], raw["stat"]
    if (type(info) is not str or not 0 < len(info) <= 4096 or not info.endswith("\n") or
            type(observed) is not tuple or len(observed) != 3 or any(type(n) is not int for n in observed) or
            not 0 <= observed[0] < 2**64 or not 0 < observed[1] < 2**64 or
            not 0 <= observed[2] < 2**16 or not stat.S_ISREG(observed[2])):
        return None
    fields = {}
    for line in info[:-1].split("\n"):
        m = re.fullmatch(r"(pos|flags|mnt_id|ino):[ \t]+([0-9]{1,20})", line)
        if m is None or m[1] in fields:
            return None
        fields[m[1]] = m[2]
    if (set(fields) != {"pos", "flags", "mnt_id", "ino"} or
            not re.fullmatch(r"[0-7]{1,20}", fields["flags"]) or
            int(fields["pos"]) >= 2**64 or int(fields["flags"], 8) >= 2**64 or
            not 0 < int(fields["mnt_id"]) < 2**64 or int(fields["ino"]) != observed[1]):
        return None
    return (raw["fd"], "file", (mount_namespace, observed[0], observed[1])), int(fields["mnt_id"])


def _qemu_file_source_relation(before, after, guard_before, guard_after, expected_pid, expected, fd_before, fd_after):
    """Independent expected (mount namespace, mount ID, dev, inode) contract."""
    denied = {"state": "SOURCE_UNQUALIFIED", "reported_object_agrees": None,
              "effective_attachment_verified": False, "provenance_verified": False}
    left, right = _raw_process_identity(before), _raw_process_identity(after)
    if (left is None or right is None or type(expected) is not tuple or len(expected) != 4 or
            any(type(n) is not int for n in expected) or not 0 < expected[1] < 2**64):
        return denied
    if left[1:] != right[1:]:
        return {**denied, "state": "PROCESS_NAMESPACE_CHANGED", "reported_object_agrees": False}
    first, last = _regular_fd_source(fd_before, left[1]), _regular_fd_source(fd_after, right[1])
    if first is None or last is None:
        return denied
    if first[1] != last[1]:
        return {**denied, "state": "FD_MOUNT_CHANGED", "reported_object_agrees": False}
    if first[1] != expected[1]:
        return {**denied, "state": "FD_MOUNT_DIFFERS", "reported_object_agrees": False}
    return _qemu_fd_instance_relation(left[0], right[0], guard_before, guard_after, expected_pid,
            "file", (expected[0], expected[2], expected[3]), first[0], last[0])


def _systemd_show_identity(text, manager):
    """Exact show properties and independent manager context, not list-unit labels."""
    if (type(text) is not str or not 0 < len(text) <= 8192 or not text.endswith("\n") or
            type(manager) is not dict or set(manager) != {"boot", "pidns", "cgroupns"}):
        return None
    keys = {"Id", "InvocationID", "MainPID", "ControlGroup", "ActiveState"}
    fields = {}
    for line in text[:-1].split("\n"):
        key, sep, value = line.partition("=")
        if not sep or key not in keys or key in fields or not value or any(ord(c) < 32 or ord(c) == 127 for c in value):
            return None
        fields[key] = value
    if set(fields) != keys or not re.fullmatch(r"[1-9][0-9]{0,9}", fields["MainPID"]):
        return None
    return {**manager, "unit": fields["Id"], "invocation": fields["InvocationID"],
            "main_pid": int(fields["MainPID"]), "control_group": fields["ControlGroup"], "active": fields["ActiveState"]}


def _service_source_relation(before, after, show_before, show_after, manager_before, manager_after, unit):
    denied = {"state": "SOURCE_UNQUALIFIED", "reported_instance_agrees": None,
              "live_service_binding_verified": False, "application_binding_verified": False}
    left, right = _raw_process_identity(before), _raw_process_identity(after)
    if left is None or right is None:
        return denied
    if left[1:] != right[1:]:
        return {**denied, "state": "PROCESS_NAMESPACE_CHANGED", "reported_instance_agrees": False}
    return _service_instance_relation(left[0], right[0], _systemd_show_identity(show_before, manager_before),
                                      _systemd_show_identity(show_after, manager_after), unit)


def _lxc_named_volume_observation(selector, stores, identity, vmid, node, *, snapshots=None, host_mounts=None):
    """Compare only sealed storage declarations and guarded mount source labels.

    No path access, activation or physical device identification. Names never
    leave this function; backend membership is not inferred from a label match.
    """
    from .storage_detail_preview import volume_target
    result = {"state": "STORAGE_CONFIG_UNAVAILABLE", "plugin": None,
              "reported_source_agrees": None, "effective_attachment_verified": False,
              "physical_backing_verified": False, "backend_membership_verified": False}
    stores = _control_rows(stores, "storage", 1024)
    parsed = volume_target(selector)
    if stores is None:
        return result
    if parsed is None or type(vmid) is not str or not re.fullmatch(r"[1-9][0-9]{2,8}", vmid):
        return {**result, "state": "UNQUALIFIED_VOLUME_SELECTOR"}
    storage, volume = parsed
    store = next((row for row in stores if row["storage"] == storage), None)
    if store is None:
        return {**result, "state": "STORAGE_DECLARATION_NOT_OBSERVED"}
    plugin = store.get("type")
    if plugin not in ("zfspool", "lvm", "lvmthin"):
        return {**result, "state": "BACKEND_RELATION_NOT_REVIEWED"}
    result["plugin"] = plugin
    content, nodes = store.get("content"), store.get("nodes")
    if (any(type(store.get(key, 0)) not in (int, str, bool) or store.get(key, 0) not in (0, "0", False)
            for key in ("disable", "shared")) or type(content) is not str or
            not {"rootdir", "ct-vol"}.intersection(content.split(",")) or
            type(node) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,62}", node) or
            (nodes is not None and (type(nodes) is not str or
             not all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,62}", n) for n in nodes.split(",")) or
             node not in nodes.split(",")))):
        return {**result, "state": "STORAGE_DECLARATION_UNQUALIFIED"}
    name = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,126}"
    if plugin == "zfspool":
        pool = store.get("pool")
        if (type(pool) is not str or len(pool) > 240 or not all(re.fullmatch(name, p) for p in pool.split("/")) or
                not re.fullmatch(r"subvol-" + vmid + r"-disk-[0-9]{1,9}", volume)):
            return {**result, "state": "UNQUALIFIED_VOLUME_SELECTOR"}
        expected = {pool + "/" + volume}
        filesystems = ("zfs",)
    else:
        vg, thin = store.get("vgname"), store.get("thinpool")
        if (type(vg) is not str or not re.fullmatch(name, vg) or
                (plugin == "lvmthin" and (type(thin) is not str or not re.fullmatch(name, thin))) or
                not re.fullmatch(r"vm-" + vmid + r"-disk-[0-9]{1,9}", volume)):
            return {**result, "state": "UNQUALIFIED_VOLUME_SELECTOR"}
        expected = {"/dev/" + vg + "/" + volume,
                    "/dev/mapper/" + vg.replace("-", "--") + "-" + volume.replace("-", "--")}
        filesystems = ("ext4", "xfs")
    if identity is None:
        return {**result, "state": "GUARDED_MOUNT_SOURCE_UNAVAILABLE"}
    device, root, fs, source = identity
    if root != "/" or fs not in filesystems or (plugin != "zfspool" and int(device.split(":")[0]) == 0):
        return {**result, "state": "MOUNT_SHAPE_UNQUALIFIED"}
    agrees = source in expected
    if plugin in ("lvm", "lvmthin") and agrees:
        mapper = vg.replace("-", "--") + "-" + volume.replace("-", "--")
        result["prior_host_lv_relation"] = _lv_mount_identity(mapper, device, snapshots)
        result["guest_time_bracketed"] = False
    elif plugin == "zfspool" and agrees:
        result["prior_host_zfs_relation"] = _prior_zfs_mount_relation(source, device, host_mounts)
        result["guest_time_bracketed"] = False
    return {**result, "state": "REPORTED_VOLUME_SOURCE_AGREES" if agrees else "REPORTED_VOLUME_SOURCE_DIFFERS",
            "reported_source_agrees": agrees}


def _lxc_mount_relations(config, host_text, guest_text, *, stores=None, vmid=None, node=None, snapshots=None):
    """Exact namespace mount observations; not physical or effective attachment proof."""
    from .storage_detail_preview import volume_target
    host, guest = _mount_relation_index(host_text), _mount_relation_index(guest_text)
    def canonical(path):
        return (type(path) is str and 0 < len(path) <= 4096 and path.startswith("/") and
                (path == "/" or all(p not in ("", ".", "..") for p in path[1:].split("/"))) and
                all(33 <= ord(c) != 127 and c != "\\" for c in path))
    def exact(index, path):
        if index is None:
            return "SOURCE_UNAVAILABLE", None
        if any(len(v) != 1 for p, v in index.items() if p == "/" or p == path or path.startswith(p + "/")):
            return "AMBIGUOUS_MOUNT_HIERARCHY", None
        return ("EXACT_MOUNT_OBSERVED", index[path][0]) if path in index else ("EXACT_MOUNT_NOT_OBSERVED", None)
    result = {"scope": "guarded-lxc-and-host-mount-namespace-correlation", "host_mount_inventory_qualified": host is not None,
              "guest_mount_inventory_qualified": guest is not None, "effective_attachment_verified": False, "rows": []}
    if type(config) is not dict or len(config) > 1024:
        result["state"] = "CONFIGURATION_UNAVAILABLE"
        return result
    slots = sorted(k for k in config if k == "rootfs" or re.fullmatch(r"mp[0-9]{1,3}", k))
    if len(slots) > 128:
        result["state"] = "DEFERRED_SIZE_LIMIT"
        return result
    result["state"] = "OBSERVED" if guest is not None else "MOUNT_SOURCE_UNAVAILABLE"
    targets = {}
    for slot in slots:
        value = config[slot]
        row = {"slot": slot, "state": "UNQUALIFIED_SELECTOR", "guest_mount_state": None,
               "host_mount_state": None, "same_reported_mount_identity": None}
        result["rows"].append(row)
        if type(value) is not str or not 0 < len(value) <= 4096:
            continue
        parts = value.split(",")
        fields = [p.partition("=") for p in parts[1:]]
        if any(not sep or not k or not v or k in ("volume", "file") for k, sep, v in fields) or len({k for k, _, _ in fields}) != len(fields):
            continue
        source = parts[0].removeprefix("volume=")
        destinations = [v for k, _, v in fields if k == "mp"]
        if slot == "rootfs":
            if destinations:
                continue
            target = "/"
        elif len(destinations) == 1 and canonical(destinations[0]) and destinations[0] != "/":
            target = destinations[0]
        else:
            continue
        bind = canonical(source) and source != "/" and slot != "rootfs"
        if not bind and volume_target(source) is None:
            continue
        targets.setdefault(target, []).append(row)
        row["guest_mount_state"], guest_identity = exact(guest, target)
        if not bind:
            row["state"] = "GUEST_MOUNT_TARGET_ONLY"
            if vmid is not None:
                row["named_volume_observation"] = _lxc_named_volume_observation(source, stores, guest_identity, vmid, node, snapshots=snapshots, host_mounts=host)
            continue
        row["host_mount_state"], host_identity = exact(host, source)
        if host_identity is None or guest_identity is None:
            row["state"] = "BIND_RELATION_UNQUALIFIED"
        else:
            row["same_reported_mount_identity"] = host_identity == guest_identity
            row["state"] = "BIND_MOUNT_OBSERVATIONS_AGREE" if host_identity == guest_identity else "BIND_MOUNT_OBSERVATIONS_DIFFER"
    for matches in targets.values():
        if len(matches) > 1:
            for row in matches:
                row.update(state="AMBIGUOUS_CONFIGURED_TARGET", guest_mount_state=None,
                           host_mount_state=None, same_reported_mount_identity=None)
                row.pop("named_volume_observation", None)
    return result


def _sealed_lxc_mount_relations(host_fd, guest_fd, hv, gv, guest_report):
    plan, size = gv["guest_plan"], gv["segment_bytes"]
    stores = _host_json(host_fd, hv, "pve-storage-config")
    snapshots = None
    identity_ops = ("device-boot-before", "device-instance-before", "device-instance-after", "device-boot-after")
    if all(dict(hv["outcomes"]).get(op) == "SUCCESS" for op in identity_ops):
        boots = []
        for op in (identity_ops[0], identity_ops[3]):
            info = hv["sealed_evidence"][op]["stdout"]
            try:
                boots.append(_verified_stdout(host_fd, op, info, hv).decode("ascii").strip() if info["bytes"] <= 64 else None)
            except UnicodeError:
                boots.append(None)
        snapshots = (boots[0], _host_json(host_fd, hv, identity_ops[1]),
                     _host_json(host_fd, hv, identity_ops[2]), boots[1])
    host_text = None
    if dict(hv["outcomes"]).get("host-mountinfo") == "SUCCESS":
        info = hv["sealed_evidence"]["host-mountinfo"]["stdout"]
        if info["bytes"] <= PARSE_CAP:
            try:
                host_text = _verified_stdout(host_fd, "host-mountinfo", info, hv).decode("utf-8", errors="strict")
            except UnicodeError:
                pass
    selected = {t["vmid"]: (i, t) for i, t in enumerate(_guest_selected(plan))}
    result = {}
    for row in guest_report["guests"]:
        if row["type"] != "lxc":
            continue
        entry = {"state": "GUARDED_MOUNT_EVIDENCE_UNAVAILABLE", "rows": [], "effective_attachment_verified": False}
        result[row["vmid"]] = entry
        if (row["vmid"] not in selected or row.get("pve_configuration", {}).get("state") != "OBSERVED" or
                row.get("operations", {}).get("mountinfo") != "OBSERVED"):
            continue
        index, target = selected[row["vmid"]]
        prefix = f"g{index:03d}-mountinfo"
        state, text = _guest_observation(guest_fd, plan, target, prefix, size)
        before = _guest_json(guest_fd, prefix + "-pre-config", size)
        after = _guest_json(guest_fd, prefix + "-post-config", size)
        if state != "OBSERVED" or type(before) is not dict or before != after:
            continue
        entry = _lxc_mount_relations(before, host_text, text, stores=stores, vmid=target["vmid"], node=plan["node"], snapshots=snapshots)
        entry["evidence_operations"] = (["pve-storage-config"] if stores is not None else []) + (["host-mountinfo"] if host_text is not None else []) + (list(identity_ops) if snapshots is not None else []) + [prefix + "-" + phase for phase in GUEST_PHASES]
        result[row["vmid"]] = entry
    return result


def _lxc_network_relations(config, host_links, guest_text, vmid):
    """Correlate observed reciprocal veth indexes and a direct bridge master."""
    from .network_topology import _name
    def index(rows):
        if type(rows) is not list or len(rows) > 512:
            return None
        names, ids = {}, set()
        for item in rows:
            if (type(item) is not dict or _name(item.get("ifname")) is None or
                    type(item.get("ifindex")) is not int or not 0 < item["ifindex"] < 2**31 or
                    item["ifname"] in names or item["ifindex"] in ids):
                return None
            names[item["ifname"]] = item
            ids.add(item["ifindex"])
        return names
    try:
        guest_links = json.loads(guest_text, object_pairs_hook=_unique_pairs, parse_constant=_invalid_constant,
                                 parse_float=_finite_float) if type(guest_text) is str and len(guest_text) <= PARSE_CAP else None
    except (ValueError, RecursionError):
        guest_links = None
    host, guest = index(host_links), index(guest_links)
    result = {"scope": "guarded-lxc-veth-and-host-bridge-observations", "host_link_inventory_qualified": host is not None,
              "guest_link_inventory_qualified": guest is not None, "effective_attachment_verified": False,
              "reachability_verified": False, "rows": []}
    if type(config) is not dict or len(config) > 1024 or type(vmid) is not str or not re.fullmatch(r"[1-9][0-9]{2,8}", vmid):
        result["state"] = "CONFIGURATION_UNAVAILABLE"
        return result
    slots = sorted(k for k in config if re.fullmatch(r"net(?:0|[1-9][0-9]{0,2})", k))
    if len(slots) > 128:
        result["state"] = "DEFERRED_SIZE_LIMIT"
        return result
    result["state"] = "OBSERVED" if host is not None and guest is not None else "LINK_SOURCE_UNAVAILABLE"
    declared = {}
    def kind(item):
        info = item.get("linkinfo")
        return info.get("info_kind") if type(info) is dict else None
    for slot in slots:
        row = {"slot": slot, "state": "UNQUALIFIED_SELECTOR", "reciprocal_peer_indexes_observed": None,
               "direct_bridge_master_observed": None}
        result["rows"].append(row)
        value = config[slot]
        if type(value) is not str or not 0 < len(value) <= 4096:
            continue
        fields = [p.partition("=") for p in value.split(",")]
        if any(not sep or not k or not v for k, sep, v in fields) or len({k for k, _, _ in fields}) != len(fields):
            continue
        opts = {k: v for k, _, v in fields}
        name, bridge = _name(opts.get("name")), _name(opts.get("bridge"))
        port = "veth" + vmid + "i" + slot[3:]
        if (name is None or bridge is None or len(port) > 15 or opts.get("type", "veth") != "veth" or
                opts.get("firewall", "0") not in ("0", "1")):
            continue
        declared.setdefault(name, []).append(row)
        if host is None or guest is None:
            row["state"] = "LINK_SOURCE_UNAVAILABLE"
            continue
        h, g, b = host.get(port), guest.get(name), host.get(bridge)
        if h is None or g is None:
            row["state"] = "EXPECTED_LINK_NOT_OBSERVED"
            continue
        if kind(h) != "veth" or type(h.get("link_index")) is not int or type(g.get("link_index")) is not int:
            row["state"] = "PEER_IDENTITY_UNQUALIFIED"
            continue
        row["reciprocal_peer_indexes_observed"] = h["link_index"] == g["ifindex"] and g["link_index"] == h["ifindex"]
        if not row["reciprocal_peer_indexes_observed"]:
            row["state"] = "PEER_INDEX_MISMATCH"
            continue
        if b is None or kind(b) != "bridge" or _name(h.get("master")) is None:
            row["state"] = "BRIDGE_RELATION_UNQUALIFIED"
            continue
        if opts.get("firewall") == "1":
            row["state"] = _firewall_bridge_chain(host, port, bridge, vmid, slot[3:])
            continue
        row["direct_bridge_master_observed"] = h["master"] == bridge
        row["state"] = "DIRECT_VETH_BRIDGE_OBSERVATIONS_AGREE" if h["master"] == bridge else "OTHER_MASTER_OBSERVED"
    for matches in declared.values():
        if len(matches) > 1:
            for row in matches:
                row.update(state="AMBIGUOUS_CONFIGURED_INTERFACE", reciprocal_peer_indexes_observed=None,
                           direct_bridge_master_observed=None)
    return result


def _declared_vlan_observation(config, host_links, host_vlan, vmid, kind):
    """Compare a declared single VLAN tag to prior reported bridge-port membership."""
    from .network_topology import _name
    result = {"scope": "prior-host-vlan-membership-not-guest-tagging-or-reachability",
              "effective_attachment_verified": False, "reachability_verified": False, "rows": []}
    if (type(config) is not dict or len(config) > 1024 or type(vmid) is not str or
            not re.fullmatch(r"[1-9][0-9]{2,8}", vmid) or kind not in ("qemu", "lxc")):
        return result
    host = None
    if type(host_links) is list and len(host_links) <= 512:
        names, ids = {}, set()
        for item in host_links:
            if (type(item) is not dict or _name(item.get("ifname")) is None or
                    type(item.get("ifindex")) is not int or not 0 < item["ifindex"] < 2**31 or
                    item["ifname"] in names or item["ifindex"] in ids):
                break
            names[item["ifname"]] = item
            ids.add(item["ifindex"])
        else:
            host = names
    membership = _local_bridge_membership(host_vlan)
    slots = sorted(key for key in config if re.fullmatch(r"net(?:0|[1-9][0-9]{0,2})", key))
    if len(slots) > 128:
        return {**result, "state": "DEFERRED_SIZE_LIMIT"}
    for slot in slots:
        value = config[slot]
        if type(value) is not str or not 0 < len(value) <= 4096:
            continue
        fields = [part.partition("=") for part in value.split(",")]
        if not any(key in ("tag", "trunks") for key, _, _ in fields):
            continue
        row = {"slot": slot, "state": "UNQUALIFIED_SELECTOR", "declared_tag": None,
               "reported_membership_observed": None}
        result["rows"].append(row)
        if (any(not sep or not key or not val for key, sep, val in fields) or
                len({key for key, _, _ in fields}) != len(fields)):
            continue
        opts = {key: val for key, _, val in fields}
        if "trunks" in opts:
            row["state"] = "TRUNK_RELATION_NOT_REVIEWED"
            continue
        tag, bridge = opts.get("tag"), _name(opts.get("bridge"))
        if (type(tag) is not str or not re.fullmatch(r"[1-9][0-9]{0,3}", tag) or
                not 1 <= int(tag) <= 4094 or bridge is None or opts.get("firewall", "0") not in ("0", "1") or
                opts.get("link_down", "0") != "0" or (kind == "lxc" and opts.get("type", "veth") != "veth") or
                (kind == "qemu" and fields[0][0] not in ("virtio", "e1000", "e1000e", "rtl8139", "vmxnet3"))):
            continue
        row["declared_tag"] = int(tag)
        if host is None or membership is None:
            row["state"] = "PASSIVE_SOURCE_UNAVAILABLE"
            continue
        port = ("tap" if kind == "qemu" else "veth") + vmid + "i" + slot[3:]
        if len(port) > 15 or port not in host or bridge not in host:
            row["state"] = "EXPECTED_PORT_NOT_OBSERVED"
            continue
        pinfo, binfo = host[port].get("linkinfo"), host[bridge].get("linkinfo")
        pdata = pinfo.get("info_data") if type(pinfo) is dict else None
        if (type(pinfo) is not dict or type(binfo) is not dict or binfo.get("info_kind") != "bridge" or
                (kind == "lxc" and pinfo.get("info_kind") != "veth") or
                (kind == "qemu" and (pinfo.get("info_kind") != "tun" or type(pdata) is not dict or pdata.get("type") != "tap"))):
            row["state"] = "PORT_RELATION_UNQUALIFIED"
            continue
        if opts.get("firewall") == "1":
            if _firewall_bridge_chain(host, port, bridge, vmid, slot[3:]) != "REPORTED_FIREWALL_CHAIN_AGREES":
                row["state"] = "PORT_RELATION_UNQUALIFIED"
                continue
            port = "fwpr" + vmid + "p" + slot[3:]
        elif host[port].get("master") != bridge:
            row["state"] = "PORT_RELATION_UNQUALIFIED"
            continue
        ranges = membership.get(port)
        if ranges is None:
            row["state"] = "PORT_VLAN_NOT_OBSERVED"
            continue
        match = any(low <= int(tag) <= high for low, high in ranges)
        row.update(state="DECLARED_TAG_MEMBERSHIP_OBSERVED" if match else "DECLARED_TAG_NOT_IN_OBSERVED_RANGES",
                   reported_membership_observed=match)
    return result


def _sealed_lxc_network_relations(guest_fd, gv, guest_report, host_links, host_vlan=None):
    plan, size = gv["guest_plan"], gv["segment_bytes"]
    selected = {t["vmid"]: (i, t) for i, t in enumerate(_guest_selected(plan))}
    result = {}
    for row in guest_report["guests"]:
        if row["type"] != "lxc":
            continue
        result[row["vmid"]] = {"state": "GUARDED_LINK_EVIDENCE_UNAVAILABLE", "rows": [],
                               "effective_attachment_verified": False, "reachability_verified": False}
        if (row["vmid"] not in selected or row.get("pve_configuration", {}).get("state") != "OBSERVED" or
                row.get("operations", {}).get("interfaces") != "OBSERVED"):
            continue
        index, target = selected[row["vmid"]]
        prefix = f"g{index:03d}-interfaces"
        state, text = _guest_observation(guest_fd, plan, target, prefix, size)
        before = _guest_json(guest_fd, prefix + "-pre-config", size)
        after = _guest_json(guest_fd, prefix + "-post-config", size)
        if state != "OBSERVED" or type(before) is not dict or before != after:
            continue
        entry = _lxc_network_relations(before, host_links, text, row["vmid"])
        vlan = _declared_vlan_observation(before, host_links, host_vlan, row["vmid"], "lxc")
        if vlan["rows"] or "state" in vlan:
            vlan["evidence_operations"] = (["bridge-vlan-runtime"] if host_vlan is not None else []) + (["ip-links"] if host_links is not None else []) + [prefix + "-" + phase for phase in GUEST_PHASES]
            entry["declared_vlan_observation"] = vlan
        entry["evidence_operations"] = (["ip-links"] if host_links is not None else []) + [prefix + "-" + phase for phase in GUEST_PHASES]
        result[row["vmid"]] = entry
    return result


def _firewall_bridge_chain(host, port, bridge, vmid, index):
    """Reported classic Linux bridge firewall chain; not firewall rules or reachability."""
    fwbr, fwln, fwpr = "fwbr" + vmid + "i" + index, "fwln" + vmid + "i" + index, "fwpr" + vmid + "p" + index
    names = (port, fwbr, fwln, fwpr, bridge)
    if len(set(names)) != 5 or any(len(name) > 15 or name not in host for name in names):
        return "FIREWALL_CHAIN_UNAVAILABLE"
    tap, inner, left, right, outer = (host[name] for name in names)
    def kind(item):
        info = item.get("linkinfo")
        return info.get("info_kind") if type(info) is dict else None
    if kind(inner) != "bridge" or kind(outer) != "bridge" or kind(left) != "veth" or kind(right) != "veth":
        return "FIREWALL_CHAIN_UNQUALIFIED"
    if (type(left.get("link_index")) is not int or type(right.get("link_index")) is not int or
            left["link_index"] != right["ifindex"] or right["link_index"] != left["ifindex"]):
        return "FIREWALL_PEER_INDEX_UNQUALIFIED"
    if (tap.get("master"), left.get("master"), right.get("master")) != (fwbr, fwbr, bridge):
        return "FIREWALL_MASTER_RELATION_DIFFERS"
    return "REPORTED_FIREWALL_CHAIN_AGREES"


def _qemu_network_relations(config, host_links, guest_text, vmid):
    """Correlate reported MAC and direct TAP bridge observations, not live attachment."""
    from .network_topology import _name
    def mac(value):
        if type(value) is not str or not re.fullmatch(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", value):
            return None
        value = value.lower()
        return value if value != "00:00:00:00:00:00" and not int(value[:2], 16) & 1 else None
    host = None
    if type(host_links) is list and len(host_links) <= 512:
        names, indexes = {}, set()
        for item in host_links:
            if (type(item) is not dict or _name(item.get("ifname")) is None or
                    type(item.get("ifindex")) is not int or not 0 < item["ifindex"] < 2**31 or
                    item["ifname"] in names or item["ifindex"] in indexes):
                break
            names[item["ifname"]] = item
            indexes.add(item["ifindex"])
        else:
            host = names
    try:
        data = json.loads(guest_text, object_pairs_hook=_unique_pairs, parse_constant=_invalid_constant,
                          parse_float=_finite_float) if type(guest_text) is str and len(guest_text) <= PARSE_CAP else None
    except (ValueError, RecursionError):
        data = None
    if type(data) is dict and set(data) in ({"data"}, {"result"}):
        data = next(iter(data.values()))
    guest = None
    if type(data) is list and len(data) <= 1024:
        seen, counts = set(), {}
        for item in data:
            name = item.get("name") if type(item) is dict else None
            if type(name) is not str or not 0 < len(name) <= 4096 or "\x00" in name or name in seen:
                break
            seen.add(name)
            address = mac(item.get("hardware-address"))
            if address is not None:
                counts[address] = counts.get(address, 0) + 1
        else:
            guest = counts
    result = {"scope": "guarded-qemu-reported-mac-and-host-tap-bridge-observations",
              "host_link_inventory_qualified": host is not None, "guest_link_inventory_qualified": guest is not None,
              "effective_attachment_verified": False, "reachability_verified": False, "rows": []}
    if type(config) is not dict or len(config) > 1024 or type(vmid) is not str or not re.fullmatch(r"[1-9][0-9]{2,8}", vmid):
        result["state"] = "CONFIGURATION_UNAVAILABLE"
        return result
    slots = sorted(k for k in config if re.fullmatch(r"net(?:0|[1-9][0-9]{0,2})", k))
    if len(slots) > 128:
        result["state"] = "DEFERRED_SIZE_LIMIT"
        return result
    result["state"] = "OBSERVED" if host is not None and guest is not None else "LINK_SOURCE_UNAVAILABLE"
    declared = {}
    for slot in slots:
        row = {"slot": slot, "state": "UNQUALIFIED_SELECTOR", "unique_reported_guest_mac_observed": None,
               "direct_tap_bridge_master_observed": None}
        result["rows"].append(row)
        value = config[slot]
        if type(value) is not str or not 0 < len(value) <= 4096:
            continue
        fields = [p.partition("=") for p in value.split(",")]
        if any(not sep or not k or not v for k, sep, v in fields) or len({k for k, _, _ in fields}) != len(fields):
            continue
        opts = {k: v for k, _, v in fields}
        model = fields[0][0]
        address, bridge = mac(fields[0][2]), _name(opts.get("bridge"))
        port = "tap" + vmid + "i" + slot[3:]
        if (model not in {"virtio", "e1000", "e1000e", "rtl8139", "vmxnet3"} or address is None or bridge is None or
                len(port) > 15 or opts.get("firewall", "0") not in ("0", "1") or opts.get("link_down", "0") != "0" or
                any(k in opts for k in ("model", "macaddr", "trunks", "tag"))):
            continue
        declared.setdefault(address, []).append(row)
        if host is None or guest is None:
            row["state"] = "LINK_SOURCE_UNAVAILABLE"
            continue
        count = guest.get(address, 0)
        row["unique_reported_guest_mac_observed"] = count == 1
        if count != 1:
            row["state"] = "REPORTED_MAC_NOT_OBSERVED" if count == 0 else "AMBIGUOUS_REPORTED_MAC"
            continue
        h, b = host.get(port), host.get(bridge)
        hi = h.get("linkinfo") if h is not None else None
        bi = b.get("linkinfo") if b is not None else None
        hd = hi.get("info_data") if type(hi) is dict else None
        if (type(hi) is not dict or hi.get("info_kind") != "tun" or type(hd) is not dict or hd.get("type") != "tap" or
                type(bi) is not dict or bi.get("info_kind") != "bridge" or _name(h.get("master")) is None):
            row["state"] = "TAP_BRIDGE_RELATION_UNQUALIFIED"
            continue
        if opts.get("firewall") == "1":
            row["state"] = _firewall_bridge_chain(host, port, bridge, vmid, slot[3:])
            continue
        row["direct_tap_bridge_master_observed"] = h["master"] == bridge
        row["state"] = "REPORTED_MAC_AND_DIRECT_TAP_BRIDGE_AGREE" if h["master"] == bridge else "OTHER_MASTER_OBSERVED"
    for matches in declared.values():
        if len(matches) > 1:
            for row in matches:
                row.update(state="AMBIGUOUS_CONFIGURED_MAC", unique_reported_guest_mac_observed=None,
                           direct_tap_bridge_master_observed=None)
    return result


def _sealed_qemu_network_relations(guest_fd, gv, guest_report, host_links, host_vlan=None):
    plan, size = gv["guest_plan"], gv["segment_bytes"]
    selected = {t["vmid"]: (i, t) for i, t in enumerate(_guest_selected(plan))}
    result = {}
    for row in guest_report["guests"]:
        if row["type"] != "qemu":
            continue
        result[row["vmid"]] = {"state": "GUARDED_LINK_EVIDENCE_UNAVAILABLE", "rows": [],
                               "effective_attachment_verified": False, "reachability_verified": False}
        if (row["vmid"] not in selected or row.get("pve_configuration", {}).get("state") != "OBSERVED" or
                row.get("operations", {}).get("qga-network-get-interfaces") != "OBSERVED"):
            continue
        index, target = selected[row["vmid"]]
        prefix = f"g{index:03d}-qga-network-get-interfaces"
        state, text = _guest_observation(guest_fd, plan, target, prefix, size)
        before = _guest_json(guest_fd, prefix + "-pre-config", size)
        after = _guest_json(guest_fd, prefix + "-post-config", size)
        if state != "OBSERVED" or type(before) is not dict or before != after:
            continue
        entry = _qemu_network_relations(before, host_links, text, row["vmid"])
        vlan = _declared_vlan_observation(before, host_links, host_vlan, row["vmid"], "qemu")
        if vlan["rows"] or "state" in vlan:
            vlan["evidence_operations"] = (["bridge-vlan-runtime"] if host_vlan is not None else []) + (["ip-links"] if host_links is not None else []) + [prefix + "-" + phase for phase in GUEST_PHASES]
            entry["declared_vlan_observation"] = vlan
        entry["evidence_operations"] = (["ip-links"] if host_links is not None else []) + [prefix + "-" + phase for phase in GUEST_PHASES]
        result[row["vmid"]] = entry
    return result


def _declared_attachment_correlation(host, guest, links):
    """Cross-stage declared references versus qualified local observations only."""
    from .network_topology import _name
    control = host.get("host_control_detail", {})
    stores = None
    if control.get("source_states", {}).get("pve-storage-config") == "OBSERVED":
        stores = {row["storage"]: row for row in control["observations"]["control"]["storage"]}
    interfaces = None
    if type(links) is list and len(links) <= 512:
        names, indexes = {}, set()
        for item in links:
            if (type(item) is not dict or _name(item.get("ifname")) is None or
                    type(item.get("ifindex")) is not int or not 0 < item["ifindex"] < 2**31 or
                    item["ifname"] in names or item["ifindex"] in indexes):
                break
            info = item.get("linkinfo")
            names[item["ifname"]] = info.get("info_kind") == "bridge" if type(info) is dict and type(info.get("info_kind")) is str else None
            indexes.add(item["ifindex"])
        else:
            interfaces = names
    rows = []
    for target in guest["guests"]:
        config = target.get("pve_configuration", {})
        refs = config.get("declared_references")
        observed = config.get("state") == "OBSERVED" and type(refs) is dict and refs["state"] == "OBSERVED"
        row = {"vmid": target["vmid"], "type": target["type"],
               "configuration_state": config.get("state", "NOT_ATTEMPTED"),
               "reference_state": refs["state"] if type(refs) is dict else "UNAVAILABLE",
               "configuration_evidence": config.get("evidence_operations", []), "references": None,
               "effective_attachment_verified": False}
        if observed:
            row["references"] = []
            for ref in refs["rows"]:
                name, family = ref["reference"], ref["family"]
                source = stores if family == "storage" else interfaces
                match = name in source if name is not None and source is not None else None
                store = stores[name] if family == "storage" and match is True else None
                row["references"].append({**ref, "local_reference_observed": match,
                    "storage_plugin": store["plugin"] if store is not None else None,
                    "storage_disabled_declared": store["disabled"] if store is not None else None,
                    "bridge_kind_observed": interfaces[name] if family == "network" and match is True else None,
                    "host_evidence_id": "pve-storage-config" if family == "storage" else "ip-links"})
        rows.append(row)
    return {"scope": "guest-declarations-versus-local-store-and-link-observations-not-effective-attachments",
            "storage_config_observed": stores is not None, "link_inventory_observed": interfaces is not None,
            "rows": rows, "effective_attachment_verified": False, "reachability_verified": False}


def analyze_local_combined(host_run, guest_run):
    """Cross-link sealed stages while pinning both private input read sets."""
    with _raw_inputs(host_run, guest_run) as check:
        report = _analyze_local_combined(host_run, guest_run)
        check()
        return report


def _analyze_local_combined(host_run, guest_run):
    host_run, guest_run = Path(host_run), Path(guest_run)
    hv, gv = verify_local(host_run), verify_local(guest_run)
    if (not hv["integrity_verified"] or not gv["integrity_verified"] or
            any(v.get("session_cleanup") == "PENDING_ACTIVE_CONTEXT" for v in (hv, gv)) or
            not verify_guest_origin(guest_run, host_run)):
        raise LocalAuditError("Sealed linked host and guest runs required")
    host, guest = analyze_local(host_run), analyze_guest_local(guest_run, verdict=gv)
    detail = _host_technical(host_run, hv)
    if "host_control_detail" in host and gv["guest_plan"].get("metadata_profile") == GUEST_METADATA_PROFILE:
        fd = _private_dir(host_run)
        try:
            links = _host_json(fd, hv, "ip-links")
            detail["declared_attachment_correlation"] = _declared_attachment_correlation(host, guest, links)
            guest_fd = _private_dir(guest_run)
            try:
                mounts = _sealed_lxc_mount_relations(fd, guest_fd, hv, gv, guest)
                vlans = _host_json(fd, hv, "bridge-vlan-runtime")
                networks = _sealed_lxc_network_relations(guest_fd, gv, guest, links, vlans)
                qemu_networks = _sealed_qemu_network_relations(guest_fd, gv, guest, links, vlans)
            finally:
                os.close(guest_fd)
            for row in detail["declared_attachment_correlation"]["rows"]:
                if row["vmid"] in mounts:
                    row["lxc_mount_observation"] = mounts[row["vmid"]]
                if row["vmid"] in networks:
                    row["lxc_network_observation"] = networks[row["vmid"]]
                if row["vmid"] in qemu_networks:
                    row["qemu_network_observation"] = qemu_networks[row["vmid"]]
        finally:
            os.close(fd)
    if verify_local(host_run) != hv or verify_local(guest_run) != gv:
        raise LocalAuditError("Linked raw run changed during analysis")
    return {"schema": COMBINED_REPORT_SCHEMA, "private_only": True, "integrity_verified": True,
            "origin_cross_run_verified": True, "full_inventory_verified": False,
            "host_run": host_run.name, "guest_run": guest_run.name, "host": host, "guest": guest,
            "host_technical": detail, "analysis_source_sha256": _source_digest()}


def _section_pages(section, rows):
    """Deterministic bounded private pages; never silently drop a row."""
    if type(rows) is not list or any(type(row) is not dict for row in rows):
        raise LocalAuditError("Invalid technical section")
    offset, pending, amount, refs = 0, [], 0, []
    for row in chain(rows, (None,)):
        size = 0 if row is None else len(_metadata_bytes(row))
        if size > META_CAP - 1024:
            raise LocalAuditError("Technical row exceeds publication limit; raw retained")
        if pending and (row is None or amount + size > META_CAP - 1024):
            doc = {"schema": "local-technical-page-v1", "section": section, "offset": offset, "rows": pending}
            data = _metadata_bytes(doc)
            if len(data) > META_CAP:
                raise LocalAuditError("Technical page exceeds publication limit")
            filename = f"{section}-{len(refs):04d}.json"
            refs.append({"file": filename, "offset": offset, "rows": len(pending), "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
            yield filename, doc
            offset += len(pending)
            pending, amount = [], 0
        if row is not None:
            pending.append(row)
            amount += size
    yield section + "-index.json", {"section": section, "rows": offset, "pages": refs}


def _host_report_documents(report, filename="report.json"):
    # The old 12/19/23-vector report remains a single document. The new
    # inventory uses the existing deterministic private-page publication.
    if "host_inventory_detail" not in report:
        yield filename, report
        return
    document = dict(report)
    for key, prefix in (("host_inventory_detail", "host-inventory-"), ("host_control_detail", "host-control-")):
        if key not in report:
            continue
        inventory = report[key]
        observations, indexes = {}, {}
        for section, projection in inventory["observations"].items():
            observations[section] = {}
            indexes[section] = {}
            for field, value in projection.items():
                if type(value) is not list:
                    observations[section][field] = value
                    continue
                name = prefix + section + "-" + field
                rows = [{"unit": unit} for unit in value] if field == "failed" else value
                yield from _section_pages(name, rows)
                indexes[section][field] = {"file": name + "-index.json", "count": len(rows)}
        document[key] = {**inventory, "observations": observations, "observation_indexes": indexes}
        if key == "host_inventory_detail" and "personal_host" in inventory:
            personal = inventory["personal_host"]
            section_indexes = {}
            for field, rows in personal["observations"]["personal"].items():
                name = "host-personal-" + field
                yield from _section_pages(name, rows)
                section_indexes[field] = {"file": name + "-index.json", "count": len(rows)}
            document[key]["personal_host"] = {**{k:v for k,v in personal.items() if k != "observations"},
                                                  "observation_indexes": section_indexes}
    # Keep the existing inline representation when it fits, including historical
    # reports. Expanded Personal Local plans can exceed META_CAP even when all
    # individual observations fit. Page the unchanged operation evidence and
    # allocation records rather than raising the cap or dropping provenance.
    if len(_metadata_bytes(document)) > META_CAP:
        sections = {"operations": document.pop("operations")}
        if "allocations" in document:
            sections["allocations"] = [{"operation": op, **allocation}
                                       for op, allocation in sorted(document.pop("allocations").items())]
        indexes = {}
        for key, rows in sections.items():
            section = "host-" + key
            yield from _section_pages(section, rows)
            indexes[key] = {"file": section + "-index.json", "count": len(rows)}
        document["coverage_indexes"] = indexes
    yield filename, document


def _combined_documents(report):
    host, guest, detail = report["host"], report["guest"], report["host_technical"]
    yield from _host_report_documents(host, "host-report.json")
    for filename, doc in _guest_report_documents(guest):
        yield "guest-report.json" if filename == "report.json" else filename, doc
    graph = detail["storage_topology"]
    sections = {"host-disks": detail["disk_metrics"], "host-findings": detail["findings"],
                "host-topology-nodes": graph["nodes"], "host-topology-edges": graph["edges"], "host-topology-arrays": graph["arrays"]}
    correlation = detail.get("declared_attachment_correlation")
    if correlation is not None:
        sections["guest-declared-attachments"] = correlation["rows"]
    for name, rows in sections.items():
        yield from _section_pages(name, rows)
    yield "host-technical.json", {**{k: v for k, v in detail.items() if k not in ("disk_metrics", "findings", "storage_topology", "declared_attachment_correlation")},
                                   **({"declared_attachment_correlation": {k: v for k, v in correlation.items() if k != "rows"}} if correlation is not None else {}),
                                   "storage_topology": {k: v for k, v in graph.items() if k not in ("nodes", "edges", "arrays")},
                                   "section_indexes": [name + "-index.json" for name in sections]}
    yield "combined-report.json", {**{k: v for k, v in report.items() if k not in ("host", "guest", "host_technical")},
                                    "documents": ["host-report.json", "guest-report.json", "host-technical.json"]}


def write_local_combined_report(host_run, guest_run, output):
    _disjoint_output(output, host_run, guest_run)
    with _raw_inputs(host_run, guest_run) as check:
        report = analyze_local_combined(host_run, guest_run)
        return _write_local_documents(output, "report", _combined_documents(report), check_inputs=check)


def verify_local_combined_report(path, host_run, guest_run, *, personal_status=False, coverage_summary=False):
    with _raw_inputs(host_run, guest_run) as check:
        before = (verify_local(host_run), verify_local(guest_run))
        report = analyze_local_combined(host_run, guest_run)
        fd = _private_dir(path)
        try:
            expected = set()
            snapshot = _file_snapshot(fd)
            files = set(snapshot)
            for filename, doc in _combined_documents(report):
                expected.add(filename)
                if filename not in files or _read_blob(fd, filename, META_CAP, metadata=True) != _metadata_bytes(doc):
                    raise LocalAuditError("Combined report differs from sealed raw projection")
            if files != expected or Path(path).name.startswith("pending-"):
                raise LocalAuditError("Combined report layout changed")
            if (verify_local(host_run), verify_local(guest_run)) != before:
                raise LocalAuditError("Linked raw changed during combined report verification")
            check()
            _finish_snapshot(path, fd, snapshot)
            return {"integrity_verified": True, "origin_cross_run_verified": True, "full_inventory_verified": False,
                    **({"personal_outcome": _personal_audit_outcome(report["host"], report["guest"])} if personal_status else {}),
                    **({"personal_coverage": _personal_coverage_summary(report["host"], report["guest"])} if coverage_summary else {})}
        finally:
            os.close(fd)


def _combined_safe_validate(index, host, guest):
    _validate_safe_coverage(host)
    _validate_guest_safe(guest)
    if (index != {"schema": COMBINED_SAFE_SCHEMA, "raw_included": False, "full_inventory_verified": False,
                  "guest_refs_scope": "same-export-only", "documents": ["host-safe.json", "guest-safe.json"]} or
            index["raw_included"] is not False or index["full_inventory_verified"] is not False):
        raise LocalAuditError("Invalid combined Safe Bundle index")
    if host["guest_inventory"]["state"] != "OBSERVED" or {(x["guest_ref"], x["type"]) for x in host["guest_inventory"]["rows"]} != {(x["guest_ref"], x["type"]) for x in guest["guests"]}:
        raise LocalAuditError("Combined Safe Bundle guest identities disagree")
    if guest["fresh_inventory_matched"]:
        # Fresh inventory is required before the guest projection can classify
        # a target. Matching pseudonyms alone do not establish state agreement.
        host_states = {row["guest_ref"]: row["state"] for row in host["guest_inventory"]["rows"]}
        for row in guest["guests"]:
            state = host_states[row["guest_ref"]]
            if ((state == "stopped") != (row["state"] == "GUEST_STOPPED") or
                    state in ("paused", "suspended", "unknown") and row["state"] != "ACCESS_UNAVAILABLE"):
                raise LocalAuditError("Combined Safe Bundle guest states disagree")


def write_local_combined_safe(host_run, guest_run, output):
    _disjoint_output(output, host_run, guest_run)
    host_run, guest_run = Path(host_run), Path(guest_run)
    with _raw_inputs(host_run, guest_run) as check:
        hv, gv = verify_local(host_run), verify_local(guest_run)
        if any(v.get("session_cleanup") == "PENDING_ACTIVE_CONTEXT" for v in (hv, gv)):
            raise LocalAuditError("Session teardown not yet confirmed")
        if not verify_guest_origin(guest_run, host_run):
            raise LocalAuditError("Unverified guest origin")
        secret = os.urandom(32)
        host = _host_safe_document(host_run, hv, secret)
        guest = _guest_safe_document(guest_run, gv, secret)
        index = {"schema": COMBINED_SAFE_SCHEMA, "raw_included": False, "full_inventory_verified": False,
                 "guest_refs_scope": "same-export-only", "documents": ["host-safe.json", "guest-safe.json"]}
        _combined_safe_validate(index, host, guest)
        if verify_local(host_run) != hv or verify_local(guest_run) != gv:
            raise LocalAuditError("Raw changed before combined export")
        return _write_local_documents(output, "safe", (("host-safe.json", host), ("guest-safe.json", guest), ("safe-index.json", index)), check_inputs=check)


def verify_local_combined_safe(path):
    fd = _private_dir(path)
    try:
        files = {"host-safe.json", "guest-safe.json", "safe-index.json"}
        snapshot = _file_snapshot(fd)
        if set(snapshot) != files or Path(path).name.startswith("pending-"):
            raise LocalAuditError("Unexpected combined Safe Bundle layout")
        _combined_safe_validate(_meta(fd, "safe-index.json"), _meta(fd, "host-safe.json"), _meta(fd, "guest-safe.json"))
        _finish_snapshot(path, fd, snapshot)
        return {"schema": COMBINED_SAFE_SCHEMA, "structure_verified": True, "source_authenticated": False, "raw_included": False}
    finally:
        os.close(fd)


# The opt-in successor uses the same private publication/verification path.
# All selectors resolve within one source-pinned C06 session; no arbitrary
# report paths, cross-run incarnation inference, or collection is authorized.
_EXPECTED_SCHEMA = "pve-deepaudit-local-expected-v1"
_TYPED_COMPARE_SCHEMA = "pve-deepaudit-local-comparison-v3"
_W5_FIREWALL = ("enable", "ebtables", "nftables", "policy_in", "policy_out", "policy_forward")
_W5_DOCKER_UNITS = {"Memory":"bytes", "MemorySwap":"bytes_memory_plus_swap", "NanoCpus":"nano_cpus",
                    "CpuQuota":"microseconds", "CpuPeriod":"microseconds", "PidsLimit":"count",
                    "Privileged":None, "CapAdd":None, "CapDrop":None}
_W5_WORKLOAD_UNITS = {"cpu.weight":"weight", "cpu.max":"microseconds", **dict.fromkeys(
    ("memory.min", "memory.low", "memory.high", "memory.max", "memory.swap.max", "memory.current", "memory.swap.current"), "bytes")}


def _w5_check(check):
    from . import mvp02_execution as ex
    if type(check) is not dict or set(check) != {"kind", "selector", "generation", "field", "phase", "unit", "value"}:
        raise LocalAuditError("Invalid typed expectation fields")
    kind, selector, generation, field, phase, unit, value = (check[k] for k in
        ("kind", "selector", "generation", "field", "phase", "unit", "value"))
    if any(type(v) is not str or not 0 < len(v) <= 512 for v in (kind, selector, field, phase)) or not (unit is None or type(unit) is str):
        raise LocalAuditError("Invalid typed expectation selector")
    guest = re.fullmatch(r"(qemu|lxc):([1-9][0-9]{2,8})" + (r"/([0-9a-f]{64})" if kind == "docker" else ""), selector)
    guest_kind = kind in ("guest", "workload", "network", "volume", "docker")
    if (guest_kind and (guest is None or not _is_sha(generation))) or (not guest_kind and generation is not None):
        raise LocalAuditError("Explicit guest generation required")
    ok = False
    number = type(value) is int and 0 <= value < 2**64
    token = ex._p3_token(value)
    try:
        if kind == "guest" and phase in ("declared", "current", "pending", "runtime", "effective"):
            route = {"runtime":"guard-status", "current":ex.W2_CURRENT, "pending":"p3-pending"}.get(phase, "guard-config")
            spec = ex._w2_field_specs(guest[1], route, [field]).get(field)
            if spec is not None:
                expected_unit = spec[-1] if spec[0] in ("uint", "mib", "qmem", "number") else None
                ok = unit == expected_unit and ex._w2_scalar_value(spec, value, normalized=True) == value and value not in (None, {}, "unknown")
        elif kind == "workload" and phase in ("runtime", "effective") and field in _W5_WORKLOAD_UNITS:
            ok = unit == _W5_WORKLOAD_UNITS[field] and ex._w2_g_field(field, {"state":"PARSED", "value":value})
        elif kind in ("network", "volume") and phase in ("declared", "effective"):
            slot, _, member = field.partition(".")
            if kind == "network" and re.fullmatch(r"net[0-9]{1,3}", slot):
                ok = (member == "bridge" and unit is None and ex._p3_ifname(value) or
                      member == "vlan_tag" and unit == "vlan_id" and number and 1 <= value <= 4094 or
                      member == "firewall" and unit is None and type(value) is bool)
            if kind == "volume" and ex._w2_slot(slot) and re.fullmatch(r"(?:ide|sata|scsi|virtio|unused|mp)[0-9]{1,3}|rootfs|efidisk0|tpmstate0", slot):
                from .storage_detail_preview import volume_target
                ok = unit is None and (member == "storage" and token or member == "volume" and type(value) is str and volume_target("fixture:"+value) is not None)
        elif kind == "docker" and guest[1] == "lxc":
            if field in _W5_DOCKER_UNITS and phase in ("declared", "effective"):
                ok = (unit == _W5_DOCKER_UNITS[field] and value is not None and
                      ex._w3_docker_inspect_fields({"HostConfig":{field:value}})["HostConfig"].get(field) == value)
            elif field == "health" and phase == "runtime":
                ok = unit is None and value in ("none", "starting", "healthy", "unhealthy")
            elif field == "restart_policy" and phase == "declared":
                ok = unit is None and value in ("no", "always", "unless-stopped", "on-failure")
        elif kind == "storage" and ex._p3_token(selector) and phase in ("declared", "effective"):
            ok = field in ("disabled", "shared") and unit is None and type(value) is bool
        elif kind == "firewall" and selector == "cluster" and phase in ("declared", "effective"):
            ok = unit is None and field in _W5_FIREWALL and (type(value) is bool if field in _W5_FIREWALL[:3] else value in ("ACCEPT", "DROP", "REJECT"))
        elif kind == "backup-job" and ex._p3_token(selector) and phase in ("declared", "effective"):
            ok = unit is None and (field in ("enabled", "all_guests_declared") and type(value) is bool or field == "storage" and token)
        elif kind == "zpool" and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", selector):
            ok = field in ("size", "allocated", "free") and (phase == "runtime" and unit == "bytes" and number or
                phase == "display" and unit == "display" and type(value) is str and re.fullmatch(r"[0-9]+(?:\.[0-9]+)?[KMGTPEZY]?[B]?", value) is not None)
        elif kind == "zfs-dataset" and ex._p2_name(selector) and "@" not in selector:
            ok = unit == "bytes" and number and (phase == "declared" and field in ("quota", "reservation", "volsize") or phase == "runtime" and field in ("used", "available", "referenced"))
        elif kind == "disk" and re.fullmatch(r"/dev/(?:sd[a-z]+|nvme[0-9]+n[0-9]+)", selector):
            ok = field == "model" and phase == "reported" and unit is None and type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+ -]{0,119}", value) is not None
        elif kind == "pbs" and phase == "runtime":
            ok = (selector == "server" and field == "version" and unit is None and token or
                  re.fullmatch(r"target-[0-7]", selector) is not None and field in ("visible_snapshots", "protected_visible_count", "verified_ok_visible_count") and unit == "count" and number or
                  re.fullmatch(r"store-[0-3]", selector) is not None and field in ("total", "used", "avail") and unit == "bytes" and number)
        elif kind == "host" and selector == "node" and phase == "runtime":
            ok = field == "pve-manager" and unit is None and token
    except (ValueError, TypeError, KeyError, RecursionError):
        ok = False
    if not ok:
        raise LocalAuditError("Unregistered or ill-typed expectation")
    return (kind, selector, generation, field, phase)


def _w5_unique(rows, key, value):
    matches = [row for row in rows if row.get(key) == value]
    return matches[0] if len(matches) == 1 else {}


def _w5_host_rows(fd, host, section, field):
    # All index/page bytes were already reconstructed by the C06 verifier.
    control = host.get("host_control_detail", {})
    inline = control.get("observations", {}).get(section, {}).get(field)
    if type(inline) is list:
        return inline, ["host-report.json"]
    index = control.get("observation_indexes", {}).get(section, {}).get(field)
    if index is None:
        return [], []
    name = f"host-control-{section}-{field}"
    doc = _meta(fd, name+"-index.json")
    rows, refs = [], [name+"-index.json"]
    for i, ref in enumerate(doc["pages"]):
        filename = f"{name}-{i:04d}.json"
        if ref["file"] != filename:
            raise LocalAuditError("Unexpected typed comparison page")
        rows.extend(_meta(fd, filename)["rows"]); refs.append(filename)
    if len(rows) != doc["rows"] or len(rows) != index["count"]:
        raise LocalAuditError("Typed comparison page count mismatch")
    return rows, refs


def _w5_observation(fd, host, guests, report, check):
    kind, selector, generation, field, phase = (check[k] for k in ("kind","selector","generation","field","phase"))
    if phase == "effective":
        return None, "EFFECTIVE_NOT_VERIFIED", [], []
    if kind in ("guest", "workload", "network", "volume", "docker"):
        guest, filename = guests.get(selector.partition("/")[0], ({}, None))
        if (not guest or generation != guest.get("generation") or report.get("inventory_drift_state") != "ENDPOINTS_MATCH" or
                guest.get("state") in ("UNKNOWN", "TARGET_CHANGED", "ACCESS_UNAVAILABLE", "DEFERRED_SIZE_LIMIT")):
            return None, "TARGET_UNQUALIFIED", [], []
        w2 = guest.get("w2_native", {})
        declaration = w2.get("declaration", {})
        ops, refs = declaration.get("evidence_operations", []), [filename]
        if kind == "guest":
            scope = {"declared":"declaration", "current":"current_configuration", "runtime":"runtime_gauges", "pending":"pending_typed"}[phase]
            detail = w2.get(scope, {})
            if phase == "pending":
                pending = _w5_unique(detail.get("rows", []), "key", field)
                entry = pending.get("fields", {}).get("pending", {}) if pending.get("state") in ("PENDING_CHANGE","PENDING_ADD") else {}
            else:
                entry = detail.get("typed_fields" if phase == "declared" else "fields", {}).get(field, {})
            state = {"declared":"DECLARED_API_REPORTED", "current":"CURRENT_CONFIG_REPORTED", "runtime":"OBSERVED_RUNTIME", "pending":"DECLARED_API_REPORTED"}[phase]
            if phase != "declared": ops = [detail["evidence_operation"]] if "evidence_operation" in detail else []
            if (entry.get("state") == state and entry.get("unit") == check["unit"] and
                    (phase != "declared" or declaration.get("state") in ("DECLARATION_ONLY", "GUARDED_DECLARATION_ONLY")) and
                    (phase != "current" or detail.get("state") == "CURRENT_CONFIG_REPORTED")):
                return entry.get("value"), state, ops, refs
        elif kind == "workload":
            detail = w2.get("workload", {})
            sample = detail.get("sample", {})
            entry = sample.get("local_fields", {}).get(field, {})
            if (detail.get("state") in ("SYNTHETIC_BOUND","OBSERVED_RUNTIME") and sample.get("before_after_match") is True and entry.get("state") == "PARSED" and
                    (sample.get("attribution_verified") is True or report.get("fixture_only") is True and sample.get("fixture_only") is True)):
                return entry["value"], "LOCAL_CGROUP_ONLY", [detail["evidence_operation"]], refs
        elif kind in ("network", "volume") and declaration.get("state") in ("DECLARATION_ONLY","GUARDED_DECLARATION_ONLY"):
            slot, member = field.split(".", 1)
            candidates = guest.get("p3_network_declaration" if kind == "network" else "p2_volume_membership") or []
            row = _w5_unique(candidates, "slot", slot)
            value = row.get("firewall_declared" if member == "firewall" else member)
            if member == "firewall":
                from . import mvp02_execution as ex
                value = ex._p3_flag(value)
            return value, "DECLARED_LABEL_ONLY", row.get("evidence_ids", ops), refs
        elif kind == "docker":
            detail = guest.get("observations", {}).get("w3_docker", {})
            rows = detail.get("inspect_details", [])
            pages = guest.get("observation_pages", {}).get("w3_docker", {}).get("inspect_details", {})
            if pages:
                rows = []
                for i, ref in enumerate(pages["pages"]):
                    name = filename.removesuffix(".json")+f"-w3_docker-inspect_details-{i:04d}.json"
                    if ref["file"] != name:
                        raise LocalAuditError("Unexpected Docker comparison page")
                    rows.extend(_meta(fd, name)["rows"]); refs.append(name)
                if len(rows) != pages["count"]:
                    raise LocalAuditError("Docker comparison page count mismatch")
            row = _w5_unique(rows, "id", selector.partition("/")[2])
            value = (row.get("State", {}).get("Health", {}).get("Status") if field == "health" else
                     row.get("restart_policy", {}).get("name") if field == "restart_policy" else row.get("HostConfig", {}).get(field))
            return value, "INSPECT_METADATA_ONLY", [detail["sealed_operation"]] if "sealed_operation" in detail else [], refs
        return None, "SOURCE_UNQUALIFIED", ops, refs
    if kind == "host":
        return host.get("pve_version", {}).get(field), "REPORTED_VERSION", ["pve-version"], ["host-report.json"]
    if kind == "firewall":
        value = host.get("host_control_detail", {}).get("observations", {}).get("p3", {}).get("p3-firewall-options") or {}
        return value.get(field), "EXPLICIT_DECLARATION", ["p3-firewall-options"], ["host-report.json"]
    section, name, key, source = {"storage":("control","storage","storage","pve-storage-config"),
        "backup-job":("control","backup_jobs","job_id","pve-backup-jobs"), "disk":("control","reported_disks","device","host-block-transport"),
        "zpool":("p2_passive","zfs_pool_capacity","pool","personal-zpool-list"), "zfs-dataset":("p2_passive","p2_zfs_properties","name","p2-zfs-properties"),
        "pbs":("p3","pbs_native_results","slot","p3-pbs-native-detail")}[kind]
    rows, refs = _w5_host_rows(fd, host, section, name)
    if kind == "pbs":
        category = "version" if field == "version" else "snapshots" if field in ("visible_snapshots", "protected_visible_count", "verified_ok_visible_count") else "status"
        row = _w5_unique([r for r in rows if r.get("kind") == category and r.get("state") == "PARTIAL"], key, selector)
        metadata = row.get("metadata") or {}
        value = metadata.get(field) if category != "status" or metadata.get("capacity_visible") is True else None
        if category == "snapshots" and field != "visible_snapshots" and type(metadata.get("visible_snapshots")) is int:
            snapshots, extra_refs = _w5_host_rows(fd, host, "p3", "pbs_native_snapshots")
            refs += extra_refs
            visible = [r for r in snapshots if r.get("slot") == selector]
            if len(visible) == metadata["visible_snapshots"]:
                if field == "protected_visible_count" and all(type(r.get("protected")) is bool for r in visible):
                    value = sum(r["protected"] for r in visible)
                elif field == "verified_ok_visible_count" and all(r.get("verification") in ("ok", "failed", "absent") for r in visible):
                    value = sum(r["verification"] == "ok" for r in visible)
        return value, "PERMISSION_FILTERED_SCOPE_ONLY", [source], refs
    row = _w5_unique(rows, key, selector)
    value = row.get(field)
    if kind == "disk":
        # Path/model matching cannot establish the expected device identity.
        return None, "PHYSICAL_IDENTITY_UNVERIFIED", [source], refs
    if kind == "zpool":
        if phase != "display" or row.get("capacity_precision", {}).get(field) != "APPROXIMATE_DISPLAY":
            return None, "EXACT_BYTES_UNAVAILABLE", [source], refs
        return value, "APPROXIMATE_DISPLAY_ONLY", [source], refs
    return value, "EXPLICIT_DECLARATION" if phase == "declared" else "REPORTED_EXACT_UNIT", [source], refs


def _compare_expected(expected_dir, current):
    from . import mvp02_collector as collector
    from .history import typed_expected_state
    _disjoint_output(expected_dir, current)
    fd = _private_dir(expected_dir)
    try:
        if set(_file_snapshot(fd)) != {"expected.json"}:
            raise LocalAuditError("Expected manifest directory must contain only expected.json")
        expected = _meta(fd, "expected.json")
        digest = _read_blob(fd, "expected.json", META_CAP)["sha256"]
    finally:
        os.close(fd)
    if (type(expected) is not dict or set(expected) != {"schema","session","manifest_sha256","admission_sha256","fixture_only","node","checks"}
            or expected["schema"] != _EXPECTED_SCHEMA or expected["session"] != Path(current).name or not _is_sha(expected["manifest_sha256"])
            or type(expected["fixture_only"]) is not bool or type(expected["checks"]) is not list or not 1 <= len(expected["checks"]) <= 64):
        raise LocalAuditError("Invalid expected manifest binding or bound")
    keys = [_w5_check(row) for row in expected["checks"]]
    if len(set(keys)) != len(keys):
        raise LocalAuditError("Duplicate typed expectation")
    fd = _private_dir(current)
    try:
        manifest = _meta(fd, "manifest.json")
        if (_read_blob(fd, "manifest.json", META_CAP)["sha256"] != expected["manifest_sha256"] or manifest.get("node") != expected["node"]):
            raise LocalAuditError("Expected manifest does not bind this sealed run")
        if expected["fixture_only"]:
            if expected["admission_sha256"] is not None or manifest.get("fixture_only") is not True:
                raise LocalAuditError("Expected fixture binding mismatch")
            receipt = collector.verify_session(current)
        else:
            receipt = collector.verify_native_session(current, expected_admission_sha256=expected["admission_sha256"])
        if receipt.get("integrity_verified") is not True:
            raise LocalAuditError("Unverified C06 comparison input")
        report = _meta(fd, "report.json")
        host = _meta(fd, "host-report.json")
        guests = {}
        requested_guests = {key[1].partition("/")[0] for key in keys if key[0] in ("guest","workload","network","volume","docker")}
        if requested_guests:
            for i in range(report["guest_reports"]):
                _check_derived_deadline()
                filename = f"guest-{i:03d}.json"
                guest = _meta(fd, filename)
                key = guest["type"]+":"+str(guest["vmid"])
                if key in requested_guests:
                    if key in guests:
                        raise LocalAuditError("Ambiguous sealed guest selector")
                    guests[key] = (guest, filename)
        rows = []
        for check in expected["checks"]:
            _check_derived_deadline()
            observed, qualification, sources, files = _w5_observation(fd, host, guests, report, check)
            state = typed_expected_state(check["value"], observed)
            if observed is None and qualification not in ("EFFECTIVE_NOT_VERIFIED", "TARGET_UNQUALIFIED", "PHYSICAL_IDENTITY_UNVERIFIED", "EXACT_BYTES_UNAVAILABLE"):
                qualification = "SOURCE_UNQUALIFIED"
            rows.append({**check, "observed":observed, "state":state, "qualification":qualification,
                         "evidence_operations":sources, "evidence_documents":files})
        result = {"schema":_TYPED_COMPARE_SCHEMA, "private_only":True, "identity_verified":False, "full_inventory_verified":False,
                  "fixture_only":expected["fixture_only"], "session":expected["session"], "expected_sha256":digest,
                  "manifest_sha256":expected["manifest_sha256"], "admission_sha256":expected["admission_sha256"],
                  "report_sha256":_read_blob(fd,"report.json",META_CAP)["sha256"], "checks":rows,
                  "warning":"Scoped observations only; no deletion, remediation, physical identity or actual effective-state proof."}
        if len(_metadata_bytes(result)) > META_CAP:
            raise LocalAuditError("Typed comparison exceeds metadata limit; split expectations")
        return result
    finally:
        os.close(fd)


def compare_local_runs(previous, current, *, expected=False):
    """Private coverage/count or opt-in typed comparison; selectors are not identity."""
    if type(expected) is not bool:
        raise LocalAuditError("Invalid comparison mode")
    with _raw_inputs(previous, current) as check:
        report = _compare_expected(previous, current) if expected else _compare_local_runs(previous, current)
        check()
        return report


def _compare_local_runs(previous, current):
    from .history import diff_reports
    before, after = verify_local(previous), verify_local(current)
    if (not before["integrity_verified"] or not after["integrity_verified"] or before["schema"] != after["schema"] or
            before["execution_mode"] != after["execution_mode"] or
            any(v.get("session_cleanup") == "PENDING_ACTIVE_CONTEXT" for v in (before, after))):
        raise LocalAuditError("Comparable sealed raw schema and execution mode required")
    reports = (analyze_local(previous), analyze_local(current))
    def coverage(report):
        if report["schema"] == GUEST_REPORT_SCHEMA:
            # Selector identity is not incarnation identity. Compare only stage coverage.
            return {"guest-stage": {"status": "partial" if report["fresh_inventory_matched"] and report["bounded_stage_complete"] else "unknown"}}
        return {row["operation"]: {"status": "partial" if row["collection_state"] == "SUCCESS" and row["normalization_state"] == "OBSERVED" else "not-collected" if row["collection_state"] == "NOT_ATTEMPTED" else "unknown"} for row in report["operations"]}
    left, right = (coverage(report) for report in reports)
    regressions = diff_reports({"coverage": left}, {"coverage": right})["coverage_regressions"]
    deltas = []
    if reports[0]["schema"] != GUEST_REPORT_SCHEMA:
        old, new = ({row["operation"]: row for row in report["operations"]} for report in reports)
        for op in sorted(set(old) | set(new)):
            a, b = old.get(op, {}), new.get(op, {})
            x, y = a.get("top_level_records_observed"), b.get("top_level_records_observed")
            comparable = a.get("normalization_state") == b.get("normalization_state") == "OBSERVED" and type(x) is type(y) is int
            deltas.append({"operation": op, "previous_observed": x, "current_observed": y,
                           "observed_count_delta": y - x if comparable else None})
    identity = _disk_identity_qualification(
        _host_technical(previous, before, identity_only=True),
        _host_technical(current, after, identity_only=True)) if before["schema"] != SCHEMA_GUEST else _disk_identity_qualification(None, None)
    if verify_local(previous) != before or verify_local(current) != after:
        raise LocalAuditError("Raw changed during comparison")
    return {"schema": COMPARE_SCHEMA_V2, "identity_qualification": identity, "private_only": True, "identity_verified": False,
            "full_inventory_verified": False, "coverage_regressions": regressions, "counts": deltas,
            "previous_run": Path(previous).name, "current_run": Path(current).name,
            "warning": "Coverage changes are not proof of identity, remediation, or actual inventory change."}


def write_local_comparison(previous, current, output, *, expected=False):
    _disjoint_output(output, previous, current)
    with _raw_inputs(previous, current) as check:
        return _write_local_documents(output, "comparison", (("comparison.json", compare_local_runs(previous, current, expected=expected)),), check_inputs=check)


def verify_local_comparison(path, previous, current, *, expected=False):
    """Verify a private comparison without asserting common physical identity."""
    with _raw_inputs(previous, current) as check:
        before = None if expected else (verify_local(previous), verify_local(current))
        report = compare_local_runs(previous, current, expected=expected)
        fd = _private_dir(path)
        try:
            snapshot = _file_snapshot(fd)
            if set(snapshot) != {"comparison.json"} or Path(path).name.startswith("pending-"):
                raise LocalAuditError("Comparison differs from raw-derived projection")
            actual = _read_blob(fd, "comparison.json", META_CAP, metadata=True)
            legacy = {k: v for k, v in report.items() if k != "identity_qualification"}
            legacy["schema"] = COMPARE_SCHEMA
            if actual != _metadata_bytes(report) and (expected or actual != _metadata_bytes(legacy)):
                raise LocalAuditError("Comparison differs from raw-derived projection")
            if not expected and (verify_local(previous), verify_local(current)) != before:
                raise LocalAuditError("Raw changed during comparison verification")
            check()
            _finish_snapshot(path, fd, snapshot)
            return {"projection_verified": True, "identity_verified": False, "full_inventory_verified": False}
        finally:
            os.close(fd)
