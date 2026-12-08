"""Universal local audit foundation. Independent candidate CLI; no deployment activation.

Only fixed operations enter run_local. The private fixture runner is used by
non-PVE tests. Raw files are local only, never sent to report/AI export paths.
"""
from __future__ import annotations

import codecs
import hashlib
from itertools import chain
import json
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
SCHEMA_V2 = "pve-deepaudit-local-raw-v2"
SEGMENT_BYTES = 4 * 1024 * 1024
PAGE_IDS = tuple(f"backup-task-page-{i}" for i in range(5))
PAGE_SIZE = 200
CHUNK = 65536
MAX_RAW = 1024 * 1024 * 1024
MAX_RUN_V2 = 8 * MAX_RAW
META_CAP = 65536
STATES = frozenset({"SUCCESS", "COMMAND_FAILED", "TOOL_MISSING", "ACCESS_UNAVAILABLE",
                    "TIMEOUT", "OUTPUT_TRUNCATED", "STORAGE_LIMIT", "LAUNCH_UNCERTAIN", "SIGNALLED",
                    "DEADLINE_NOT_STARTED", "PROCESS_GROUP_UNCERTAIN"})
UNCERTAIN = frozenset({"TIMEOUT", "LAUNCH_UNCERTAIN", "SIGNALLED", "PROCESS_GROUP_UNCERTAIN"})
STOP_REASONS = frozenset({"PLAN_EXHAUSTED", "TOTAL_RAW_LIMIT", "RUN_TIMEOUT",
                          "STORAGE_RESERVE", "UNCERTAIN_EXECUTION"})


class LocalAuditError(ValueError):
    pass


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
            os.close(fd)
            fd = child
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


def _publish(folder, name, obj):
    data = (json.dumps(obj, sort_keys=True, allow_nan=False, separators=(",", ":")) + "\n").encode()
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
    finally:
        os.close(fd)
    # Exclusive new run directory; single writer. Pending metadata survives failure.
    os.rename(pending, name, src_dir_fd=folder, dst_dir_fd=folder)
    os.fsync(folder)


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
    completed = False
    status, rc, uncertain = "LAUNCH_UNCERTAIN", None, True
    deadline = time.monotonic() + timeout
    try:
        for name in streams:
            if segment_bytes is None:
                fds[name] = _new_file(folder, prefix + "." + name + ".bin")
            else:
                sinks[name] = _SegmentSink(folder, prefix + "." + name, segment_bytes)
        os.fsync(folder)
        try:
            proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, shell=False, cwd="/", close_fds=True,
                                    start_new_session=True, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                                    "LC_ALL": "C", "SYSTEMD_PAGER": "cat", "SYSTEMD_COLORS": "0"})
        except FileNotFoundError:
            status, uncertain = "TOOL_MISSING", False
        except PermissionError:
            status, uncertain = "ACCESS_UNAVAILABLE", False
        except OSError:
            pass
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
                    for key, _ in selector.select(left):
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
                        rc = proc.wait(timeout=max(0, deadline - time.monotonic()))
                        completed = True
                        if rc < 0:
                            status, uncertain = "SIGNALLED", True
                        elif not _group_empty(proc.pid):
                            status, uncertain = "PROCESS_GROUP_UNCERTAIN", True
                        else:
                            status, uncertain = (limit_state or ("SUCCESS" if rc == 0 else "COMMAND_FAILED")), False
                    except subprocess.TimeoutExpired:
                        stop = "TIMEOUT"
                if stop is not None:
                    status, uncertain = stop, True
                    rc = _stop(proc)
                    completed = True  # stop attempted; not proof all descendants terminated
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
        try:
            if proc is not None:
                if not completed:
                    _stop(proc)
                proc.stdout.close()
                proc.stderr.close()
        finally:
            for fd in fds.values():
                os.close(fd)
            for sink in sinks.values():
                sink.close()


def _validate_plan(operations, *, v2=False):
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


def _registry_digest(v2=False):
    contract = dict(REGISTRY)
    if v2:
        contract["page-contract"] = [*PAGE_IDS, PAGE_SIZE, "vzdump-all-90d-pinned-end-v1"]
        contract["resource-contract"] = ["prlimit", "as=1073741824", "nofile=256", "core=0", "cpu=300"]
    return hashlib.sha256(json.dumps(contract, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _segment_policy(size, per):
    if type(size) is not int or not 4096 <= size <= 16 * 1024 * 1024 or (per + size - 1) // size > 256:
        raise LocalAuditError("Invalid segment size or part count")


def _page_window(window, operations):
    if not any(op in PAGE_IDS for op in operations):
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
    if op not in PAGE_IDS or window["node"] is None:
        raise PermissionError("Local task route unavailable")
    argv = ("pvesh", "get", "/nodes/" + window["node"] + "/tasks",
            "--typefilter", "vzdump", "--source", "all", "--limit", str(PAGE_SIZE),
            "--start", str(PAGE_IDS.index(op) * PAGE_SIZE), "--since", str(window["since"]),
            "--until", str(window["until"]), "--output-format", "json")
    if not allowed(argv):
        raise PermissionError("Page outside existing reviewed GET contract")
    return ("/usr/bin/pvesh", *argv[1:])


def _resource_argv(argv):
    # Fixed exec wrapper, per-process resource ceilings; not a cgroup or an
    # aggregate descendant limit. Missing wrapper is a known unavailable route.
    wrapper = _trusted_vector(("/usr/bin/prlimit", "--as=1073741824:1073741824",
                               "--nofile=256:256", "--core=0:0", "--cpu=300:300", "--"))
    return (*wrapper, *argv)


def _source_digest():
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def _is_sha(value):
    return type(value) is str and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _run(base, operations, resolver, *, timeout, whole_timeout, per_command_bytes, total_bytes, reserve,
         execution_mode="SYNTHETIC_FIXTURE", segment_bytes=None, page_window=None):
    v2 = segment_bytes is not None
    operations = _validate_plan(operations, v2=v2)
    _limits(timeout, whole_timeout, per_command_bytes, total_bytes, reserve, v2=v2)
    if v2:
        _segment_policy(segment_bytes, per_command_bytes)
        _page_window(page_window, operations)
    elif page_window is not None:
        raise LocalAuditError("Page window requires segmented schema")
    if execution_mode not in {"SYNTHETIC_FIXTURE", "LOCAL_HOST"}:
        raise LocalAuditError("Invalid execution mode")
    parent = _private_dir(base)
    folder = None
    name = "run-" + uuid.uuid4().hex
    try:
        # Same private output base, cooperating local runs only. The dirfd
        # lock creates no lock file and is released automatically on close.
        import fcntl
        try:
            fcntl.flock(parent, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise LocalAuditError("Output base already in use") from exc
        metadata_reserve = reserve + META_CAP * (2 * len(operations) + 2)
        if _free(parent) < metadata_reserve:
            raise LocalAuditError("Insufficient output reserve")
        folder = _new_dir(parent, name)
        _publish(folder, "manifest.json", {"schema": SCHEMA_V2 if v2 else SCHEMA, "operations": list(operations),
                 "per_command_bytes": per_command_bytes, "total_bytes": total_bytes,
                 "timeout": timeout, "whole_timeout": whole_timeout, "reserve": reserve,
                 "execution_mode": execution_mode, "registry_sha256": _registry_digest(v2),
                 "source_observed_sha256": _source_digest(), "started_unix_ns": time.time_ns(),
                 **({"segment_bytes": segment_bytes, "page_window": page_window} if v2 else {})})
        end = time.monotonic() + whole_timeout
        used = discarded = 0
        stop_reason = "PLAN_EXHAUSTED"
        outcomes = []
        for index, op in enumerate(operations):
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
            allocation = None
            operation_end = end
            if v2:
                available = max(0, _free(folder) - metadata_reserve)
                remaining = _allocation(per_command_bytes, total_bytes - used, available, len(operations) - index)
                if remaining <= 0:
                    stop_reason = "STORAGE_RESERVE" if available < len(operations) - index else "TOTAL_RAW_LIMIT"
                    break
                remaining_ns = max(0, int((end - time.monotonic()) * 1e9))
                allotted_ns = min(timeout * 10**9, remaining_ns // (len(operations) - index))
                if not allotted_ns:
                    stop_reason = "RUN_TIMEOUT"
                    break
                operation_end = min(end, time.monotonic() + allotted_ns / 1e9)
                allocation = {"allocated_bytes": remaining, "available_bytes_observed": available,
                              "allocated_ns": allotted_ns, "remaining_ns_observed": remaining_ns}
            started = time.monotonic_ns()
            _publish(folder, op + ".start.json", {"operation": op, "started_unix_ns": time.time_ns(),
                     **(allocation or {})})
            argv_digest = None
            try:
                argv = resolver(op)
            except (FileNotFoundError, PermissionError) as exc:
                result = {"state": "TOOL_MISSING" if isinstance(exc, FileNotFoundError) else "ACCESS_UNAVAILABLE",
                          "returncode": None, "execution_uncertain": False, "streams": {}}
            else:
                left = min(timeout, operation_end - time.monotonic())
                if left <= 0:
                    result = {"state": "DEADLINE_NOT_STARTED", "returncode": None,
                              "execution_uncertain": False, "streams": {}}
                else:
                    argv_digest = _argv_digest(argv)
                    result = _capture(folder, op, argv, timeout=left, cap=remaining, reserve=metadata_reserve,
                                      **({"segment_bytes": segment_bytes} if v2 else {}))
            used += sum(v["bytes"] for v in result["streams"].values())
            discarded += sum(v["discarded_bytes"] for v in result["streams"].values())
            _publish(folder, op + ".result.json", {"operation": op, **result,
                     "argv_sha256": argv_digest, "elapsed_ns": time.monotonic_ns() - started,
                     "ended_unix_ns": time.time_ns()})
            outcomes.append([op, result["state"]])
            if result["execution_uncertain"]:
                stop_reason = "UNCERTAIN_EXECUTION"
                break  # no blind retries or continued work after uncertain process termination
        _publish(folder, "summary.json", {"outcomes": outcomes, "raw_bytes": used,
                 "discarded_bytes_observed": discarded, "stop_reason": stop_reason,
                 "complete": len(outcomes) == len(operations) and all(s == "SUCCESS" for _, s in outcomes)})
        return Path(base) / name
    finally:
        if folder is not None:
            os.close(folder)
        os.close(parent)


def run_local(base, operations=None, *, timeout=30, whole_timeout=900,
              per_command_bytes=64 * 1024 * 1024, total_bytes=512 * 1024 * 1024,
              reserve=64 * 1024 * 1024):
    """Candidate v1 local root entrypoint retained for compatibility."""
    if os.name != "posix" or os.geteuid() != 0 or not Path("/etc/pve").is_dir():
        raise LocalAuditError("PVE root environment required")
    _trusted_argv("pve-version")
    return _run(base, tuple(REGISTRY) if operations is None else operations, _trusted_argv,
                timeout=timeout, whole_timeout=whole_timeout, per_command_bytes=per_command_bytes,
                total_bytes=total_bytes, reserve=reserve, execution_mode="LOCAL_HOST")


def run_segmented_local(base, *, timeout=30, whole_timeout=900,
                        per_command_bytes=256 * 1024 * 1024, total_bytes=MAX_RAW,
                        reserve=64 * 1024 * 1024, segment_bytes=SEGMENT_BYTES):
    """Fixed host and bounded local backup-task window, not full inventory."""
    if os.name != "posix" or os.geteuid() != 0 or not Path("/etc/pve").is_dir():
        raise LocalAuditError("PVE root environment required")
    _trusted_argv("pve-version")
    until = int(time.time())
    window = {"node": _local_node(), "since": until - 90 * 86400, "until": until}
    def resolver(op):
        if op in PAGE_IDS and (window["node"] is None or _local_node() != window["node"]):
            raise PermissionError("Local node route changed or unavailable")
        argv = _trusted_vector(_page_argv(op, window)) if op in PAGE_IDS else _trusted_argv(op)
        return _resource_argv(argv)
    return _run(base, (*REGISTRY, *PAGE_IDS), resolver, timeout=timeout, whole_timeout=whole_timeout,
                per_command_bytes=per_command_bytes, total_bytes=total_bytes, reserve=reserve,
                execution_mode="LOCAL_HOST", segment_bytes=segment_bytes, page_window=window)


def _read_blob(folder, name, cap, *, metadata=False):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=folder)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or
                before.st_uid != os.geteuid() or stat.S_IMODE(before.st_mode) != 0o600 or before.st_size > cap):
            raise LocalAuditError("Unsafe or oversized evidence file")
        h, size, parts = hashlib.sha256(), 0, []
        while True:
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
        if (named.st_dev, named.st_ino) != (after.st_dev, after.st_ino):
            raise LocalAuditError("Evidence path changed during read")
        if size != before.st_size or (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise LocalAuditError("Evidence changed during read")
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


def _meta(folder, name):
    return json.loads(_read_blob(folder, name, META_CAP, metadata=True),
                      object_pairs_hook=_unique_pairs, parse_constant=_invalid_constant)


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
        files = set(os.listdir(fd))
        if "manifest.json" not in files:
            # Crash before manifest publication: no operation may have started.
            # A pending record is never promoted or trusted as a plan.
            name = Path(path).name
            if (len(name) != 36 or not name.startswith("run-") or
                    any(c not in "0123456789abcdef" for c in name[4:]) or
                    files - {"manifest.json.pending"}):
                raise LocalAuditError("Missing manifest with unexpected layout")
            if files:
                _read_blob(fd, "manifest.json.pending", META_CAP)
            _check_dir(fd, private=True)
            if set(os.listdir(fd)) != files:
                raise LocalAuditError("Run layout changed during verification")
            return {"schema": SCHEMA, "integrity_verified": False, "complete": False,
                    "raw_bytes_sealed": 0, "raw_bytes_unsealed": 0,
                    "discarded_bytes_observed": 0, "stop_reason": "MANIFEST_UNCOMMITTED",
                    "execution_mode": None, "source_observed_sha256": None,
                    "source_matches_current": False, "outcomes": [], "sealed_evidence": {},
                    "unsealed": True, "scope": "local-raw-foundation-only"}
        plan = _meta(fd, "manifest.json")
        v2 = type(plan) is dict and plan.get("schema") == SCHEMA_V2
        if (type(plan) is not dict or set(plan) != ({"schema", "operations", "per_command_bytes",
                "total_bytes", "started_unix_ns", "timeout", "whole_timeout", "reserve",
                "execution_mode", "registry_sha256", "source_observed_sha256"} |
                ({"segment_bytes", "page_window"} if v2 else set())) or plan.get("schema") not in {SCHEMA, SCHEMA_V2} or
                type(plan.get("started_unix_ns")) is not int or plan["started_unix_ns"] <= 0 or
                plan.get("execution_mode") not in {"SYNTHETIC_FIXTURE", "LOCAL_HOST"} or
                plan.get("registry_sha256") != _registry_digest(v2) or not _is_sha(plan.get("source_observed_sha256"))):
            raise LocalAuditError("Unknown manifest")
        ops = _validate_plan(plan.get("operations"), v2=v2)
        per, total = plan.get("per_command_bytes"), plan.get("total_bytes")
        _limits(plan["timeout"], plan["whole_timeout"], per, total, plan["reserve"], v2=v2)
        if v2:
            _segment_policy(plan["segment_bytes"], per)
            _page_window(plan["page_window"], ops)
        expected = {"manifest.json"}
        rows, sealed, raw_bytes, discarded, unsealed_bytes = [], [], 0, 0, 0
        sealed_evidence, allocations = {}, {}
        unsealed = False
        gap = False
        for index, op in enumerate(ops):
            start, result = op + ".start.json", op + ".result.json"
            streams = {s: op + "." + s + ".bin" for s in ("stdout", "stderr")}
            if start not in files:
                gap = True
                rows.append([op, "NOT_ATTEMPTED"])
                continue
            start_doc = _meta(fd, start)
            if (gap or type(start_doc) is not dict or set(start_doc) != ({"operation", "started_unix_ns"} |
                    ({"allocated_bytes", "available_bytes_observed", "allocated_ns", "remaining_ns_observed"} if v2 else set())) or
                    start_doc.get("operation") != op or type(start_doc.get("started_unix_ns")) is not int):
                raise LocalAuditError("Invalid operation sequence")
            expected.add(start)
            cap = per
            if v2:
                available = start_doc["available_bytes_observed"]
                cap = start_doc["allocated_bytes"]
                allotted_ns, remaining_ns = start_doc["allocated_ns"], start_doc["remaining_ns_observed"]
                if (type(available) is not int or available < 0 or type(cap) is not int or cap <= 0 or
                        cap != _allocation(per, total - raw_bytes, available, len(ops) - index) or
                        type(remaining_ns) is not int or not 0 < remaining_ns <= plan["whole_timeout"] * 10**9 or
                        type(allotted_ns) is not int or not 0 < allotted_ns == min(
                            plan["timeout"] * 10**9, remaining_ns // (len(ops) - index))):
                    raise LocalAuditError("Invalid dynamic allocation")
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
                    uncertain != (state in UNCERTAIN) or
                    (saved and doc["argv_sha256"] is None) or (not saved and doc["argv_sha256"] is not None) or
                    (state == "SUCCESS" and (type(rc) is not int or rc != 0)) or
                    (state == "COMMAND_FAILED" and (type(rc) is not int or rc <= 0)) or
                    (state in {"OUTPUT_TRUNCATED", "STORAGE_LIMIT"} and (type(rc) is not int or rc < 0)) or
                    (state == "SIGNALLED" and (type(rc) is not int or rc >= 0)) or
                    (state == "PROCESS_GROUP_UNCERTAIN" and (type(rc) is not int or rc < 0))):
                raise LocalAuditError("Invalid result metadata")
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
        stop_reason = "IN_PROGRESS_OR_INTERRUPTED"
        if "summary.json" in files:
            expected.add("summary.json")
            summary = _meta(fd, "summary.json")
            complete = len(sealed) == len(ops) and all(s == "SUCCESS" for _, s in sealed)
            if type(summary) is not dict:
                raise LocalAuditError("Invalid summary")
            stop_reason = summary.get("stop_reason")
            last_uncertain = bool(sealed and sealed[-1][1] in UNCERTAIN)
            if (type(stop_reason) is not str or stop_reason not in STOP_REASONS or
                    (stop_reason == "PLAN_EXHAUSTED") != (len(sealed) == len(ops) and not last_uncertain) or
                    (stop_reason == "UNCERTAIN_EXECUTION") != last_uncertain or
                    (stop_reason == "TOTAL_RAW_LIMIT" and (total - raw_bytes >= max(1, len(ops) - len(sealed)) if v2 else raw_bytes != total)) or
                    type(summary.get("complete")) is not bool or type(summary.get("raw_bytes")) is not int or
                    type(summary.get("discarded_bytes_observed")) is not int or unsealed or
                    summary != {"outcomes": sealed, "raw_bytes": raw_bytes, "complete": complete,
                                "discarded_bytes_observed": discarded, "stop_reason": stop_reason}):
                raise LocalAuditError("Summary contradicts evidence")
        else:
            unsealed = True
        extras = files - expected
        if any(not f.endswith(".pending") or f[:-8] not in {"summary.json", *[op + suffix for op in ops for suffix in (".start.json", ".result.json")]} for f in extras):
            raise LocalAuditError("Unexpected evidence files")
        if extras:
            if "summary.json" in files:
                raise LocalAuditError("Pending files in finalized run")
            for filename in extras:
                _read_blob(fd, filename, META_CAP)
            unsealed = True
        _check_dir(fd, private=True)
        if set(os.listdir(fd)) != files:
            raise LocalAuditError("Run layout changed during verification")
        return {"schema": plan["schema"], "integrity_verified": not unsealed,
                "complete": complete and not unsealed, "raw_bytes_sealed": raw_bytes,
                "raw_bytes_unsealed": unsealed_bytes, "discarded_bytes_observed": discarded,
                "stop_reason": stop_reason, "execution_mode": plan["execution_mode"],
                "source_observed_sha256": plan["source_observed_sha256"],
                "source_matches_current": plan["source_observed_sha256"] == _source_digest(),
                "outcomes": rows, "sealed_evidence": sealed_evidence,
                "unsealed": unsealed, "scope": "local-raw-foundation-only",
                **({"segment_bytes": plan["segment_bytes"], "page_window": plan["page_window"], "allocations": allocations} if v2 else {})}
    finally:
        os.close(fd)


# Initial independent normalization: bounded JSON shape observations, not a
# claim of inventory completeness, uniqueness, health or service absence.
REPORT_SCHEMA = "pve-deepaudit-local-coverage-v1"
PARSE_CAP = 4 * 1024 * 1024
ROW_PARSE_CAP = 1024 * 1024
JSON_ROWS = MappingProxyType({"cpu": "lscpu", "block-devices": "blockdevices",
                              "interfaces": None, "pve-guests": None})


def _observed_rows(raw, key):
    value = json.loads(raw.decode("utf-8", errors="strict"),
                       object_pairs_hook=_unique_pairs, parse_constant=_invalid_constant)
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
    decoder = json.JSONDecoder(object_pairs_hook=_unique_pairs, parse_constant=_invalid_constant)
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
                    if len(buffer) - pos > ROW_PARSE_CAP:
                        raise _RowParseLimit("JSON row exceeds analysis budget") from None
                    break
                if end - pos > ROW_PARSE_CAP:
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
    if verdict["schema"] == SCHEMA_V2:
        return _read_segments(fd, op + ".stdout", info, verdict["segment_bytes"], PARSE_CAP, set(), materialize=True)
    return _read_blob(fd, op + ".stdout.bin", PARSE_CAP, metadata=True)


def _assess_pages(pages, window):
    # Offset pagination is not a snapshot. Do not infer completeness from a
    # short page alone; inspect all planned pages and detect visible drift.
    seen, counts, short = set(), [], False
    status = "WINDOW_END_OBSERVED_NOT_SNAPSHOT" if window["node"] is not None else "PARTIAL"
    for op in PAGE_IDS:
        if op not in pages:
            status = "PARTIAL"
            counts.append(None)
            continue
        try:
            rows = json.loads(pages[op], object_pairs_hook=_unique_pairs, parse_constant=_invalid_constant)
            if type(rows) is not list or len(rows) > PAGE_SIZE or any(
                    type(row) is not dict or type(row.get("upid")) is not str or not 0 < len(row["upid"]) <= 1024 or
                    row.get("node") != window["node"] or window["node"] is None or row.get("type") != "vzdump" or
                    type(row.get("starttime")) is not int or not window["since"] <= row["starttime"] <= window["until"] for row in rows):
                raise LocalAuditError("Invalid task page")
        except (ValueError, UnicodeError, RecursionError):
            status = "PARTIAL"
            counts.append(None)
            continue
        counts.append(len(rows))
        for row in rows:
            if row["upid"] in seen or short:
                status = "PARTIAL"
            seen.add(row["upid"])
        short = short or len(rows) < PAGE_SIZE
    if not short and status != "PARTIAL":
        status = "PAGE_LIMIT_REACHED"
    return {"status": status, "page_counts_observed": counts, "snapshot_complete": False}


def analyze_local(path):
    """Offline initial coverage report; never executes commands or mutates raw.

    Individually sealed observations can be analyzed even after a missing
    summary; the run-level integrity/completeness verdict remains unchanged.
    Raw bytes are not included in this report. Evidence hashes are private.
    """
    verdict = verify_local(path)
    fd = _private_dir(path)
    try:
        rows, pages = [], {}
        for op, state in verdict["outcomes"]:
            evidence = verdict["sealed_evidence"].get(op, {})
            row = {"operation": op, "collection_state": state,
                   "normalization_state": "UNKNOWN", "top_level_records_observed": None,
                   "evidence": evidence}
            if state == "SUCCESS":
                if op in PAGE_IDS and evidence["stdout"]["bytes"] <= PARSE_CAP:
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
            **({"allocations": verdict["allocations"]} if verdict["schema"] == SCHEMA_V2 else {}),
            **({"pagination": _assess_pages(pages, verdict["page_window"])} if verdict.get("page_window") is not None else {})}


def write_local_report(path, output):
    """Write a private derived report into a new disjoint owner-only directory."""
    raw, base = Path(path), Path(output)
    if raw.is_relative_to(base) or base.is_relative_to(raw):
        raise LocalAuditError("Report output must be separate from raw run")
    report = analyze_local(raw)
    parent = _private_dir(base)
    folder = None
    name = "report-" + uuid.uuid4().hex
    try:
        folder = _new_dir(parent, name)
        _publish(folder, "report.json", report)
        return base / name
    finally:
        if folder is not None:
            os.close(folder)
        os.close(parent)


def write_local_safe_bundle(path, output):
    """Explicit minimized coverage and typed guest inventory, no raw/free text."""
    from .privacy_projection import token
    raw, base = Path(path), Path(output)
    if raw.is_relative_to(base) or base.is_relative_to(raw):
        raise LocalAuditError("Safe output must be separate from raw run")
    verdict = verify_local(raw)
    if not verdict["integrity_verified"]:
        raise LocalAuditError("Unsealed raw run cannot be exported")
    secret = os.urandom(32)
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
    parent = _private_dir(base)
    folder = None
    name = "safe-" + uuid.uuid4().hex
    try:
        folder = _new_dir(parent, name)
        _publish(folder, "safe-coverage.json", doc)
        return base / name
    finally:
        if folder is not None:
            os.close(folder)
        os.close(parent)


def _safe_guest_inventory(raw, verdict, secret):
    from .privacy_projection import project_cluster_resources, token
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
        json.loads(text, object_pairs_hook=_unique_pairs, parse_constant=_invalid_constant)
        projected = project_cluster_resources(text, secret)
        if projected is None:
            raise LocalAuditError("Guest safe projection failed")
        data = json.loads(projected)
        if len(data) > 256:
            return {"state": "DEFERRED_SIZE_LIMIT", "rows": []}
        rows = [{"guest_ref": token(secret, "local-guest-id", str(row["vmid"])),
                 "type": row["type"], "state": row["status"]} for row in data]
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
        if set(os.listdir(fd)) != {"safe-coverage.json"}:
            raise LocalAuditError("Unexpected safe export layout")
        doc = _meta(fd, "safe-coverage.json")
        _validate_safe_coverage(doc)
        _check_dir(fd, private=True)
        if set(os.listdir(fd)) != {"safe-coverage.json"}:
            raise LocalAuditError("Safe export layout changed")
        return doc
    finally:
        os.close(fd)


def qga_transport_state(raw, *, encoding="pve-text"):
    """Inspect persisted QGA completion envelope, never decode or execute it."""
    if type(raw) is not bytes or len(raw) > PARSE_CAP or encoding not in ("pve-text", "qga-base64"):
        return "UNKNOWN"
    try:
        text = raw.decode("utf-8", errors="strict")
        doc = json.loads(text, object_pairs_hook=_unique_pairs, parse_constant=_invalid_constant)
    except (ValueError, UnicodeError, RecursionError):
        return "UNKNOWN"
    if type(doc) is not dict or type(doc.get("exited")) not in (bool, int) or doc["exited"] != 1:
        return "UNKNOWN"
    if any(type(doc.get(k)) not in (bool, int) or doc[k] not in (0, 1) for k in ("out-truncated", "err-truncated")):
        return "UNKNOWN"
    if (set(doc) - {"exited", "exitcode", "signal", "out-data", "err-data", "out-truncated", "err-truncated", "pid"} or
            type(doc.get("exitcode")) is not int or not 0 <= doc["exitcode"] <= 255 or "signal" in doc):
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
