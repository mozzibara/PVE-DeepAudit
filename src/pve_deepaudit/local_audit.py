"""Universal local audit foundation. No legacy CLI or deployment activation.

Only fixed operations enter run_local. The private fixture runner is used by
non-PVE tests. Raw files are local only, never sent to report/AI export paths.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import selectors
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
CHUNK = 65536
MAX_RAW = 1024 * 1024 * 1024
META_CAP = 65536
STATES = frozenset({"SUCCESS", "COMMAND_FAILED", "TOOL_MISSING", "ACCESS_UNAVAILABLE",
                    "TIMEOUT", "OUTPUT_TRUNCATED", "STORAGE_LIMIT", "LAUNCH_UNCERTAIN"})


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
    elif mode & 0o022 and not (st.st_uid == 0 and mode & stat.S_ISVTX):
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
    argv = REGISTRY[operation]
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
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        return proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        return None


def _capture(folder, prefix, argv, *, timeout, cap, reserve):
    streams = {name: {"bytes": 0, "sha256": hashlib.sha256()} for name in ("stdout", "stderr")}
    fds = {}
    proc = None
    completed = False
    status, rc, uncertain = "LAUNCH_UNCERTAIN", None, True
    deadline = time.monotonic() + timeout
    try:
        for name in streams:
            fds[name] = _new_file(folder, prefix + "." + name + ".bin")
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
                        allowed = min(len(data), cap - total, max(0, _free(folder) - reserve))
                        if allowed:
                            piece = data[:allowed]
                            _write_all(fds[key.data], piece)
                            os.fsync(fds[key.data])
                            streams[key.data]["sha256"].update(piece)
                            streams[key.data]["bytes"] += allowed
                            total += allowed
                        if allowed != len(data):
                            stop = "OUTPUT_TRUNCATED" if total == cap else "STORAGE_LIMIT"
                            break
                if stop is None:
                    try:
                        rc = proc.wait(timeout=max(0, deadline - time.monotonic()))
                        completed = True
                        status, uncertain = ("SUCCESS" if rc == 0 else "COMMAND_FAILED"), False
                    except subprocess.TimeoutExpired:
                        stop = "TIMEOUT"
                if stop is not None:
                    status, uncertain = stop, True
                    rc = _stop(proc)
                    completed = True  # stop attempted; not proof all descendants terminated
        for fd in fds.values():
            os.fsync(fd)
        return {"state": status, "returncode": rc, "execution_uncertain": uncertain,
                "streams": {k: {"bytes": v["bytes"], "sha256": v["sha256"].hexdigest()}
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


def _validate_plan(operations):
    if type(operations) not in (list, tuple) or not operations or any(
            type(x) is not str or x not in REGISTRY for x in operations):
        raise LocalAuditError("Unknown operation")
    if len(set(operations)) != len(operations):
        raise LocalAuditError("Duplicate operation")
    return tuple(operations)


def _limits(timeout, whole_timeout, per_command_bytes, total_bytes, reserve):
    for n, low, high in ((timeout, 1, 300), (whole_timeout, 1, 3600),
                         (per_command_bytes, 1, MAX_RAW), (total_bytes, 1, MAX_RAW),
                         (reserve, 0, MAX_RAW)):
        if type(n) is not int or not low <= n <= high:
            raise LocalAuditError("Invalid resource limit")


def _run(base, operations, resolver, *, timeout, whole_timeout, per_command_bytes, total_bytes, reserve):
    operations = _validate_plan(operations)
    _limits(timeout, whole_timeout, per_command_bytes, total_bytes, reserve)
    parent = _private_dir(base)
    folder = None
    name = "run-" + uuid.uuid4().hex
    try:
        if _free(parent) < reserve + META_CAP * (2 * len(operations) + 2):
            raise LocalAuditError("Insufficient output reserve")
        folder = _new_dir(parent, name)
        _publish(folder, "manifest.json", {"schema": SCHEMA, "operations": list(operations),
                 "per_command_bytes": per_command_bytes, "total_bytes": total_bytes,
                 "started_unix_ns": time.time_ns()})
        end = time.monotonic() + whole_timeout
        used = 0
        outcomes = []
        for op in operations:
            remaining = min(per_command_bytes, total_bytes - used)
            left = end - time.monotonic()
            if remaining <= 0 or left <= 0 or _free(folder) <= reserve:
                break
            _publish(folder, op + ".start.json", {"operation": op, "started_unix_ns": time.time_ns()})
            try:
                argv = resolver(op)
            except (FileNotFoundError, PermissionError) as exc:
                result = {"state": "TOOL_MISSING" if isinstance(exc, FileNotFoundError) else "ACCESS_UNAVAILABLE",
                          "returncode": None, "execution_uncertain": False, "streams": {}}
            else:
                result = _capture(folder, op, argv, timeout=min(timeout, left), cap=remaining, reserve=reserve)
            used += sum(v["bytes"] for v in result["streams"].values())
            _publish(folder, op + ".result.json", {"operation": op, **result})
            outcomes.append([op, result["state"]])
            if result["execution_uncertain"]:
                break  # no blind retries or continued work after uncertain process termination
        _publish(folder, "summary.json", {"outcomes": outcomes, "raw_bytes": used,
                 "complete": len(outcomes) == len(operations) and all(s == "SUCCESS" for _, s in outcomes)})
        return Path(base) / name
    finally:
        if folder is not None:
            os.close(folder)
        os.close(parent)


def run_local(base, operations=None, *, timeout=30, whole_timeout=900,
              per_command_bytes=64 * 1024 * 1024, total_bytes=512 * 1024 * 1024,
              reserve=64 * 1024 * 1024):
    """Candidate local root entrypoint. No CLI wiring or deployment approval."""
    if os.name != "posix" or os.geteuid() != 0 or not Path("/etc/pve").is_dir():
        raise LocalAuditError("PVE root environment required")
    _trusted_argv("pve-version")
    return _run(base, tuple(REGISTRY) if operations is None else operations, _trusted_argv,
                timeout=timeout, whole_timeout=whole_timeout, per_command_bytes=per_command_bytes,
                total_bytes=total_bytes, reserve=reserve)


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


def verify_local(path):
    """Verify local sealed files; incomplete/unsealed data is never called valid."""
    fd = _private_dir(path)
    try:
        files = set(os.listdir(fd))
        plan = _meta(fd, "manifest.json")
        if (type(plan) is not dict or set(plan) != {"schema", "operations", "per_command_bytes",
                "total_bytes", "started_unix_ns"} or plan.get("schema") != SCHEMA or
                type(plan.get("started_unix_ns")) is not int or plan["started_unix_ns"] <= 0):
            raise LocalAuditError("Unknown manifest")
        ops = _validate_plan(plan.get("operations"))
        per, total = plan.get("per_command_bytes"), plan.get("total_bytes")
        _limits(1, 1, per, total, 0)
        expected = {"manifest.json"}
        rows, sealed, raw_bytes = [], [], 0
        unsealed = False
        gap = False
        for op in ops:
            start, result = op + ".start.json", op + ".result.json"
            streams = {s: op + "." + s + ".bin" for s in ("stdout", "stderr")}
            if start not in files:
                gap = True
                rows.append([op, "NOT_ATTEMPTED"])
                continue
            start_doc = _meta(fd, start)
            if (gap or type(start_doc) is not dict or set(start_doc) != {"operation", "started_unix_ns"} or
                    start_doc.get("operation") != op or type(start_doc.get("started_unix_ns")) is not int):
                raise LocalAuditError("Invalid operation sequence")
            expected.add(start)
            if result not in files:
                gap = unsealed = True
                partial_bytes = 0
                for filename in streams.values():
                    if filename in files:
                        partial_bytes += _read_blob(fd, filename, per)["bytes"]
                        expected.add(filename)
                if partial_bytes > per or raw_bytes + partial_bytes > total:
                    raise LocalAuditError("Unsealed evidence exceeds cap")
                rows.append([op, "INTERRUPTED_UNSEALED"])
                continue
            doc = _meta(fd, result)
            state, uncertain, rc, saved = (doc.get(k) for k in ("state", "execution_uncertain", "returncode", "streams"))
            if (set(doc) != {"operation", "state", "execution_uncertain", "returncode", "streams"} or
                    doc.get("operation") != op or type(state) is not str or state not in STATES or type(uncertain) is not bool or
                    (rc is not None and type(rc) is not int) or
                    (state in {"TOOL_MISSING", "ACCESS_UNAVAILABLE", "LAUNCH_UNCERTAIN"} and rc is not None) or
                    type(saved) is not dict or set(saved) not in (set(), set(streams)) or
                    (not saved and state not in {"TOOL_MISSING", "ACCESS_UNAVAILABLE"}) or
                    uncertain != (state in {"TIMEOUT", "OUTPUT_TRUNCATED", "STORAGE_LIMIT", "LAUNCH_UNCERTAIN"}) or
                    (state == "SUCCESS" and (type(rc) is not int or rc != 0)) or
                    (state == "COMMAND_FAILED" and (type(rc) is not int or rc == 0))):
                raise LocalAuditError("Invalid result metadata")
            expected.add(result)
            subtotal = 0
            for key, info in saved.items():
                filename = streams[key]
                actual = _read_blob(fd, filename, per)
                if (type(info) is not dict or type(info.get("bytes")) is not int or actual != info):
                    raise LocalAuditError("Evidence hash or size mismatch")
                expected.add(filename)
                subtotal += actual["bytes"]
            if subtotal > per:
                raise LocalAuditError("Operation cap exceeded")
            raw_bytes += subtotal
            if raw_bytes > total:
                raise LocalAuditError("Run cap exceeded")
            sealed.append([op, state])
            rows.append([op, state])
            gap = uncertain
        complete = False
        if "summary.json" in files:
            expected.add("summary.json")
            summary = _meta(fd, "summary.json")
            complete = len(sealed) == len(ops) and all(s == "SUCCESS" for _, s in sealed)
            if unsealed or summary != {"outcomes": sealed, "raw_bytes": raw_bytes, "complete": complete}:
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
        return {"schema": SCHEMA, "integrity_verified": not unsealed,
                "complete": complete and not unsealed, "raw_bytes_sealed": raw_bytes,
                "outcomes": rows, "unsealed": unsealed, "scope": "local-raw-foundation-only"}
    finally:
        os.close(fd)
