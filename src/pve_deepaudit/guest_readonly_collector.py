"""Opt-in, guest-LOCAL, non-root metadata collector for Linux VM/LXC.

Run *inside* each authorized guest; never invoked by the PVE root broker,
QEMU guest exec, unrestricted pct exec, or an AI-generated command.
Private records are written only to an operator-owned 0700 directory.
stdout contains aggregate numeric coverage only. No install, network,
Docker root socket, package upgrade, sudo, shell or privileged action.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import importlib.metadata as metadata
from itertools import islice
import json
import os
from pathlib import Path
import re
import socket
import stat
import sys
import time
from typing import Any

from .safeio import read_regular_bounded
from .command import GUEST_LOCAL_CAPTURE_LIMIT, GUEST_LOCAL_COMMANDS, bounded_capture

SCHEMA = "pve-deepaudit-guest-readonly-inventory-v1"
IMAGE_SOCKET = Path("/run/pve-deepaudit/docker-readonly.sock")
MAX_OUTPUT = GUEST_LOCAL_CAPTURE_LIMIT
MAX_PACKAGES = 10000
MAX_DIST = 5000
MAX_VENVS = 16
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+~:-]{0,199}\Z")
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+~:!-]{0,199}\Z")
UNIT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@:-]{0,199}\Z")
IMAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_./:@+-]{0,199}\Z")
PYDIR = re.compile(r"python[0-9]+\.[0-9]+\Z")
ALLOWED_ROOTS = (Path("/opt"), Path("/srv"), Path("/var/lib"))


def _clean(value: Any, pattern: re.Pattern[str]) -> str | None:
    return value if type(value) is str and pattern.fullmatch(value) else None


def _binary(*paths: str) -> str | None:
    for path in paths:
        if Path(path).is_file() and os.access(path, os.X_OK):
            return path
    return None


def _fixed_run(argv: tuple[str, ...]) -> tuple[str | None, str]:
    # Do not expose this as a generic argv tool. Only exact hardcoded callers.
    if argv not in GUEST_LOCAL_COMMANDS:
        raise ValueError("Unregistered guest command")
    try:
        stdout, _stderr, code, truncated, timed_out = bounded_capture(
            list(argv), timeout=8, cap=MAX_OUTPUT, guest_local=True)
    except OSError:
        return None, "unavailable"
    if timed_out:
        return None, "timeout"
    if truncated:
        return None, "truncated"
    if code != 0:
        return None, "unavailable"
    return stdout, "observed"


def _depends(raw: str) -> tuple[list[str], bool]:
    """Only single unambiguous dpkg dependency names; alternative/virtual
    constraints remain unknown instead of false missing dependencies.
    """
    results: list[str] = []
    partial = False
    for group in raw.split(","):
        item = group.strip()
        if not item:
            continue
        if "|" in item or "[" in item or "<" in item:
            partial = True
            continue
        match = re.match(r"^([A-Za-z0-9][A-Za-z0-9+_.:-]*)", item)
        if match and NAME.fullmatch(match.group(1)):
            results.append(match.group(1))
        else:
            partial = True
    return sorted(set(results)), partial


def project_os_packages(manager: str, output: str | None, state: str) -> dict[str, Any]:
    """Pure existing Linux package projection, also usable by a reviewed admin route.

    No command execution or authority grant. Do not accept a successful state
    for absent/truncated output from an unverified capture.
    """
    if manager not in {"deb", "rpm", "apk"}:
        raise ValueError("Unregistered package manager")
    if state not in {"observed", "unavailable", "timeout", "truncated"}:
        raise ValueError("Unregistered package capture outcome")
    if state != "observed" or type(output) is not str or len(output) > MAX_OUTPUT:
        output = None
        if state == "observed":
            state = "unavailable"
    if output is None:
        return {"status": state, "manager": manager, "packages": [],
                "malformed": 0, "dependency_constraints_partial": True}
    entries, bad, complex_dependencies = [], 0, False
    for line in output.splitlines():
        if len(entries) >= MAX_PACKAGES:
            return {"status": "partial:package-cap", "manager": manager,
                    "packages": entries, "malformed": bad,
                    "dependency_constraints_partial": True}
        if manager == "deb":
            fields = line.split("\t", 4)
            if len(fields) != 5:
                bad += 1
                continue
            name, version, arch, installed, raw_depends = fields
            if not installed.startswith("ii"):
                continue
            deps, partial = _depends(raw_depends)
            complex_dependencies |= partial
        elif manager == "rpm":
            fields = line.split("\t")
            if len(fields) != 3:
                bad += 1
                continue
            name, version, arch = fields
            deps = []
            complex_dependencies = True
        else:
            match = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9+_.-]*)-([0-9][A-Za-z0-9_.+~:-]*-r[0-9]+)", line)
            if match is None:
                bad += 1
                continue
            name, version = match.groups()
            arch, deps = "unknown", []
            complex_dependencies = True
        if not (_clean(name, NAME) and _clean(version, VERSION) and
                _clean(arch, NAME)):
            bad += 1
            continue
        entries.append({"ecosystem": manager, "environment": "os",
                        "name": name, "version": version,
                        "architecture": arch, "dependencies": deps,
                        "direct_install": "unknown"})
    return {"status": "partial" if bad else "observed",
            "manager": manager, "packages": entries, "malformed": bad,
            "dependency_constraints_partial": complex_dependencies}


def os_packages() -> dict[str, Any]:
    sources = [
        ("deb", ("/usr/bin/dpkg-query", "-W",
                 "-f=${binary:Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\t${Depends}\n")),
        ("rpm", ((_binary("/usr/bin/rpm", "/bin/rpm") or "/usr/bin/rpm"),
                 "-qa", "--qf", "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\n")),
        ("apk", ((_binary("/sbin/apk", "/usr/sbin/apk") or "/sbin/apk"), "info", "-v")),
    ]
    for manager, argv in sources:
        if not Path(argv[0]).is_file():
            continue
        output, state = _fixed_run(argv)
        return project_os_packages(manager, output, state)
    return {"status": "unavailable", "manager": "none", "packages": [],
            "malformed": 0, "dependency_constraints_partial": True}


def _package_dists(paths: list[str] | None, label: str) -> dict[str, Any]:
    packages, malformed = [], 0
    try:
        distributions = metadata.distributions(path=paths) if paths is not None else metadata.distributions()
        for index, dist in enumerate(distributions):
            if index >= MAX_DIST:
                return {"environment": label, "status": "partial:package-cap",
                        "packages": packages, "malformed": malformed}
            try:
                name, version = dist.metadata.get("Name"), dist.version
            except (OSError, ValueError, UnicodeError, KeyError):
                malformed += 1
                continue
            if not (_clean(name, NAME) and _clean(version, VERSION)):
                malformed += 1
                continue
            # Requirement extras/markers/constraints are not resolved here.
            packages.append({"ecosystem": "pypi", "environment": label,
                             "name": name, "version": version,
                             "dependencies": [], "direct_install": "unknown"})
    except (OSError, ValueError, UnicodeError):
        return {"environment": label, "status": "unavailable",
                "packages": packages, "malformed": malformed}
    return {"environment": label, "status": "partial" if malformed else "observed",
            "packages": packages, "malformed": malformed}


def _no_symlinks(path: Path) -> bool:
    try:
        return all(not part.is_symlink() for part in (path, *path.parents))
    except OSError:
        return False


def _approved_root(path: Path) -> bool:
    if (not path.is_absolute() or ".." in path.parts or
            not _no_symlinks(path)):
        return False
    home = Path.home()
    anchors = (*ALLOWED_ROOTS, home)
    return any(path != root and path.is_relative_to(root)
               for root in anchors if root.is_absolute() and _no_symlinks(root))


def _bounded_children(path: Path, cap: int) -> list[Path] | None:
    # Never materialize an unbounded directory before enforcing the cap.
    with os.scandir(path) as entries:
        children = [Path(entry.path) for entry in islice(entries, cap + 1)]
    return sorted(children, key=lambda item: item.name) if len(children) <= cap else None


class DiscoveryCap(ValueError):
    pass


def _platform_identity() -> dict[str, Any]:
    result = {"status": "partial", "distribution_id": None,
              "distribution_version": None, "architecture": None,
              "kernel_release": None}
    for path in (Path("/etc/os-release"), Path("/usr/lib/os-release")):
        try:
            if not _no_symlinks(path):
                continue
            for part in (path, *path.parents):
                meta = part.lstat()
                if meta.st_uid != 0 or meta.st_mode & 0o022:
                    raise ValueError("Untrusted platform metadata")
            raw = read_regular_bounded(path, 16384).decode("utf-8")
            fields = {}
            for line in raw.splitlines():
                key, sep, value = line.partition("=")
                if not sep or key not in ("ID", "VERSION_ID"):
                    continue
                if key in fields:
                    raise ValueError("Repeated platform metadata")
                if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                    value = value[1:-1]
                fields[key] = _clean(value, NAME)
            result["distribution_id"] = fields.get("ID")
            result["distribution_version"] = fields.get("VERSION_ID")
            break
        except (OSError, ValueError, UnicodeError):
            continue
    try:
        uname = os.uname()
        result["architecture"] = _clean(uname.machine, NAME)
        result["kernel_release"] = _clean(uname.release, VERSION)
    except (OSError, AttributeError):
        pass
    values = [v for k, v in result.items() if k != "status"]
    result["status"] = ("observed" if all(values) else "partial" if any(values) else "unavailable")
    return result


def _venv_sites(venv: Path) -> list[str]:
    if not (venv.is_dir() and _no_symlinks(venv) and
            (venv / "pyvenv.cfg").is_file() and
            not (venv / "pyvenv.cfg").is_symlink()):
        return []
    sites = []
    for top in ("lib", "lib64"):
        directory = venv / top
        if not directory.is_dir() or not _no_symlinks(directory):
            continue
        children = _bounded_children(directory, 100)
        if children is None:
            raise DiscoveryCap("venv directory cap")
        for item in children:
            folder = item / "site-packages"
            if (PYDIR.fullmatch(item.name) and folder.is_dir() and
                    _no_symlinks(folder)):
                sites.append(str(folder))
                if len(sites) >= 4:
                    return sites
    return sites


def _conda_packages(env: Path, label: str) -> dict[str, Any] | None:
    """Read only bounded conda-meta manifests under an explicitly approved root.

    Never run conda, resolve channels, read prefixes, or retain manifest URLs.
    """
    meta = env / "conda-meta"
    if not meta.is_dir() or not _no_symlinks(meta):
        return None
    records: list[dict[str, Any]] = []
    bad = 0
    try:
        entries = _bounded_children(meta, MAX_DIST)
        if entries is None:
            return {"environment": label, "status": "partial:package-cap",
                    "packages": [], "malformed": 0}
        seen: set[str] = set()
        for path in entries:
            if path.suffix != ".json":
                continue
            if path.is_symlink():
                bad += 1
                continue
            try:
                flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                fd = os.open(path, flags)
                try:
                    st = os.fstat(fd)
                    if not stat.S_ISREG(st.st_mode) or st.st_size > 16384:
                        bad += 1
                        continue
                    with os.fdopen(os.dup(fd), "rb") as f:
                        raw = f.read(16385)
                finally:
                    os.close(fd)
                if len(raw) > 16384:
                    bad += 1
                    continue
                value = json.loads(raw.decode("utf-8"))
                if type(value) is not dict:
                    bad += 1
                    continue
                name, version = value.get("name"), value.get("version")
                if (not _clean(name, NAME) or not _clean(version, VERSION) or
                        name in seen):
                    bad += 1
                    continue
                seen.add(name)
                records.append({"ecosystem": "conda", "environment": label,
                                "name": name, "version": version,
                                "dependencies": [], "direct_install": "unknown"})
            except (OSError, UnicodeError, ValueError):
                bad += 1
    except OSError:
        return {"environment": label, "status": "unavailable",
                "packages": [], "malformed": 0}
    return {"environment": label, "status": "partial" if bad else "observed",
            "packages": records, "malformed": bad}


def python_environments(roots: list[Path]) -> dict[str, Any]:
    # Enforce the same scope as the signed collection profile even on the local CLI.
    if (type(roots) is not list or len(roots) > 8 or
            any(not isinstance(root, Path) or not _approved_root(root) for root in roots) or
            any(a == b or a.is_relative_to(b) or b.is_relative_to(a)
                for i, a in enumerate(roots) for b in roots[:i])):
        raise ValueError("Unapproved or overlapping Python environment search root")
    results = [_package_dists(None, "interpreter-current")]
    result = {"status": "partial:unbounded-interpreter-discovery",
              "python_version": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
              "environments": results, "roots_attempted": len(roots),
              "venv_search_limited": True}
    found = 0
    pipx_count = 0
    conda_count = 0
    result["pipx_observed"] = 0
    result["conda_observed"] = 0
    for root in roots:
        if not root.is_dir():
            result["status"] = "partial:missing-root"
            continue
        candidates = [root]
        # One level only. No unbounded traversal across guest filesystems.
        try:
            children = _bounded_children(root, 100)
        except OSError:
            result["status"] = "partial:unreadable-root"
            continue
        if children is None:
            result["status"] = "partial:venv-directory-cap"
            children = []
        candidates.extend(item for item in children if item.is_dir() and not item.is_symlink())
        for candidate in candidates:
            try:
                sites = _venv_sites(candidate)
            except DiscoveryCap:
                result["status"] = "partial:venv-directory-cap"
                continue
            except OSError:
                result["status"] = "partial:unreadable-root"
                continue
            is_conda = candidate.is_dir() and (candidate / "conda-meta").is_dir()
            if not sites and not is_conda:
                continue
            found += 1
            if found > MAX_VENVS:
                result["status"] = "partial:venv-cap"
                result["venvs_observed"] = found - 1
                return result
            if sites:
                is_pipx = (candidate.parent.name == "venvs" and
                           candidate.parent.parent.name == "pipx")
                if is_pipx:
                    pipx_count += 1
                    label = f"pipx-{pipx_count:02d}"
                else:
                    label = f"venv-{found:02d}"
                results.append(_package_dists(sites, label))
            else:
                conda_count += 1
                entry = _conda_packages(candidate, f"conda-{conda_count:02d}")
                if entry is not None:
                    results.append(entry)
                else:
                    result["status"] = "partial:conda-unavailable"
            result["pipx_observed"] = pipx_count
            result["conda_observed"] = conda_count
    result["venvs_observed"] = found
    return result


def systemd_services() -> dict[str, Any]:
    """Bounded service and timer metadata, without transient daemon mutation."""
    if not Path("/usr/bin/systemctl").is_file():
        return {"status": "unavailable", "installed": [], "runtime": [],
                "timers": [], "timer_runtime": [], "failed": [],
                "unit_files_status": "unavailable", "runtime_status": "unavailable",
                "timer_files_status": "unavailable",
                "timer_runtime_status": "unavailable", "malformed": 0}
    outputs = {}
    for kind in ("service", "timer"):
        outputs[kind] = (
            _fixed_run(("/usr/bin/systemctl", "list-unit-files", f"--type={kind}",
                        "--all", "--no-legend", "--no-pager", "--plain")),
            _fixed_run(("/usr/bin/systemctl", "list-units", f"--type={kind}",
                        "--all", "--no-legend", "--no-pager", "--plain")),
        )
    return project_systemd_services(outputs)


def project_systemd_services(outputs: dict[str, Any], *, unit_validator=None) -> dict[str, Any]:
    """Pure shared service/timer parser. No host or guest command execution."""
    if type(outputs) is not dict or set(outputs) != {"service", "timer"}:
        raise ValueError("Incomplete systemd source map")
    def validated(value):
        if type(value) is not tuple or len(value) != 2:
            raise ValueError("Invalid systemd source result")
        raw, state = value
        if state not in {"observed", "unavailable", "timeout", "truncated"}:
            raise ValueError("Unregistered systemd capture outcome")
        if state != "observed":
            return None, state
        if type(raw) is not str or len(raw) > MAX_OUTPUT:
            return None, "unavailable"
        return raw, state
    def valid_unit(value, kind):
        if unit_validator is None:
            return bool(_clean(value, UNIT))
        try:
            return unit_validator(value, kind=kind) == value
        except ValueError:
            return False
    result: dict[str, Any] = {
        "status": "observed", "installed": [], "runtime": [],
        "timers": [], "timer_runtime": [], "failed": [], "malformed": 0,
    }
    requests = (("service", "installed", "runtime",
                 "unit_files_status", "runtime_status"),
                ("timer", "timers", "timer_runtime",
                 "timer_files_status", "timer_runtime_status"))
    capped = False
    for kind, installed_key, runtime_key, installed_status, runtime_status in requests:
        pair = outputs[kind]
        if type(pair) is not tuple or len(pair) != 2:
            raise ValueError("Invalid systemd source pair")
        defined, state1 = validated(pair[0])
        live, state2 = validated(pair[1])
        result[installed_status] = state1
        result[runtime_status] = state2
        if state1 != "observed" or state2 != "observed":
            result["status"] = "partial"
        if defined is not None:
            lines = defined.splitlines()
            capped |= len(lines) > 5000
            for line in lines[:5000]:
                parts = line.split()
                if len(parts) < 2 or not valid_unit(parts[0], kind) or not parts[0].endswith(f".{kind}"):
                    result["malformed"] += 1
                    continue
                result[installed_key].append({"unit": parts[0], "state": (
                    parts[1] if parts[1] in {"enabled", "disabled", "static", "masked",
                                            "generated", "indirect", "linked", "transient",
                                            "alias", "enabled-runtime", "disabled-runtime",
                                            "linked-runtime", "bad"} else "unknown")})
        if live is not None:
            lines = live.splitlines()
            capped |= len(lines) > 5000
            for line in lines[:5000]:
                parts = line.lstrip("● ").split(maxsplit=4)
                if len(parts) < 4 or not valid_unit(parts[0], kind) or not parts[0].endswith(f".{kind}"):
                    result["malformed"] += 1
                    continue
                item = {"unit": parts[0],
                        "load": parts[1] if parts[1] in {
                            "loaded", "not-found", "masked", "error"} else "unknown",
                        "active": parts[2] if parts[2] in {
                            "active", "inactive", "failed", "activating",
                            "deactivating", "reloading"} else "unknown",
                        "sub": _clean(parts[3], NAME) or "unknown"}
                result[runtime_key].append(item)
                if item["active"] == "failed":
                    result["failed"].append(item["unit"])
    result["failed"] = sorted(set(result["failed"]))
    if capped:
        result["status"] = "partial:unit-cap"
    elif result["malformed"]:
        result["status"] = "partial"
    return result

# Only the four specific list endpoints below may ever reach the operator-
# provisioned, root-owned GET-only proxy. No container inspect/env/exec, API
# mutation, Docker CLI, root socket, arbitrary URL, or dynamic selector.
_DOCKER_GET_PATHS = frozenset({
    "/images/json?all=1", "/containers/json?all=1", "/volumes", "/networks",
})


def _docker_get(path: str) -> tuple[Any | None, str]:
    if path not in _DOCKER_GET_PATHS:
        raise ValueError("Unregistered Docker GET endpoint")
    try:
        mode = IMAGE_SOCKET.lstat()
        parent = IMAGE_SOCKET.parent.lstat()
        if (not stat.S_ISSOCK(mode.st_mode) or mode.st_uid != 0 or
                stat.S_IMODE(mode.st_mode) & 0o007 or
                not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0 or
                stat.S_IMODE(parent.st_mode) & 0o022 or
                IMAGE_SOCKET.is_symlink()):
            return None, "unavailable"
        deadline = time.monotonic() + 5.0
        def remaining():
            seconds = deadline - time.monotonic()
            if seconds <= 0:
                raise TimeoutError("Docker proxy total deadline exceeded")
            return seconds
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(remaining())
            conn.connect(str(IMAGE_SOCKET))
            conn.settimeout(remaining())
            conn.sendall(("GET " + path +
                          " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").encode("ascii"))
            received = bytearray()
            while True:
                conn.settimeout(remaining())
                chunk = conn.recv(8192)
                if not chunk:
                    break
                received.extend(chunk)
                if len(received) > 2_000_000:
                    return None, "partial:response-cap"
        head, sep, body = bytes(received).partition(b"\r\n\r\n")
        if (not sep or len(head) > 16384 or
                not head.startswith(b"HTTP/1.1 200 ")):
            return None, "unavailable"
        headers: dict[str, str] = {}
        for line in head.split(b"\r\n")[1:]:
            field, colon, value = line.partition(b":")
            if not colon:
                return None, "unavailable"
            name = field.decode("ascii", "strict").lower()
            if name in headers:
                return None, "unavailable"
            headers[name] = value.decode("ascii", "strict").strip()
        if (headers.get("transfer-encoding") or
                not headers.get("content-length", "").isdigit() or
                int(headers["content-length"]) != len(body)):
            return None, "unavailable"

        def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
            result: dict[str, Any] = {}
            for field, value in items:
                if field in result:
                    raise ValueError("Duplicate JSON field")
                result[field] = value
            return result

        value = json.loads(body.decode("utf-8"), object_pairs_hook=pairs,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Nonfinite Docker JSON")))
        remaining()
        return value, "observed"
    except (OSError, ValueError, UnicodeError, TimeoutError, RecursionError):
        return None, "unavailable"


def docker_images(*, enabled: bool) -> dict[str, Any]:
    """Preserve the v0.5.43 image-only compatibility contract."""
    result: dict[str, Any] = {"status": "not-enabled" if not enabled else "unavailable",
                              "images": [], "proxy_required": True}
    if not enabled:
        return result
    images, state = _docker_get("/images/json?all=1")
    return project_docker_images(images, state)


def project_docker_images(images: Any, state: str) -> dict[str, Any]:
    """Pure fixed Docker list projection; no socket access or daemon activation."""
    result: dict[str, Any] = {"status": "unavailable", "images": [], "proxy_required": True}
    if state not in {"observed", "unavailable", "partial:response-cap"}:
        return result
    if state != "observed":
        return {**result, "status": state}
    if type(images) is not list:
        return result
    if len(images) > 1000:
        return {**result, "status": "partial:image-cap"}
    entries, bad = [], 0
    for image in images:
        if type(image) is not dict or type(image.get("RepoTags")) not in (list, type(None)):
            bad += 1
            continue
        tags = image.get("RepoTags") or []
        safe = [t for t in tags[:20] if _clean(t, IMAGE)]
        if len(tags) > 20 or len(safe) != len(tags):
            bad += 1
        ident = image.get("Id")
        if not isinstance(ident, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", ident):
            bad += 1
            continue
        entries.append({"image_id": ident, "tags": safe})
    result.update({"status": "partial" if bad else "observed", "images": entries,
                   "malformed": bad, "image_packages": "not-assessed"})
    return result


def _docker_list(value: Any, field: str) -> tuple[list[dict[str, Any]], int]:
    """Minimize only structural Docker list metadata; discard all free-form data."""
    if field == "volumes":
        if type(value) is not dict:
            return [], 1
        value = value.get("Volumes")
        if value is None:
            value = []
    if type(value) is not list or len(value) > 1000:
        return [], 1
    rows: list[dict[str, Any]] = []
    bad = 0
    for item in value:
        if type(item) is not dict:
            bad += 1
            continue
        if field == "containers":
            ident = item.get("Id")
            image_id = item.get("ImageID")
            if (type(ident) is not str or not re.fullmatch(r"[a-f0-9]{64}", ident)
                    or type(image_id) is not str or
                    not re.fullmatch(r"sha256:[a-f0-9]{64}", image_id)):
                bad += 1
                continue
            state = item.get("State")
            if state not in {"created", "restarting", "running", "removing",
                             "paused", "exited", "dead"}:
                state = "unknown"
            mounts = item.get("Mounts")
            network = item.get("NetworkSettings")
            labels = item.get("Labels")
            if (type(mounts) is not list or len(mounts) > 64 or
                    type(network) is not dict or type(network.get("Networks")) is not dict or
                    len(network["Networks"]) > 64 or type(labels) not in (dict, type(None))):
                bad += 1
                continue
            volumes = sorted({m["Name"] for m in mounts
                              if type(m) is dict and m.get("Type") == "volume"
                              and _clean(m.get("Name"), NAME)})
            networks = sorted(n for n in network["Networks"] if _clean(n, NAME))
            compose: dict[str, str] = {}
            for source, label in (("com.docker.compose.project", "project"),
                                  ("com.docker.compose.service", "service")):
                name = (labels or {}).get(source)
                if _clean(name, NAME):
                    compose[label] = name
            rows.append({"id": ident, "image_id": image_id, "state": state,
                         "volumes": volumes, "networks": networks, "compose": compose})
        else:
            name = item.get("Name")
            driver = item.get("Driver")
            if not _clean(name, NAME):
                bad += 1
                continue
            rows.append({"name": name,
                         "driver": driver if _clean(driver, NAME) else "unknown"})
    return rows, bad


def docker_inventory(*, enabled: bool) -> dict[str, Any]:
    """Fixed guest-local Docker GET-only inventory; never query user paths.

    Only names/IDs and links needed for private technical reports survive;
    no labels other than fixed Compose project/service, env, IP, mountpoint,
    container command, bind source path, or token enters the output.
    """
    result: dict[str, Any] = {
        "status": "not-enabled" if not enabled else "unavailable",
        "images": [], "containers": [], "volumes": [], "networks": [],
        "sources": {source: "not-enabled" if not enabled else "unavailable"
                    for source in ("images", "containers", "volumes", "networks")},
        "proxy_required": True,
    }
    if not enabled:
        return result
    images = docker_images(enabled=True)
    result["images"] = images["images"]
    result["sources"]["images"] = images["status"]
    result["image_packages"] = "not-assessed"
    malformed = images.get("malformed", 0)
    for key, route in (("containers", "/containers/json?all=1"),
                       ("volumes", "/volumes"), ("networks", "/networks")):
        data, state = _docker_get(route)
        if state == "observed":
            rows, invalid = _docker_list(data, key)
            result[key] = rows
            malformed += invalid
            if invalid:
                state = "partial"
        result["sources"][key] = state
    result["malformed"] = malformed
    result["status"] = ("observed" if all(
        x == "observed" for x in result["sources"].values()) else "partial")
    if malformed:
        result["status"] = "partial"
    return result


def collect_guest(roots: list[Path], *, docker: bool = False) -> dict[str, Any]:
    if os.geteuid() == 0 or "SSH_ORIGINAL_COMMAND" in os.environ:
        raise PermissionError("Guest collector must be non-root local process")
    result = {
        "schema": SCHEMA,
        "collection_scope": "one-guest-nonroot-local",
        "collection_time_utc": datetime.now(timezone.utc).isoformat(),
        "identity": {"kind": "guest-unspecified", "external_binding_required": True},
        "os": os_packages(),
        "python": python_environments(roots),
        "systemd": systemd_services(),
        "docker": docker_inventory(enabled=docker),
        "limitations": [
            "Package versions and service metadata are locally observed, not independently attested",
            "Python only current interpreter and configured bounded venv roots",
            "No dependency constraint resolution or CVE database validation",
            "No Docker image SBOM or image filesystem package scan",
            "No package-to-running-process attribution",
            "Guest connection provenance must be verified by the operator",
        ],
    }
    result["os"]["platform"] = _platform_identity()
    # The downstream package assurance contract accepts at most MAX_PACKAGES
    # across OS and every Python environment. Keep the source claim partial
    # rather than sending a structurally valid but unreportable inventory.
    remaining = MAX_PACKAGES - len(result["os"]["packages"])
    for env in result["python"]["environments"]:
        if len(env["packages"]) > remaining:
            env["packages"] = env["packages"][:remaining]
            env["status"] = "partial:package-cap"
            result["python"]["status"] = "partial:aggregate-package-cap"
        remaining -= len(env["packages"])
    return result


def _save_private(path: Path, result: dict[str, Any]) -> None:
    if (not path.is_absolute() or path.name in {"", ".", ".."} or
            ".." in path.parts or path.is_symlink() or
            not _no_symlinks(path.parent)):
        raise ValueError("Invalid private inventory destination")
    parent = path.parent
    meta = parent.lstat()
    if (not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.geteuid() or
            stat.S_IMODE(meta.st_mode) != 0o700):
        raise PermissionError("Inventory parent must be owner-only 0700")
    data = (json.dumps(result, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
    if len(data) > 8_000_000:
        raise ValueError("Inventory exceeds private output cap")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        # Exclusive new file belongs to this invocation: discard incomplete
        # content instead of leaving a misleading partially written inventory.
        path.unlink(missing_ok=True)
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Guest-local non-root read-only audit")
    parser.add_argument("--private-output", required=True, type=Path)
    parser.add_argument("--venv-root", action="append", type=Path, default=[])
    parser.add_argument("--seal-profile", type=Path,
                        help="Optional owner-private guest identity/challenge profile and sibling guest.key")
    parser.add_argument("--docker-images", action="store_true",
                        help="Only operator-installed, root-owned GET-only proxy")
    args = parser.parse_args(argv)
    try:
        data = collect_guest(args.venv_root, docker=args.docker_images)
        if args.seal_profile is None:
            _save_private(args.private_output, data)
        else:
            from .guest_evidence_import import seal_guest_inventory, _decode
            from .safeio import read_regular_bounded
            profile = args.seal_profile
            if (not profile.is_absolute() or profile.name != "seal.json" or
                    not _no_symlinks(profile.parent)):
                raise ValueError("Invalid guest signing profile")
            parent = profile.parent.lstat()
            if (parent.st_uid != os.geteuid() or stat.S_IMODE(parent.st_mode) != 0o700):
                raise ValueError("Private guest signing directory required")
            key_path = profile.parent / "guest.key"
            for file in (profile, key_path):
                info = file.lstat()
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
                        stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
                    raise ValueError("Private guest signing inputs required")
            config = _decode(read_regular_bounded(profile, 4096, require_private=True))
            if set(config) != {"type", "vmid", "nonce"}:
                raise ValueError("Invalid guest signing profile")
            key = read_regular_bounded(key_path, 8192, min_bytes=32, require_private=True)
            sealed = seal_guest_inventory(data, kind=config["type"], vmid=config["vmid"],
                                          nonce=config["nonce"], key=key)
            _save_private(args.private_output, _decode(sealed))
    except (ValueError, PermissionError, OSError, RuntimeError):
        print(json.dumps({"status": "DENIED_OR_INCOMPLETE", "private_data_exposed": False}))
        return 2
    print(json.dumps({
        "status": "COLLECTED_PARTIAL_SCOPE",
        "os_package_count": len(data["os"]["packages"]),
        "python_environment_count": len(data["python"]["environments"]),
        "service_unit_count": len(data["systemd"]["installed"]),
        "docker_image_count": len(data["docker"]["images"]),
        "private_data_exposed": False, "host_mutated": False,
        "complete_guest_inventory": False,
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
