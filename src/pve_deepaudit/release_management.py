"""Signed, operator-gated immutable source release lifecycle.

Never invoked by the AI/ForceCommand gateway. The package format contains only
stdlib-dependent Python sources and one pinned launcher; private configuration,
audit output and SSH material must remain outside every release.
"""
from __future__ import annotations

import ast
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import secrets
import socket
import time
import stat
import subprocess
import tempfile
from typing import Callable

from .safeio import read_regular_bounded

RELEASE_SCHEMA = "pve-deepaudit-immutable-release-v1"
NAMESPACE = "pve-deepaudit-release"
SIGNER_IDENTITY = "pve-deepaudit-release"
BASE = Path("/opt/pve-deepaudit")
TRUST = Path("/etc/pve-deepaudit/release-allowed-signers")
SERVICE = "pve-deepaudit-broker.service"
MAX_FILE = 3_000_000
MAX_TOTAL = 16_000_000
MAX_FILES = 256
PERSONAL_CHILD_TIMEOUT = 1860
PERSONAL_REPLAY_TIMEOUT = 300
# Child hard limit, separate cooperative replay, and operator overhead.
PERSONAL_OPERATOR_TIMEOUT = PERSONAL_CHILD_TIMEOUT + PERSONAL_REPLAY_TIMEOUT + 60
VERSION = re.compile(r"0|[1-9][0-9]*")
SEMVER = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\Z")
SHA40 = re.compile(r"[a-f0-9]{40}\Z")
RELEASE_ID = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-[a-f0-9]{12}\Z")
LAUNCHER = (
    "#!/usr/bin/env python3\n"
    "import sys\n"
    "from pathlib import Path\n"
    "sys.path.insert(0, str(Path(__file__).resolve().parent / 'src'))\n"
    "from pve_deepaudit.cli import main\n"
    "raise SystemExit(main())\n"
)


class ReleaseDenied(ValueError):
    """Untrusted artifact, insufficient authority, or non-atomic request."""


def _safe_name(name: str) -> bool:
    return bool(re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*\.py", name))


def _valid_source(path: str) -> bool:
    if path.startswith("src/pve_deepaudit/data/"):
        return bool(re.fullmatch(r"src/pve_deepaudit/data/[a-zA-Z0-9_]+\.json", path))
    if path.startswith("src/pve_deepaudit/"):
        return _safe_name(path.split("/")[-1]) and path.count("/") == 2
    return False


def _files(root: Path, *, bundle: bool, skip_cache: bool = False) -> dict[str, Path]:
    """Allow only explicitly understood paths and reject symlinks/special files."""
    root = Path(root)
    if root.is_symlink() or not root.is_dir():
        raise ReleaseDenied("Release root must be a real directory")
    # A Git checkout legitimately contains .git, tests, docs and tooling.
    # Inspect ONLY the package subtree during build; inspect the ENTIRE signed
    # release during verification to reject any extra payload.
    scan = root if bundle else root / "src" / "pve_deepaudit"
    if scan.is_symlink() or not scan.is_dir():
        raise ReleaseDenied("Release package source directory is not trusted")
    found: dict[str, Path] = {}
    directories = {"src", "src/pve_deepaudit", "src/pve_deepaudit/data"}
    for current, folders, files in os.walk(scan, followlinks=False):
        base = Path(current)
        if skip_cache:
            # Python imports/compileall may create cache directories in a
            # clean Git worktree. They are NEVER signed or installed.
            folders[:] = [folder for folder in folders if folder != "__pycache__"]
        for folder in folders:
            child = base / folder
            relative = child.relative_to(root).as_posix()
            if (relative not in directories or child.is_symlink() or
                    not stat.S_ISDIR(child.lstat().st_mode)):
                raise ReleaseDenied("Unexpected or linked release directory")
        for name in files:
            if skip_cache and name.endswith((".pyc", ".pyo")):
                continue
            child = base / name
            relative = child.relative_to(root).as_posix()
            if (not _valid_source(relative) and not
                    (bundle and relative in {"entrypoint.py", "manifest.json",
                                             "manifest.sig"})):
                raise ReleaseDenied("Unexpected release file")
            mode = child.lstat().st_mode
            if not stat.S_ISREG(mode) or stat.S_ISLNK(mode) or child.stat().st_size > MAX_FILE:
                raise ReleaseDenied("Linked, special or oversized release file")
            found[relative] = child
            if len(found) > MAX_FILES + 3:
                raise ReleaseDenied("Release file count budget exceeded")
    if "src/pve_deepaudit/__init__.py" not in found or "src/pve_deepaudit/cli.py" not in found:
        raise ReleaseDenied("Required package entrypoints missing")
    return found


def _write_new(path: Path, content: bytes) -> None:
    if len(content) > MAX_FILE:
        raise ReleaseDenied("Release file size budget exceeded")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        try:
            path.unlink()
        except OSError:
            pass
        raise


def _interfaces(files: dict[str, Path]) -> dict[str, str]:
    """Bind declared compatibility to literal source SCHEMA assignments."""
    result = {}
    for module in ("privileged_broker", "ssh_gateway"):
        path = "src/pve_deepaudit/" + module + ".py"
        if path not in files:
            raise ReleaseDenied("Release policy module missing")
        try:
            tree = ast.parse(read_regular_bounded(files[path], MAX_FILE))
        except (SyntaxError, ValueError):
            raise ReleaseDenied("Release policy source is not parseable") from None
        declared = []
        for node in tree.body:
            if (isinstance(node, ast.Assign) and
                    any(isinstance(t, ast.Name) and t.id == "SCHEMA"
                        for t in node.targets) and
                    isinstance(node.value, ast.Constant) and
                    type(node.value.value) is str):
                declared.append(node.value.value)
        if (len(declared) != 1 or
                not re.fullmatch(r"pve-deepaudit-[a-z-]+-v[1-9][0-9]*",
                                 declared[0])):
            raise ReleaseDenied("Release policy schema must be a unique literal")
        result[module] = declared[0]
    return result


def _version(source_init: bytes, version: str) -> None:
    # Reject attempts to sign a commit/version label inconsistent with its code.
    match = re.search(rb"(?m)^__version__\s*=\s*[\"']([0-9]+\.[0-9]+\.[0-9]+)[\"']\s*$",
                      source_init)
    if match is None or match.group(1).decode("ascii") != version:
        raise ReleaseDenied("Package version and release metadata differ")


def _command(argv: list[str], *, data: bytes) -> bytes:
    try:
        result = subprocess.run(argv, input=data, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=15,
                                check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise ReleaseDenied("OpenSSH release signature operation unavailable") from None
    if result.returncode != 0:
        raise ReleaseDenied("Release signature was not trusted")
    return result.stdout


def _sign(manifest: bytes, key: Path) -> bytes:
    key = Path(key)
    if not key.is_absolute() or key.is_symlink() or not key.is_file():
        raise ReleaseDenied("Signing key must be an external regular file")
    signed = _command(["ssh-keygen", "-Y", "sign", "-f", str(key),
                       "-n", NAMESPACE], data=manifest)
    if not signed.startswith(b"-----BEGIN SSH SIGNATURE-----"):
        raise ReleaseDenied("OpenSSH did not return a detached signature")
    return signed


def _verify_sig(manifest: bytes, sigpath: Path, signers: Path) -> None:
    signers = Path(signers)
    if not signers.is_absolute() or signers.is_symlink() or not signers.is_file():
        raise ReleaseDenied("Trust anchor must be an external regular absolute file")
    if not 0 < signers.stat().st_size <= 32_768:
        raise ReleaseDenied("Trust anchor exceeds size policy")
    _command(["ssh-keygen", "-Y", "verify", "-f", str(signers),
              "-I", SIGNER_IDENTITY, "-n", NAMESPACE, "-s", str(sigpath)],
             data=manifest)


def _check_git_source(source: Path, commit: str, files: set[str]) -> None:
    """Pin package provenance to one clean Git HEAD, not caller's label."""
    def run(*args: str) -> str:
        try:
            proc = subprocess.run(["git", "-C", str(source), *args],
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  text=True, check=False, timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            raise ReleaseDenied("Git provenance unavailable") from None
        if proc.returncode != 0:
            raise ReleaseDenied("Git provenance unavailable")
        return proc.stdout.strip()
    if run("rev-parse", "--verify", "HEAD") != commit:
        raise ReleaseDenied("Source Git HEAD differs from requested commit")
    if run("status", "--porcelain", "--untracked-files=all", "--", "src/pve_deepaudit"):
        raise ReleaseDenied("Release source contains uncommitted changes")
    tracked = set(run("ls-files", "--cached", "--", "src/pve_deepaudit").splitlines())
    if tracked != files:
        raise ReleaseDenied("Release package contains untracked or missing tracked source")


def build_bundle(source_root: Path, output: Path, commit: str,
                 version: str, signing_key: Path, *,
                 verify_git: bool = True) -> str:
    """Create signed deterministic source bundle; require clean Git by default."""
    if (type(version) is not str or not SEMVER.fullmatch(version) or
            type(commit) is not str or not SHA40.fullmatch(commit)):
        raise ReleaseDenied("Commit SHA/version must be immutable literal identifiers")
    source = Path(source_root)
    package = source / "src" / "pve_deepaudit"
    # Check all package content before writing any output; root source can have
    # unrelated project documentation but src/pve_deepaudit must be exact.
    if package.is_symlink() or (source / "src").is_symlink():
        raise ReleaseDenied("Linked package source directory")
    src_files = _files(source, bundle=False, skip_cache=True)
    if verify_git:
        _check_git_source(source, commit, set(src_files))
    output = Path(output)
    if (not output.is_absolute() or output.is_symlink() or output.exists() or
            output.resolve().is_relative_to(source.resolve())):
        raise ReleaseDenied("Output must be a new external absolute directory")
    _version(read_regular_bounded(src_files["src/pve_deepaudit/__init__.py"], MAX_FILE),
             version)
    interfaces = _interfaces(src_files)
    release_id = "v" + version + "-" + commit[:12]
    try:
        output.mkdir(mode=0o700)
        for folder in ("src", "src/pve_deepaudit", "src/pve_deepaudit/data"):
            (output / folder).mkdir(mode=0o700)
        entries = []
        total = 0
        contents = {rel: read_regular_bounded(path, MAX_FILE)
                    for rel, path in sorted(src_files.items())}
        contents["entrypoint.py"] = LAUNCHER.encode("ascii")
        for rel, data in sorted(contents.items()):
            total += len(data)
            if total > MAX_TOTAL:
                raise ReleaseDenied("Release total size budget exceeded")
            _write_new(output / rel, data)
            entries.append({"path": rel, "size": len(data),
                            "sha256": hashlib.sha256(data).hexdigest()})
        manifest = {"schema": RELEASE_SCHEMA, "release_id": release_id,
                    "version": version, "commit": commit,
                    "runtime_dependencies": [], "interfaces": interfaces,
                    "files": entries}
        serialized = (json.dumps(manifest, sort_keys=True, separators=(",", ":"),
                                 ensure_ascii=True) + "\n").encode("ascii")
        _write_new(output / "manifest.json", serialized)
        _write_new(output / "manifest.sig", _sign(serialized, signing_key))
        return release_id
    except BaseException:
        if output.is_dir() and not output.is_symlink():
            shutil.rmtree(output)
        raise


def _pairs(pairs: list[tuple[str, object]]) -> dict:
    output = {}
    for name, value in pairs:
        if name in output:
            raise ReleaseDenied("Duplicate manifest key")
        output[name] = value
    return output


def _manifest(raw: bytes) -> dict:
    try:
        manifest = json.loads(raw.decode("ascii"), object_pairs_hook=_pairs,
                              parse_constant=lambda _: (_ for _ in ()).throw(
                                  ReleaseDenied("Nonfinite manifest number")))
    except (ValueError, UnicodeError, TypeError, RecursionError):
        raise ReleaseDenied("Invalid release manifest JSON") from None
    required = {"schema", "release_id", "version", "commit",
                "runtime_dependencies", "interfaces", "files"}
    if type(manifest) is not dict or set(manifest) != required:
        raise ReleaseDenied("Unexpected release manifest schema")
    version, commit = manifest["version"], manifest["commit"]
    if (manifest["schema"] != RELEASE_SCHEMA or
            type(version) is not str or not SEMVER.fullmatch(version) or
            type(commit) is not str or not SHA40.fullmatch(commit) or
            manifest["release_id"] != "v" + version + "-" + commit[:12] or
            manifest["runtime_dependencies"] != []):
        raise ReleaseDenied("Untrusted release identity")
    interfaces = manifest["interfaces"]
    if (type(interfaces) is not dict or
            set(interfaces) != {"privileged_broker", "ssh_gateway"} or
            any(type(v) is not str or
                not re.fullmatch(r"pve-deepaudit-[a-z-]+-v[1-9][0-9]*", v)
                for v in interfaces.values())):
        raise ReleaseDenied("Release declared policy interfaces are invalid")
    entries = manifest["files"]
    if type(entries) is not list or not 3 <= len(entries) <= MAX_FILES + 1:
        raise ReleaseDenied("Unexpected release file count")
    prev = ""
    for item in entries:
        if (type(item) is not dict or set(item) != {"path", "size", "sha256"} or
                type(item["path"]) is not str or
                not (item["path"] == "entrypoint.py" or _valid_source(item["path"])) or
                item["path"] <= prev or type(item["size"]) is not int or
                not 0 <= item["size"] <= MAX_FILE or
                type(item["sha256"]) is not str or
                not re.fullmatch("[a-f0-9]{64}", item["sha256"])):
            raise ReleaseDenied("Invalid manifest file listing")
        prev = item["path"]
    return manifest


def verify_bundle(bundle: Path, trusted_signers: Path, *,
                  require_root_owned: bool = False) -> dict:
    """Fail closed on unsigned, changed, extra, linked or untrusted files."""
    bundle = Path(bundle)
    found = _files(bundle, bundle=True)
    if not {"entrypoint.py", "manifest.json", "manifest.sig"} <= set(found):
        raise ReleaseDenied("Incomplete signed release")
    raw = read_regular_bounded(found["manifest.json"], 262_144)
    manifest = _manifest(raw)
    entries = manifest["files"]
    if (set(found) != {x["path"] for x in entries} |
            {"manifest.json", "manifest.sig"}):
        raise ReleaseDenied("Release inventory differs from signed manifest")
    if sum(x["size"] for x in entries) > MAX_TOTAL:
        raise ReleaseDenied("Release exceeds total size budget")
    for entry in entries:
        payload = read_regular_bounded(found[entry["path"]], MAX_FILE)
        if (len(payload) != entry["size"] or
                hashlib.sha256(payload).hexdigest() != entry["sha256"]):
            raise ReleaseDenied("Signed file content mismatch")
    if read_regular_bounded(found["entrypoint.py"], MAX_FILE) != LAUNCHER.encode("ascii"):
        raise ReleaseDenied("Unreviewed root entrypoint")
    _version(read_regular_bounded(found["src/pve_deepaudit/__init__.py"], MAX_FILE),
             manifest["version"])
    if _interfaces(found) != manifest["interfaces"]:
        raise ReleaseDenied("Signed policy schemas differ from source")
    _verify_sig(raw, found["manifest.sig"], trusted_signers)
    if require_root_owned:
        _root_tree(bundle)
        _root_files(found)
    return {"schema": RELEASE_SCHEMA, "release_id": manifest["release_id"],
            "version": manifest["version"], "commit": manifest["commit"],
            "interfaces": manifest["interfaces"],
            "files_checked": len(entries), "signature_valid": True,
            "manifest_sha256": hashlib.sha256(raw).hexdigest(),
            "root_owned_checked": require_root_owned}



DEEP_PROFILE = "personal-local-v3"


def review_deep_profile(bundle: Path, trusted_signers: Path, *, expected_commit: str,
                        expected_manifest_sha256: str) -> dict:
    """Bind reviewed source and policy to an exact signed release, not admission."""
    from dataclasses import asdict
    from . import mvp02_execution as ex, mvp02_scheduler as scheduler, mvp02_collector as collector
    if (type(expected_commit) is not str or not SHA40.fullmatch(expected_commit) or
            type(expected_manifest_sha256) is not str or not re.fullmatch(r"[0-9a-f]{64}", expected_manifest_sha256)):
        raise ReleaseDenied("Exact candidate identifiers required")
    verified = verify_bundle(bundle, trusted_signers)
    if verified["commit"] != expected_commit or verified["manifest_sha256"] != expected_manifest_sha256:
        raise ReleaseDenied("Candidate identity differs")
    raw_manifest = read_regular_bounded(Path(bundle) / "manifest.json", 262_144)
    if hashlib.sha256(raw_manifest).hexdigest() != expected_manifest_sha256:
        raise ReleaseDenied("Candidate manifest changed")
    manifest = _manifest(raw_manifest)
    signed = {row["path"]: row for row in manifest["files"] if row["path"] != "entrypoint.py"}
    local = _files(Path(__file__).resolve().parents[2], bundle=False, skip_cache=True)
    if set(signed) != set(local):
        raise ReleaseDenied("Candidate is not the reviewed source inventory")
    for name, path in local.items():
        payload = read_regular_bounded(path, MAX_FILE)
        if signed[name] != {"path":name, "size":len(payload), "sha256":hashlib.sha256(payload).hexdigest()}:
            raise ReleaseDenied("Candidate differs from reviewed source")
    review = {"schema":"pve-deepaudit-deep-profile-review-v1", "profile":DEEP_PROFILE,
              "release_id":verified["release_id"], "commit":expected_commit,
              "manifest_sha256":expected_manifest_sha256, "registry_sha256":collector._source_sha(),
              "requested_options":{"usb_smart":True,"mounted_backup_metadata":True,"safe_export":False},
              "budget":{"session_seconds":scheduler.SESSION_SECONDS,"collection_seconds":scheduler.COLLECTION_SECONDS,
                        "finalization_seconds":scheduler.FINALIZATION_SECONDS,"policy":asdict(ex.Policy()),"cgroup":dict(ex.LIMITS)},
              "signature_valid":True, "review_only":True, "installation_authorized":False,
              "execution_authorized":False, "actual_options_verified":False, "actual_pve":False}
    # Offline observation only, not a TOCTOU-safe operational admission.
    if verify_bundle(bundle, trusted_signers) != verified:
        raise ReleaseDenied("Candidate changed during review")
    return {**review, "review_sha256":hashlib.sha256((json.dumps(review,sort_keys=True,separators=(",",":"))+"\n").encode("ascii")).hexdigest()}

def _root_files(files: dict[str, Path]) -> None:
    for file in files.values():
        meta = file.lstat()
        if meta.st_uid != 0 or meta.st_gid != 0 or stat.S_IMODE(meta.st_mode) & 0o022:
            raise ReleaseDenied("Release contains writable or non-root-owned files")


def _require_root() -> None:
    if (os.geteuid() != 0 or os.getegid() != 0 or
            os.environ.get("SSH_ORIGINAL_COMMAND") is not None):
        raise ReleaseDenied("Release management requires local root operator context")


def _root_tree(path: Path) -> None:
    """Reject symlinked/writable ancestors and non-root release path content."""
    path = Path(path)
    if not path.is_absolute():
        raise ReleaseDenied("Only absolute operator-owned paths are permitted")
    for part in (path, *path.parents):
        meta = part.lstat()
        if (not stat.S_ISDIR(meta.st_mode) or meta.st_uid != 0 or meta.st_gid != 0 or
                stat.S_IMODE(meta.st_mode) & 0o022):
            raise ReleaseDenied("Release directory parent is not root-protected")
    for current, dirs, files in os.walk(path, followlinks=False):
        for name in dirs + files:
            child = Path(current) / name
            info = child.lstat()
            if info.st_uid != 0 or info.st_gid != 0 or stat.S_IMODE(info.st_mode) & 0o022:
                raise ReleaseDenied("Release file/directory writable by non-root")


def _host_trust_anchor(path: Path) -> None:
    if Path(path) != TRUST:
        raise ReleaseDenied("Host trust anchor path is pinned")
    _root_tree(TRUST.parent)
    meta = TRUST.lstat()
    if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0 or meta.st_gid != 0 or
            stat.S_IMODE(meta.st_mode) & 0o022):
        raise ReleaseDenied("Host trust anchor is not root-protected")


def stage_release(bundle: Path, trusted_signers: Path = TRUST, *,
                  base: Path = BASE) -> dict:
    """Operator-only, signed staging; never select/restart the running release."""
    _require_root()
    base = Path(base)
    _root_tree(base / "releases")
    if base == BASE:
        _host_trust_anchor(trusted_signers)
    verified = verify_bundle(bundle, trusted_signers)
    dest = base / "releases" / verified["release_id"]
    return _stage_bundle(bundle, trusted_signers, dest, verified)


@contextmanager
def _stage_lock(parent: Path):
    fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise ReleaseDenied("Another installation stage is in progress") from None
        yield
    finally:
        os.close(fd)


def _sync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _stage_bundle(bundle: Path, trusted_signers: Path, dest: Path, verified: dict) -> dict:
    """Copy into a private sibling, reverify exact identity, then publish."""
    with _stage_lock(dest.parent):
        if dest.exists() or dest.is_symlink():
            raise ReleaseDenied("Release already staged; overwrite denied")
        staging = Path(tempfile.mkdtemp(prefix=".stage-", dir=dest.parent))
        try:
            all_files = _files(Path(bundle), bundle=True)
            for folder in ("src", "src/pve_deepaudit", "src/pve_deepaudit/data"):
                (staging / folder).mkdir(mode=0o700)
            for rel, source in sorted(all_files.items()):
                _write_new(staging / rel, read_regular_bounded(source, MAX_FILE))
            # Independently re-verify after copy; never trust the source path
            # between preflight and staging.
            copied = verify_bundle(staging, trusted_signers)
            if copied != verified:
                raise ReleaseDenied("Signed source changed during staging")
            for current, directories, files in os.walk(staging, topdown=False):
                for name in files:
                    (Path(current) / name).chmod(0o444)
                for name in directories:
                    (Path(current) / name).chmod(0o555)
            staging.chmod(0o555)
            for current, _, _ in os.walk(staging, topdown=False):
                _sync_directory(Path(current))
            _root_tree(staging)
            # Atomic rename; target must never overwrite an existing release.
            if dest.exists() or dest.is_symlink():
                raise ReleaseDenied("Concurrent release destination collision")
            staging.rename(dest)
            _sync_directory(dest.parent)
            return {"release_id": verified["release_id"], "staged": True,
                    "active_changed": False, "service_restarted": False}
        finally:
            if staging.exists():
                # chmod private stage before cleanup if a previous step failed.
                for current, directories, files in os.walk(staging, topdown=False):
                    for name in files:
                        (Path(current) / name).chmod(0o600)
                    for name in directories:
                        (Path(current) / name).chmod(0o700)
                staging.chmod(0o700)
                shutil.rmtree(staging)


def _pointer_root_owned(pointer: Path) -> bool:
    meta = pointer.lstat()
    return meta.st_uid == 0 and meta.st_gid == 0


def _current(base: Path) -> str | None:
    pointer = base / "active"
    if not pointer.is_symlink():
        if pointer.exists():
            raise ReleaseDenied("Active release pointer must be a symlink")
        return None
    if not _pointer_root_owned(pointer):
        raise ReleaseDenied("Active release pointer ownership not trusted")
    text = os.readlink(pointer)
    if not text.startswith("releases/") or not RELEASE_ID.fullmatch(text[9:]):
        raise ReleaseDenied("Active pointer escapes pinned releases")
    return text[9:]


def _version_tuple(release_id: str) -> tuple[int, int, int]:
    if not RELEASE_ID.fullmatch(release_id):
        raise ReleaseDenied("Release ID is not safe")
    return tuple(int(x) for x in release_id[1:].split("-")[0].split("."))


def plan_switch(target: str, action: str, trusted_signers: Path = TRUST, *,
                base: Path = BASE) -> dict:
    """Read-only plan; reverify selected and active releases, no host mutations."""
    if action not in {"activate", "rollback"} or not isinstance(target, str):
        raise ReleaseDenied("Unsupported release transition")
    _version_tuple(target)
    base = Path(base)
    _root_tree(base / "releases")
    if base == BASE:
        _host_trust_anchor(trusted_signers)
    selected = verify_bundle(base / "releases" / target, trusted_signers,
                             require_root_owned=True)
    if selected["release_id"] != target:
        raise ReleaseDenied("Release ID/directory mismatch")
    old = _current(base)
    if old is not None:
        verified_old = verify_bundle(base / "releases" / old, trusted_signers,
                                     require_root_owned=True)
        if verified_old["release_id"] != old:
            raise ReleaseDenied("Active release mismatch")
    if old is not None and selected["interfaces"] != verified_old["interfaces"]:
        raise ReleaseDenied("Policy schema transition requires a separate operator migration")
    if action == "rollback":
        if old is None or _version_tuple(target) >= _version_tuple(old):
            raise ReleaseDenied("Rollback must target a strictly older signed release")
    elif old is not None and _version_tuple(target) <= _version_tuple(old):
        raise ReleaseDenied("Activation must target a newer signed release")
    return {"action": action, "from": old or "none", "to": target,
            "interfaces": selected["interfaces"],
            "ready": True, "service_stop_required": True,
            "service_restart_required": True, "automatic_host_change": False}


def _service_inactive() -> bool:
    """Fail closed unless the operator already stopped the configured unit."""
    try:
        status = subprocess.run(
            ["/usr/bin/systemctl", "show", SERVICE, "--no-pager",
             "--property=LoadState", "--property=ActiveState"],
            capture_output=True, text=True, check=False, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return False
    if status.returncode != 0:
        return False
    fields = dict(line.split("=", 1) for line in status.stdout.splitlines()
                  if line.count("=") == 1)
    return fields == {"LoadState": "loaded", "ActiveState": "inactive"}


def _trusted_lock(meta: os.stat_result) -> bool:
    return (stat.S_ISREG(meta.st_mode) and meta.st_uid == 0 and
            meta.st_gid == 0 and stat.S_IMODE(meta.st_mode) == 0o600)


@contextmanager
def _operator_lock(base: Path):
    """Nonblocking exclusive lock prevents competing root operator switches."""
    _root_tree(base / "releases")
    lock = base / ".release-switch.lock"
    if lock.is_symlink():
        raise ReleaseDenied("Untrusted operator lock path")
    flags = (os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) |
             getattr(os, "O_CLOEXEC", 0))
    try:
        fd = os.open(lock, flags, 0o600)
    except OSError:
        raise ReleaseDenied("Operator release lock inaccessible") from None
    try:
        if not _trusted_lock(os.fstat(fd)):
            raise ReleaseDenied("Operator lock is not root-owned/private")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise ReleaseDenied("Another release switch is in progress") from None
        yield
    finally:
        os.close(fd)


def switch_release(target: str, *, expected_current: str, confirmation: str,
                   action: str, trusted_signers: Path = TRUST,
                   base: Path = BASE,
                   service_stopped: Callable[[], bool] | None = None) -> dict:
    """Local root operator only; never starts/reloads a service or PVE daemon."""
    _require_root()
    if (type(expected_current) is not str or type(confirmation) is not str or
            confirmation != "SWITCH:" + target):
        raise ReleaseDenied("Explicit operator release confirmation required")
    base = Path(base)
    with _operator_lock(base):
        plan = plan_switch(target, action, trusted_signers, base=base)
        if plan["from"] != expected_current:
            raise ReleaseDenied("Active release changed since operator review")
        checker = service_stopped or native_services_inactive
        if checker() is not True:
            raise ReleaseDenied("Root broker service must be stopped before switch")
        # Repeat the link check while the nonblocking root lock is held.
        if (_current(base) or "none") != expected_current:
            raise ReleaseDenied("Active release changed during transition")
        pointer = base / "active"
        temporary = base / (".active-switch-" + target)
        if temporary.exists() or temporary.is_symlink():
            raise ReleaseDenied("Untrusted temporary release pointer exists")
        try:
            os.symlink("releases/" + target, temporary)
            os.replace(temporary, pointer)
            _sync_directory(base)
        finally:
            if temporary.is_symlink():
                temporary.unlink()
        return {"previous": plan["from"], "active": target, "action": action,
                "service_restart_required": True, "service_restarted": False,
                "operator_initiated": True}


@contextmanager
def native_release_session(expected_commit: str, *, base: Path = BASE,
                           trusted_signers: Path = TRUST):
    """Hold the same exclusive lock as release-switch throughout a scan."""
    _require_root()
    if type(expected_commit) is not str or not SHA40.fullmatch(expected_commit):
        raise ReleaseDenied("Exact approved Native commit required")
    with _operator_lock(base):
        if base == BASE:
            _host_trust_anchor(trusted_signers)
        current = _current(base)
        if current is None:
            raise ReleaseDenied("No active Native release")
        verified = verify_bundle(base / "releases" / current, trusted_signers,
                                 require_root_owned=True)
        if verified["commit"] != expected_commit or verified["release_id"] != current:
            raise ReleaseDenied("Active Native release differs from approved commit")
        yield verified


def native_initial_stage(bundle: Path, expected_commit: str, confirmation: str) -> dict:
    """Create only a new fixed release layout after explicit local approval.

    Trust anchor is separately provisioned. Never start services, change SSH,
    create accounts, delete partial state or activate code.
    """
    _require_root()
    _host_trust_anchor(TRUST)
    checked = verify_bundle(bundle, TRUST)
    if checked["commit"] != expected_commit or confirmation != "STAGE-NATIVE:" + expected_commit:
        raise ReleaseDenied("Exact initial-stage approval required")
    _protected_parent(BASE.parent)
    with _stage_lock(BASE.parent):
        if BASE.exists() or BASE.is_symlink():
            raise ReleaseDenied("Existing or partial Native layout; operator review required")
        staging = Path(tempfile.mkdtemp(prefix=".native-initial-", dir=BASE.parent))
        try:
            (staging / "releases").mkdir(mode=0o755)
            result = stage_release(bundle, TRUST, base=staging)
            if result["release_id"] != checked["release_id"]:
                raise ReleaseDenied("Initial signed release changed")
            staging.chmod(0o755)
            _sync_directory(staging / "releases")
            _sync_directory(staging)
            if BASE.exists() or BASE.is_symlink():
                raise ReleaseDenied("Concurrent Native layout collision")
            staging.rename(BASE)
            _sync_directory(BASE.parent)
            return result
        finally:
            if staging.exists():
                shutil.rmtree(staging)


def native_services_inactive() -> bool:
    """Read-only status of both project units; absent or inactive only."""
    for name in (SERVICE, "pve-deepaudit-native.service", "pve-deepaudit-native.socket"):
        try:
            status = subprocess.run(
                ["/usr/bin/systemctl", "show", name, "--no-pager",
                 "--property=LoadState", "--property=ActiveState"],
                capture_output=True, text=True, check=False, timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            return False
        fields = dict(line.split("=", 1) for line in status.stdout.splitlines()
                      if line.count("=") == 1)
        if (status.returncode != 0 or fields.get("LoadState") not in {"loaded", "not-found"}
                or fields.get("ActiveState") != "inactive"):
            return False
    try:
        instances = subprocess.run(["/usr/bin/systemctl", "list-units", "--all", "--plain",
            "--no-legend", "--no-pager", "pve-deepaudit-native-session@*.service"],
            capture_output=True, text=True, check=False, timeout=5)
        if instances.returncode != 0 or any(len(line.split()) < 3 or line.split()[2] != "inactive"
                for line in instances.stdout.splitlines() if line.strip()):
            return False
    except (OSError, subprocess.TimeoutExpired):
        return False
    return True


def native_switch(target: str, *, expected_current: str, confirmation: str,
                  action: str) -> dict:
    """Operator activation/update/rollback, no service start or automatic update."""
    return switch_release(target, expected_current=expected_current,
                          confirmation=confirmation, action=action,
                          trusted_signers=TRUST, base=BASE,
                          service_stopped=native_services_inactive)


def native_deactivate(expected_current: str, confirmation: str) -> dict:
    """First-install recovery: remove only the exact active pointer, keep files."""
    _require_root()
    if not RELEASE_ID.fullmatch(expected_current) or confirmation != "DEACTIVATE:" + expected_current:
        raise ReleaseDenied("Exact Native deactivation approval required")
    with _operator_lock(BASE):
        _host_trust_anchor(TRUST)
        if _current(BASE) != expected_current or not native_services_inactive():
            raise ReleaseDenied("Active release changed or project service running")
        verified = verify_bundle(BASE / "releases" / expected_current, TRUST, require_root_owned=True)
        if verified["release_id"] != expected_current:
            raise ReleaseDenied("Active release identity mismatch")
        (BASE / "active").unlink()
        _sync_directory(BASE)
    return {"active": "none", "release_retained": True, "service_restarted": False}


def native_audit_root() -> Path:
    """Use only a preprovisioned root-owned, owner-private audit destination."""
    path = NATIVE_AUDIT_ROOT
    for directory in (path, *path.parents):
        info = directory.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_gid != 0 or
                stat.S_IMODE(info.st_mode) & 0o022):
            raise ReleaseDenied("Untrusted Native audit destination")
    if stat.S_IMODE(path.lstat().st_mode) != 0o700:
        raise ReleaseDenied("Native audit directory must be private")
    return path


NATIVE_AUDIT_ROOT = Path("/var/lib/pve-deepaudit/audits")
NATIVE_SESSION_POLICY = Path("/etc/pve-deepaudit/native-session.json")
NATIVE_SESSION_LEDGER = Path("/var/lib/pve-deepaudit/native-sessions")
CONTROL = Path("/opt/pve-deepaudit-control")
CONTROL_TRUST = Path("/etc/pve-deepaudit/control-allowed-signers")
CONTROL_APPROVAL = Path("/etc/pve-deepaudit/control-approved-commit")


def _protected_parent(path: Path) -> None:
    if not path.is_absolute():
        raise ReleaseDenied("Absolute protected parent required")
    for directory in (path, *path.parents):
        meta = directory.lstat()
        if (not stat.S_ISDIR(meta.st_mode) or meta.st_uid != 0 or
                meta.st_gid != 0 or stat.S_IMODE(meta.st_mode) & 0o022):
            raise ReleaseDenied("Untrusted control parent")


def _control_anchor() -> tuple[Path, str]:
    for path in (CONTROL_TRUST, CONTROL_APPROVAL):
        _protected_parent(path.parent)
        meta = path.lstat()
        if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0 or
                meta.st_gid != 0 or meta.st_nlink != 1 or stat.S_IMODE(meta.st_mode) & 0o022):
            raise ReleaseDenied("Untrusted control trust anchor")
    approved = read_regular_bounded(CONTROL_APPROVAL, 41, min_bytes=40,
                                    require_single_link=True).decode("ascii").rstrip("\n")
    if not SHA40.fullmatch(approved):
        raise ReleaseDenied("Exact control approval missing")
    return CONTROL_TRUST, approved


def native_control_stage(bundle: Path, expected_commit: str, confirmation: str) -> dict:
    """First installation of independently approved local control; no execution.

    The caller itself must be the operator's independently reviewed bootstrap,
    never the unverified candidate. Existing control is not overwritten.
    """
    _require_root()
    trusted_signers, approved = _control_anchor()
    if (expected_commit != approved or confirmation != "STAGE-CONTROL:" + approved):
        raise ReleaseDenied("Exact independent control approval required")
    _protected_parent(CONTROL.parent)
    if not native_services_inactive():
        raise ReleaseDenied("DeepAudit services must be inactive")
    verified = verify_bundle(bundle, trusted_signers)
    if verified["commit"] != approved:
        raise ReleaseDenied("Control bundle differs from approval")
    return _stage_bundle(bundle, trusted_signers, CONTROL, verified)


def _verify_control_origin() -> None:
    """Require operator-preinstalled trusted control, never active candidate."""
    _root_tree(CONTROL)
    expected = CONTROL / "src/pve_deepaudit/release_management.py"
    if Path(__file__).resolve() != expected or not expected.is_file():
        raise ReleaseDenied("Native executor requires separately trusted local control")
    trusted_signers, approved = _control_anchor()
    verified = verify_bundle(CONTROL, trusted_signers, require_root_owned=True)
    if verified["commit"] != approved:
        raise ReleaseDenied("Installed control differs from independent approval")


def _run_native_child(argv, timeout, cancelled):
    """Only the trusted executor supplies argv. No remote process selector.

    Cancel only the direct child we created. The enclosing approved systemd
    service owns the entire cgroup and terminates detached descendants when
    this session exits. Never signal a caller-supplied PID or host service.
    """
    options = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL,
               "stderr": subprocess.DEVNULL, "shell": False,
               "env": {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C",
                       "LANG": "C", "SYSTEMD_PAGER": "cat", "PAGER": "cat"}}
    if cancelled is None:
        return subprocess.run(argv, timeout=timeout, check=False, **options).returncode
    if cancelled():
        raise ReleaseDenied("Native transport closed before scan")
    deadline = time.monotonic() + timeout
    child = subprocess.Popen(argv, **options)
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or cancelled():
                raise ReleaseDenied("Native transport closed or collection deadline reached")
            try:
                code = child.wait(timeout=min(remaining, 0.25))
            except subprocess.TimeoutExpired:
                continue
            if cancelled():
                raise ReleaseDenied("Native transport closed during scan")
            return code
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=5)


def native_exec(expected_commit: str, *, guest_intake: bool = False, guest_tls: bool = False,
                family: str | None = None, timeout: float = 600, cancelled=None,
                admin_approval_sha256: str | None = None) -> dict:
    """Verify exact installed release before executing fixed scan as child.

    Intended only for the separately reviewed control entrypoint under the
    operator-configured systemd unit. OS-level cgroup termination and actual
    command/device compatibility require independent acceptance.
    """
    _require_root()
    _verify_control_origin()
    from .autonomous_runtime import ACTIONS
    if ((family is not None and (family not in ACTIONS or guest_intake or (guest_tls and family != "guests"))) or
            type(timeout) not in (int, float) or not 0 < timeout <= 600):
        raise ReleaseDenied("Invalid Native collection scope or budget")
    if type(guest_intake) is not bool or type(guest_tls) is not bool or (guest_intake and guest_tls):
        raise ReleaseDenied("Choose one operator-approved guest mode")
    if admin_approval_sha256 is not None and (family is not None or guest_intake or
            type(admin_approval_sha256) is not str or not re.fullmatch(r"[0-9a-f]{64}",admin_approval_sha256)):
        raise ReleaseDenied("Exact full Native administrative approval required")
    with native_release_session(expected_commit, base=BASE, trusted_signers=TRUST) as verified:
        root = native_audit_root()
        run_id = "native-" + secrets.token_hex(16)
        run = root / run_id
        if run.exists() or run.is_symlink():
            raise ReleaseDenied("Native run identity collision")
        path = BASE / "releases" / verified["release_id"] / "entrypoint.py"
        argv = ["/usr/bin/python3", "-I", "-B", str(path), "scan",
                "--output", str(root), "--technical-report", "--native-run-id", run_id]
        if family is not None:
            argv = ["/usr/bin/python3", "-I", "-B", str(path), "native-family-scan",
                    "--family", family, "--output", str(root), "--native-run-id", run_id]
        if family in (None, "pbs"):
            from .autonomous_runtime import NATIVE_PBS_ROOT
            from .policy_generation import resolve_roots
            _,pbs_root=resolve_roots(None,NATIVE_PBS_ROOT)
            if pbs_root is not None and os.path.lexists(pbs_root / "profile.json"):
                argv.append("--native-pbs")
        if guest_tls:
            argv.append("--guest-tls")
        if guest_intake is True:
            argv.extend(["--guest-intake", "/var/lib/pve-deepaudit/intake/intake.json"])
        if admin_approval_sha256 is not None:
            from .admin_readonly_runtime import read_admin_inventory
            inventory,_=read_admin_inventory()
            claimed_admin = _claim_admin_update_approval(expected_commit,verified,inventory,
                admin_approval_sha256,now=int(time.time()),run_id=run_id)
            argv.extend(["--native-admin-approval",admin_approval_sha256])
        try:
            returncode = _run_native_child(argv, timeout, cancelled)
        except (OSError, subprocess.TimeoutExpired):
            raise ReleaseDenied("Native scan failed or timed out; inspect private local state") from None
        if returncode != 0:
            raise ReleaseDenied("Native scan failed; inspect private local state")
        # No "latest" lookup or trust in a child-reported path. Verify only
        # this exclusive run identity while still holding the release lock.
        from .verify import verify_run
        try:
            _root_tree(run)
            if stat.S_IMODE(run.lstat().st_mode) != 0o700:
                raise ValueError("Private run required")
            payload = read_regular_bounded(run / "report.json", 8_000_000,
                                           require_private=True, require_single_link=True)
            if not verify_run(run, require_native=family is None, expected_report=payload,
                              require_family=family, require_guest_tls=guest_tls and family == "guests")["ok"]:
                raise ValueError("Unverified Native report")
            if admin_approval_sha256 is not None:
                system=json.loads(read_regular_bounded(run/"technical/system.json",20_000_000,
                    require_private=True,require_single_link=True))
                receipt=system.get("admin_observation")
                if (type(receipt) is not dict or receipt.get("run_id")!=run_id or
                        receipt.get("commit")!=expected_commit or
                        receipt.get("approval_sha256")!=admin_approval_sha256):
                    raise ValueError("Required administrative receipt missing or differs")
                if (receipt.get("inventory_stable") is not True or
                        receipt.get("execution_uncertain") is not False or
                        receipt.get("collection_stopped") is not False or
                        receipt.get("schema")!="pve-deepaudit-admin-observation-receipt-v3" or
                        type(claimed_admin) is not dict or receipt.get("capacity")!=claimed_admin.get("capacity") or
                        receipt.get("inventory_calls")!=4 or
                        receipt.get("completion")!="COMPLETED_BOUNDED_ROUTES"):
                    # A verified partial/stopped report remains reviewable, but
                    # cannot settle the consumed update audit as a success.
                    # Historical v1 receipts remain verifiable, not reusable.
                    raise ValueError("Administrative collection incomplete or uncertain")
        except (OSError, ValueError, TypeError):
            raise ReleaseDenied("Native scan result verification failed") from None
        return {"status": "SCAN_EXITED_ZERO", "commit": expected_commit,
                "run_id": run_id, "report_sha256": hashlib.sha256(payload).hexdigest(),
                "complete_host_audit_proven": False, "automatic_deployment_enabled": False}


def _personal_result(verified, code, *, outcome=None, verification=None, counts=None):
    """Minimized result; never return paths, raw text, identifiers or credentials."""
    return {"schema": "pve-deepaudit-native-personal-result-v1",
            "commit": verified["commit"], "release_id": verified["release_id"],
            "manifest_sha256": verified["manifest_sha256"], "profile": "personal-local-v2",
            "exit_code": code, "audit_status": (outcome or {}).get("audit_status", {
                2: "PRECONDITION_BLOCKED", 3: "REQUIRED_COLLECTION_FAILED",
                4: "INTEGRITY_UNVERIFIED", 130: "INTERRUPTED"}[code] if code not in (0, 1) else "UNVERIFIED"),
            "coverage_reasons": (outcome or {}).get("coverage_reasons", []),
            "verification": verification, "counts": counts,
            "options": {"usb_smart": False, "mounted_backup_metadata": False, "safe_export": False},
            "full_inventory_verified": False, "automatic_deployment_enabled": False}


def _personal_child_path(value, base):
    if type(value) is not str:
        raise ReleaseDenied("Personal result path missing")
    path = Path(value)
    if not path.is_absolute() or path.parent != base or path.name in {"", ".", ".."}:
        raise ReleaseDenied("Personal result outside exact private output")
    return path


def _personal_verified_result(verified, code, payload, raw_base, report_base):
    """Replay only the sealed results of this invocation; no new collection."""
    from collections import Counter
    from . import local_audit as local
    doc = json.loads(payload, object_pairs_hook=_pairs,
                     parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    required = {"host_run", "guest_run", "state", "audit_status", "exit_code",
                "coverage_reasons", "profile", "private_report", "safe_bundle",
                "safe_export_state", "full_inventory_verified", "default_profile_promoted",
                "step10_acceptance"}
    if (type(doc) is not dict or set(doc) != required or type(doc["exit_code"]) is not int
            or doc["exit_code"] != code or doc["profile"] != "personal-local-v2"
            or doc["full_inventory_verified"] is not False or doc["safe_bundle"] is not None
            or doc["safe_export_state"] != "NOT_REQUESTED"
            or doc["default_profile_promoted"] is not True
            or doc["step10_acceptance"] != "EXTERNAL_REGISTER"):
        raise ReleaseDenied("Personal result contract mismatch")
    host = _personal_child_path(doc["host_run"], raw_base)
    report = _personal_child_path(doc["private_report"], report_base)
    guest = None if doc["guest_run"] is None else _personal_child_path(doc["guest_run"], raw_base)
    hv = local.verify_local(host)
    def sealed(verdict):
        return (verdict.get("integrity_verified") is True
                and verdict.get("source_matches_current") is True
                and verdict.get("execution_mode") == "LOCAL_HOST"
                and verdict.get("session_cleanup") != "PENDING_ACTIVE_CONTEXT")
    if not sealed(hv) or hv["schema"] != local.SCHEMA_V2:
        raise ReleaseDenied("Personal host Raw unverified")
    gv = None
    if guest is None:
        replay = local.verify_local_report(report, host, personal_status=True, coverage_summary=True)
        if replay.get("projection_verified") is not True or replay.get("raw_integrity_verified") is not True:
            raise ReleaseDenied("Personal host report unverified")
    else:
        if guest == host:
            raise ReleaseDenied("Personal guest aliases host")
        gv = local.verify_local(guest)
        if not sealed(gv) or gv["schema"] != local.SCHEMA_GUEST:
            raise ReleaseDenied("Personal guest Raw unverified")
        replay = local.verify_local_combined_report(report, host, guest, personal_status=True, coverage_summary=True)
        if replay.get("integrity_verified") is not True or replay.get("origin_cross_run_verified") is not True:
            raise ReleaseDenied("Personal linked report unverified")
    outcome = replay["personal_outcome"]
    if (outcome != {key: doc[key] for key in ("audit_status", "exit_code", "coverage_reasons")}
            or outcome["exit_code"] != code
            or outcome["audit_status"] != ("BOUNDED_SUCCESS" if code == 0 else "PARTIAL")
            or (guest is None and code == 0)):
        raise ReleaseDenied("Personal coverage verdict differs from verified report")
    # Existing verifiers validate the owner-private directories and files,
    # page inventory, projection and (when present) cross-run origin.
    counts = {"host_operations": dict(Counter(state for _, state in hv["outcomes"])),
              "guest_operations": None if gv is None else dict(Counter(state for _, state in gv["outcomes"])),
              "guest_inventory_count": None if gv is None else len(gv["guest_plan"]["inventory"]),
              "guest_stage_present": gv is not None,
               "domain_coverage": replay["personal_coverage"]}
    return _personal_result(verified, code, outcome=outcome, counts=counts,
        verification={"host_raw": True, "guest_raw": None if gv is None else True,
                      "guest_origin": None if gv is None else True,
                      "private_report_replay": True, "private_permissions": True})


def native_personal_exec(expected_commit: str, confirmation: str) -> dict:
    """Local operator only; same release lock as switch, no Legacy scan or retry."""
    _require_root()
    if type(expected_commit) is not str or not SHA40.fullmatch(expected_commit) or confirmation != "PERSONAL:" + expected_commit:
        raise ReleaseDenied("Exact Personal Local launch confirmation required")
    from . import local_audit as local
    with native_release_session(expected_commit) as verified:
        _verify_control_origin()
        control = verify_bundle(CONTROL, CONTROL_TRUST, require_root_owned=True)
        if (control["commit"] != expected_commit
                or control["manifest_sha256"] != verified["manifest_sha256"]
                or not native_services_inactive()):
            raise ReleaseDenied("Personal Local requires matching signed inactive Control and Release")
        root = native_audit_root()
        name = "personal-" + secrets.token_hex(16)
        work = root / name
        raw, report = work / "raw", work / "report"
        # Reuse Local's exclusive owner-private creation primitives. Never
        # overwrite, delete, or reuse a prior audit, even after failure.
        try:
            parent = local._private_dir(root)
            try:
                fd = local._new_dir(parent, name)
                try:
                    for part in ("raw", "report"):
                        os.close(local._new_dir(fd, part))
                finally:
                    os.close(fd)
            finally:
                os.close(parent)
        except (OSError, ValueError):
            return _personal_result(verified, 3)
        entry = BASE / "releases" / verified["release_id"] / "entrypoint.py"
        argv = ["/usr/bin/python3", "-I", "-B", str(entry), "personal-audit",
                "--output", str(raw), "--report-output", str(report)]
        try:
            # The reviewed child emits one fixed, small JSON result; raw
            # command outputs are written by the existing bounded engine.
            proc = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, shell=False, check=False, timeout=PERSONAL_CHILD_TIMEOUT,
                env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C",
                     "LANG": "C", "SYSTEMD_PAGER": "cat", "PAGER": "cat"})
        except KeyboardInterrupt:
            return _personal_result(verified, 130)
        except (OSError, subprocess.SubprocessError):
            return _personal_result(verified, 3)
        code = proc.returncode
        if code not in (0, 1):
            return _personal_result(verified, code if code in (2, 3, 4, 130) else 3)
        if len(proc.stdout) > 8192:
            return _personal_result(verified, 4)
        # Replay reuses only sealed evidence and the existing cooperative
        # derived deadline. A blocked syscall is not preempted by this check.
        token = local._DERIVED_DEADLINE.set(min(local._DERIVED_DEADLINE.get(),
                                               time.monotonic() + PERSONAL_REPLAY_TIMEOUT))
        try:
            local._check_derived_deadline()
            result = _personal_verified_result(verified, code, proc.stdout, raw, report)
            local._check_derived_deadline()
            return result
        except KeyboardInterrupt:
            return _personal_result(verified, 130)
        except (OSError, ValueError, TypeError, KeyError, RuntimeError, RecursionError):
            return _personal_result(verified, 4)
        finally:
            local._DERIVED_DEADLINE.reset(token)


def _claim_admin_update_approval(expected_commit: str, verified: dict, inventory,
                                 approval_sha256: str, *, now: int, run_id: str) -> dict:
    """Consume one exact admin update/audit slot under native_release_session.

    Private control-only entry, not a public CLI or a privilege grant by itself.
    The caller must retain the active-release lock for the entire collection.
    Existing update reservation/consumption records and independent installed
    Control/Release trust are mandatory. No alternate trust paths or ledger.
    """
    from .admin_readonly_runtime import validate_admin_approval, verify_admin_review_signatures
    from .policy_generation import root_dir, root_json, canonical, digest
    _require_root()
    _verify_control_origin()
    if (type(approval_sha256) is not str or not re.fullmatch(r"[0-9a-f]{64}", approval_sha256) or
            type(run_id) is not str or not re.fullmatch(r"native-[0-9a-f]{32}",run_id)):
        raise ReleaseDenied("Exact administrative approval and run required")
    if verified.get("commit") != expected_commit:
        raise ReleaseDenied("Administrative release mismatch")
    control_anchor, control_commit = _control_anchor()
    control = verify_bundle(CONTROL, control_anchor, require_root_owned=True)
    _host_trust_anchor(TRUST)
    if control_commit != expected_commit or control.get("commit") != expected_commit:
        raise ReleaseDenied("Administrative Control differs from active Release")
    root = NATIVE_AUDIT_ROOT.parent
    directory = root / "admin-approvals" / approval_sha256
    root_dir(directory)
    doc = root_json(directory / "approval.json", 131072)
    if (type(doc) is not dict or digest(doc) != approval_sha256 or
            doc.get("production_execution_enabled") is not True):
        raise ReleaseDenied("Review-only or mismatched administrative approval")
    record = {
        "schema":"pve-deepaudit-native-update-attempt-v1",
        "old_commit":doc.get("old_commit"),"new_commit":expected_commit,
        "plan_sha256":doc.get("prior_plan_sha256"),
        "bundle_approval_sha256":doc.get("bundle_approval_sha256"),
    }
    checked = validate_admin_approval(doc, inventory, commit=expected_commit,
        control_manifest=control["manifest_sha256"],
        release_manifest=verified["manifest_sha256"],
        prior_plan_sha256=record["plan_sha256"],now=now)
    stem = "integration-update-" + expected_commit
    for suffix in (".reserved",".audit-consumed"):
        existing = root_json(root / (stem+suffix),8192)
        if canonical(existing)!=canonical(record):
            raise ReleaseDenied("Administrative approval differs from existing update attempt")
    if verify_admin_review_signatures(checked,directory,control_signers=control_anchor,
            release_signers=TRUST)!=approval_sha256:
        raise ReleaseDenied("Administrative signature digest differs")
    # Re-signing a different approval ID cannot reopen the same update slot.
    # Reuse the existing durable exclusive ledger writer, domain-separated by
    # exact commit rather than trusting a caller-chosen nonce.
    slot = _admin_slot(expected_commit)
    root_dir(NATIVE_SESSION_LEDGER)
    _claim_native_session(NATIVE_SESSION_LEDGER, slot, receipt=canonical(
        _admin_launch_record(checked,approval_sha256,run_id)))
    return checked


def _admin_slot(commit):
    if type(commit) is not str or not SHA40.fullmatch(commit):
        raise ReleaseDenied("Invalid administrative slot commit")
    return hashlib.sha256(("admin-update-once-v1:"+commit).encode("ascii")).hexdigest()[:32]


def _admin_launch_record(doc,approval_sha256,run_id):
    return {"schema":"pve-deepaudit-admin-launch-v1","commit":doc["commit"],
            "control_manifest":doc["control_manifest"],"release_manifest":doc["release_manifest"],
            "approval_sha256":approval_sha256,"run_id":run_id,"expires":doc["expires"]}


def _verify_admin_launch(approval_sha256,run_id,inventory):
    """Signed release child: verify the exact run-bound durable Control claim.

    No alternate paths, supplied keys, or new consumption. The parent must
    still hold the existing exclusive release lock. A different run cannot
    use this marker, and EvidenceStore creates each run directory exclusively.
    """
    from .policy_generation import root_dir,root_json,canonical,digest
    from .admin_readonly_runtime import validate_admin_approval,verify_admin_review_signatures
    _require_root()
    if (type(approval_sha256) is not str or not re.fullmatch(r"[0-9a-f]{64}",approval_sha256) or
            type(run_id) is not str or not re.fullmatch(r"native-[0-9a-f]{32}",run_id)):
        raise ReleaseDenied("Invalid administrative launch pin")
    current=_current(BASE)
    if current is None:
        raise ReleaseDenied("No active administrative release")
    release_path=BASE/"releases"/current
    if Path(__file__).resolve()!=release_path/"src/pve_deepaudit/release_management.py":
        raise ReleaseDenied("Administrative child is not exact installed release")
    _host_trust_anchor(TRUST)
    release=verify_bundle(release_path,TRUST,require_root_owned=True)
    control_anchor,approved=_control_anchor()
    control=verify_bundle(CONTROL,control_anchor,require_root_owned=True)
    commit=release["commit"]
    if control["commit"]!=commit or approved!=commit or release["release_id"]!=current:
        raise ReleaseDenied("Administrative active lineage differs")
    # A root-only marker is not sufficient without the existing release lock.
    lock=BASE/".release-switch.lock"
    fd=os.open(lock,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        if not _trusted_lock(os.fstat(fd)):
            raise ReleaseDenied("Untrusted administrative release lock")
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            pass
        else:
            raise ReleaseDenied("Administrative launch has no active release lock")
    finally:
        os.close(fd)
    directory=NATIVE_AUDIT_ROOT.parent/"admin-approvals"/approval_sha256
    root_dir(directory)
    doc=root_json(directory/"approval.json",131072)
    if digest(doc)!=approval_sha256 or doc.get("production_execution_enabled") is not True:
        raise ReleaseDenied("Administrative launch approval differs")
    root_dir(NATIVE_SESSION_LEDGER)
    marker=NATIVE_SESSION_LEDGER/(hashlib.sha256(_admin_slot(commit).encode("ascii")).hexdigest()+".used")
    if canonical(root_json(marker,4096))!=canonical(_admin_launch_record(doc,approval_sha256,run_id)):
        raise ReleaseDenied("Administrative launch marker differs from run")
    checked=validate_admin_approval(doc,inventory,commit=commit,
        control_manifest=control["manifest_sha256"],release_manifest=release["manifest_sha256"],
        prior_plan_sha256=doc["prior_plan_sha256"],now=int(time.time()))
    if verify_admin_review_signatures(checked,directory,control_signers=control_anchor,
            release_signers=TRUST)!=approval_sha256:
        raise ReleaseDenied("Administrative child signature differs")
    return checked


def native_executor_session(expected_commit: str, *, guest_tls: bool = False, cancelled=None):
    """Bind protocol to fixed trusted control, not caller paths or callbacks.

    Full scan and bounded targeted portable observations are distinct scopes.
    """
    _require_root()
    _verify_control_origin()
    from .native_protocol import NativeSession
    from .autonomous_runtime import ACTIONS
    registry = {}
    def collect(family):
        remaining = session.deadline - session.clock()
        if remaining <= 0:
            raise ReleaseDenied("Native session budget exhausted")
        result = native_exec(expected_commit, guest_tls=guest_tls and family in (None, "guests"),
                             family=family, timeout=min(remaining, 600 if family is None else 120),
                             cancelled=cancelled)
        digest = result["report_sha256"]
        if result["commit"] != expected_commit or not re.fullmatch(r"native-[0-9a-f]{32}", result["run_id"]):
            raise ReleaseDenied("Invalid verified executor result")
        registry[digest] = native_audit_root() / result["run_id"]
        return digest
    session = NativeSession(expected_commit, collect, registry.__getitem__, families=ACTIONS,
                            scoped_families=True)
    return session


def _load_native_session_policy():
    """Fixed, independently provisioned root-only one-session approval."""
    from .direct_evidence import _no_duplicate_keys
    _protected_parent(NATIVE_SESSION_POLICY.parent)
    meta = NATIVE_SESSION_POLICY.lstat()
    if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0 or meta.st_gid != 0 or
            meta.st_nlink != 1 or stat.S_IMODE(meta.st_mode) != 0o600):
        raise ReleaseDenied("Untrusted Native session approval")
    data = json.loads(read_regular_bounded(NATIVE_SESSION_POLICY, 4096,
        require_private=True, require_single_link=True), object_pairs_hook=_no_duplicate_keys,
        parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    if (type(data) is not dict or set(data) != {"schema", "approval_id", "commit",
            "uid", "not_before", "expires", "guest_tls"} or
            data["schema"] != "pve-deepaudit-native-session-approval-v1" or
            type(data["approval_id"]) is not str or
            not re.fullmatch(r"[0-9a-f]{32}", data["approval_id"]) or
            type(data["commit"]) is not str or not SHA40.fullmatch(data["commit"]) or
            type(data["uid"]) is not int or not 0 < data["uid"] < 2**32-1 or
            type(data["not_before"]) is not int or type(data["expires"]) is not int or
            not 0 < data["expires"] - data["not_before"] <= 3600 or
            not data["not_before"] <= time.time() < data["expires"] or
            type(data["guest_tls"]) is not bool):
        raise ReleaseDenied("Invalid or expired Native session approval")
    _protected_parent(NATIVE_SESSION_LEDGER.parent)
    return data


def _claim_native_session(directory: Path, approval_id: str, *, receipt: bytes | None = None) -> None:
    """Durable one-use marker; failure never automatically refunds approval."""
    if type(approval_id) is not str or not re.fullmatch(r"[0-9a-f]{32}", approval_id):
        raise ReleaseDenied("Invalid Native approval identity")
    if receipt is not None and (type(receipt) is not bytes or not 0<len(receipt)<=4096):
        raise ReleaseDenied("Invalid Native claim receipt")
    meta = directory.lstat()
    if (not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.geteuid() or
            stat.S_IMODE(meta.st_mode) != 0o700):
        raise ReleaseDenied("Private session ledger required")
    name = hashlib.sha256(approval_id.encode("ascii")).hexdigest() + ".used"
    directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        opened = os.fstat(directory_fd)
        if ((meta.st_dev, meta.st_ino) != (opened.st_dev, opened.st_ino) or
                len(os.listdir(directory_fd)) >= 8192):
            raise ReleaseDenied("Session ledger changed or exhausted")
        try:
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=directory_fd)
        except FileExistsError:
            raise ReleaseDenied("Native session approval already consumed") from None
        try:
            if receipt is not None and os.write(fd,receipt)!=len(receipt):
                raise ReleaseDenied("Administrative claim write incomplete; slot consumed")
            os.fsync(fd)
        finally:
            os.close(fd)
            os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def native_session_stdio() -> bool:
    """Root control entrypoint for one inherited connected Unix stream.

    The reviewed systemd service supplies the socket and hard cgroup deadline.
    Root owns the approval and ledger; no caller-supplied UID, commit or path.
    """
    from .native_protocol import _native_peer, serve_native_session, _transport_input_pending
    _require_root()
    _verify_control_origin()
    policy = _load_native_session_policy()
    with socket.socket(fileno=os.dup(0)) as conn:
        if conn.type != socket.SOCK_STREAM:
            raise ReleaseDenied("Connected Native stream required")
        _native_peer(conn, policy["uid"])
        _claim_native_session(NATIVE_SESSION_LEDGER, policy["approval_id"])
        # Observe exact active release before advertising its capabilities.
        with native_release_session(policy["commit"], base=BASE, trusted_signers=TRUST):
            pass
        session = native_executor_session(policy["commit"], guest_tls=policy["guest_tls"],
                                          cancelled=lambda: _transport_input_pending(conn.fileno()))
        return serve_native_session(conn, session, policy["uid"])


def native_control_transition(action: str, current: str, target: str, confirmation: str,
                              bundle: Path | None = None) -> dict:
    """Independent offline operator bootstrap only, all Native services stopped.

    Old signed control is retained under an exact fixed sibling. A crash after
    retirement but before replacement leaves no executable control; recover
    only after independently pinning the desired retained signed commit.
    """
    _require_root()
    trust, approved = _control_anchor()
    if (action not in {"replace", "restore", "retire"} or
            type(target) is not str or not SHA40.fullmatch(target) or target != approved or
            type(current) is not str or (current != "none" and not SHA40.fullmatch(current)) or
            confirmation != "CONTROL:" + action + ":" + current + ":" + target or
            (action == "replace" and (current in {"none", target} or bundle is None)) or
            (action == "restore" and (current != "none" or bundle is not None)) or
            (action == "retire" and (current != target or bundle is not None))):
        raise ReleaseDenied("Exact independent control transition approval required")
    _protected_parent(CONTROL.parent)
    retained = CONTROL.parent / (CONTROL.name + "-retained-" + target)
    with _operator_lock(BASE):
        if not native_services_inactive():
            raise ReleaseDenied("All Native and Legacy audit services must be inactive")
        if action == "restore":
            if CONTROL.exists() or CONTROL.is_symlink():
                raise ReleaseDenied("Restore requires absent active control")
            if verify_bundle(retained, trust, require_root_owned=True)["commit"] != target:
                raise ReleaseDenied("Retained control identity mismatch")
            with _stage_lock(CONTROL.parent):
                if CONTROL.exists() or CONTROL.is_symlink():
                    raise ReleaseDenied("Concurrent control collision")
                retained.rename(CONTROL)
                _sync_directory(CONTROL.parent)
        else:
            if verify_bundle(CONTROL, trust, require_root_owned=True)["commit"] != current:
                raise ReleaseDenied("Current control identity mismatch")
            old = CONTROL.parent / (CONTROL.name + "-retained-" + current)
            if old.exists() or old.is_symlink():
                raise ReleaseDenied("Retained control collision")
            pending = CONTROL.parent / (CONTROL.name + "-pending-" + target)
            if action == "replace":
                checked = verify_bundle(bundle, trust)
                if checked["commit"] != target:
                    raise ReleaseDenied("Replacement control identity mismatch")
                # A previously completed stage may be resumed after review.
                if not pending.exists() and not pending.is_symlink():
                    _stage_bundle(bundle, trust, pending, checked)
                pending_verified = verify_bundle(pending, trust, require_root_owned=True)
                if pending_verified != {**checked, "root_owned_checked": True}:
                    raise ReleaseDenied("Pending control differs from approved bundle")
            with _stage_lock(CONTROL.parent):
                if not native_services_inactive() or old.exists() or old.is_symlink():
                    raise ReleaseDenied("Control transition no longer safe")
                CONTROL.rename(old)
                _sync_directory(CONTROL.parent)
                if action == "replace":
                    pending.rename(CONTROL)
                    _sync_directory(CONTROL.parent)
        if action != "retire" and verify_bundle(CONTROL, trust, require_root_owned=True)["commit"] != target:
            raise ReleaseDenied("Published control failed verification; operator recovery required")
    return {"status": "CONTROL_RETIRED" if action == "retire" else "CONTROL_SELECTED",
            "previous_retained": action != "restore", "service_restarted": False,
            "automatic_deployment_enabled": False}
