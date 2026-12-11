#!/usr/bin/env python3
"""Operator-only dedicated cgroup/output preparation; never audit or install."""
import argparse
import json
import os
from pathlib import Path
import re
import stat

ROOT = Path('/sys/fs/cgroup')
PARENT = 'pve-deepaudit-local'
OUTPUT = Path('/var/lib/pve-deepaudit/audits')
NEEDED = frozenset(('cpu', 'memory', 'pids'))
MIN_FREE = 2 * 1024**3
FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


class Blocked(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise Blocked(reason)


def read_control(fd, name):
    with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                           dir_fd=fd), 'rb') as stream:
        value = stream.read(65537)
    require(len(value) <= 65536, 'CONTROL_READ_LIMIT')
    return value.decode('ascii', 'strict').strip()


def protected(info, private=False):
    return (stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
            and not stat.S_IMODE(info.st_mode) & 0o022
            and (not private or stat.S_IMODE(info.st_mode) == 0o700))


def check_parent(fd):
    require(protected(os.fstat(fd)), 'PARENT_UNPROTECTED')
    require(read_control(fd, 'cgroup.type') == 'domain', 'PARENT_NOT_DOMAIN')
    require(not read_control(fd, 'cgroup.procs'), 'PARENT_HAS_PROCESSES')
    events = [line.split() for line in read_control(fd, 'cgroup.events').splitlines()]
    require(['populated', '0'] in events and ['populated', '1'] not in events,
            'PARENT_POPULATION_UNVERIFIED')
    for name in os.listdir(fd):
        mode = os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode
        require(stat.S_ISREG(mode), 'EXISTING_CHILD_OR_SPECIAL_ENTRY')
    require(NEEDED <= set(read_control(fd, 'cgroup.controllers').split()),
            'PARENT_CONTROLLERS_UNAVAILABLE')
    return set(read_control(fd, 'cgroup.subtree_control').split())


def check_output(path):
    for directory in (path, *path.parents):
        require(protected(directory.lstat(), directory == path), 'OUTPUT_UNPROTECTED')
    fd = os.open(path, FLAGS)
    try:
        require(protected(os.fstat(fd), True), 'OUTPUT_UNPROTECTED')
        v = os.fstatvfs(fd)
        require(v.f_bavail * v.f_frsize >= MIN_FREE, 'OUTPUT_SPACE_BELOW_2GIB')
        require(v.f_files == 0 or v.f_favail > 0, 'OUTPUT_NO_FREE_INODES')
        info = path.lstat()
        require((info.st_dev, info.st_ino) == (os.fstat(fd).st_dev, os.fstat(fd).st_ino),
                'OUTPUT_BINDING_CHANGED')
    finally:
        os.close(fd)


def prepare(result):
    require(os.geteuid() == os.getegid() == 0 and 'SSH_ORIGINAL_COMMAND' not in os.environ,
            'LOCAL_ROOT_OPERATOR_REQUIRED')
    mounts = Path('/proc/self/mountinfo').read_text().splitlines()
    require(any(line.split(' - ', 1)[0].split()[4:5] == [str(ROOT)] and
                line.split(' - ', 1)[-1].split()[:1] == ['cgroup2'] for line in mounts),
            'UNIFIED_CGROUP_REQUIRED')
    check_output(OUTPUT)
    result['output_capacity_verified'] = True
    root = os.open(ROOT, FLAGS)
    fd = None
    try:
        require(protected(os.fstat(root)), 'CGROUP_ROOT_UNPROTECTED')
        require(NEEDED <= set(read_control(root, 'cgroup.subtree_control').split()),
                'ROOT_CONTROLLERS_NOT_ENABLED_NO_CHANGE')
        try:
            fd = os.open(PARENT, FLAGS, dir_fd=root)
        except FileNotFoundError:
            os.mkdir(PARENT, 0o700, dir_fd=root)
            result['parent_created'] = True
            fd = os.open(PARENT, FLAGS, dir_fd=root)
        missing = NEEDED - check_parent(fd)
        if missing:
            command = (' '.join('+' + x for x in sorted(missing)) + '\n').encode('ascii')
            result['controller_write_attempted'] = True
            control = os.open('cgroup.subtree_control', os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                              dir_fd=fd)
            try:
                require(os.write(control, command) == len(command), 'CONTROLLER_SHORT_WRITE')
            finally:
                os.close(control)
        require(NEEDED <= check_parent(fd), 'CONTROLLER_READBACK_MISMATCH')
        for info, opened in ((ROOT.lstat(), root),
                             (os.stat(PARENT, dir_fd=root, follow_symlinks=False), fd)):
            held = os.fstat(opened)
            require((info.st_dev, info.st_ino) == (held.st_dev, held.st_ino), 'CGROUP_BINDING_CHANGED')
        result['controller_readback_verified'] = True
    finally:
        if fd is not None:
            os.close(fd)
        os.close(root)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--old', required=True)
    p.add_argument('--new', required=True)
    p.add_argument('--plan-sha256', required=True)
    p.add_argument('--confirm', required=True)
    a = p.parse_args()
    result = {'schema': 'pve-deepaudit-l11-02-cgroup-preparation-v1',
              'status': 'BLOCKED', 'parent_created': False, 'controller_write_attempted': False,
              'controller_readback_verified': False, 'output_capacity_verified': False,
              'audit_performed': False, 'installation_performed': False,
              'automatic_rollback': False, 'automatic_retry': False}
    code = 2
    try:
        require(all(re.fullmatch(r'[0-9a-f]{40}', x) for x in (a.old, a.new)) and a.old != a.new
                and re.fullmatch(r'[0-9a-f]{64}', a.plan_sha256), 'EXACT_PINS_REQUIRED')
        require(a.confirm == 'PREPARE-CGROUP:' + a.old + ':' + a.new + ':' + a.plan_sha256,
                'EXPLICIT_PREPARATION_CONFIRMATION_REQUIRED')
        # The existing signed-update operator must verify the actual pair and plan
        # before invoking this helper. These pins are context, not signature proof.
        result.update(old_commit=a.old, new_commit=a.new, plan_sha256=a.plan_sha256)
        prepare(result)
        result['status'] = 'READY_FOR_RECHECK'
        code = 0
    except Blocked as exc:
        result['reason'] = str(exc)
    except KeyboardInterrupt:
        result['reason'] = 'INTERRUPTED_OPERATOR_RECONCILIATION_REQUIRED'
        code = 130
    except (OSError, UnicodeError):
        result['reason'] = 'IO_OR_ENCODING_FAILURE_OPERATOR_RECONCILIATION_REQUIRED'
    print(json.dumps(result, sort_keys=True, allow_nan=False))
    return code


if __name__ == '__main__':
    raise SystemExit(main())
