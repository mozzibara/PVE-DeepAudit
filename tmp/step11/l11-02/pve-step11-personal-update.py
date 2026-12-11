#!/usr/bin/env python3
"""STEP11 operator-only orchestration. No signing, network transfer, retry or rollback.
Use only after independent Main/Kit verification and separate live approval.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
from types import SimpleNamespace

PRODUCT = 'ca9670151f660fb5c36611d2ee2e854849b8e623'
CGROUP_SHA = '6e2881e00e3da2dadb333ce5e5a78f2c2bd59210b9c6ae483546bb3a33e4288e'
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'LANG': 'C'}
PYTHON = '/usr/bin/python3'
CODES = {0: 'BOUNDED_SUCCESS', 1: 'PARTIAL', 2: 'PRECONDITION_BLOCKED',
         3: 'REQUIRED_COLLECTION_FAILED', 4: 'INTEGRITY_UNVERIFIED', 130: 'INTERRUPTED'}


def require(ok):
    if not ok:
        raise ValueError('STEP11 operator contract rejected')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def unique(rows):
    out = {}
    for k, v in rows:
        require(k not in out)
        out[k] = v
    return out


def load(data):
    return json.loads(data, object_pairs_hook=unique,
                      parse_constant=lambda _: require(False))


def protected(path, *, file=False, private=False):
    require(path.is_absolute() and '..' not in path.parts)
    for p in (path, *path.parents):
        m = p.lstat()
        require(m.st_uid == m.st_gid == 0 and not m.st_mode & 0o022)
        if p == path and file:
            require(stat.S_ISREG(m.st_mode) and m.st_nlink == 1)
        else:
            require(stat.S_ISDIR(m.st_mode))
    if private:
        require(stat.S_IMODE(path.lstat().st_mode) == (0o600 if file else 0o700))


def bounded(path, limit):
    protected(path, file=True)
    with path.open('rb') as f:
        data = f.read(limit + 1)
    require(len(data) <= limit)
    return data


def syncdir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def publish(path, value):
    data = (json.dumps(value, sort_keys=True, allow_nan=False) + '\n').encode('ascii')
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    syncdir(path.parent)


def pins(a):
    require(all(re.fullmatch(r'[0-9a-f]{40}', x) for x in (a.commit, a.tree, a.old)))
    require(a.old_id == 'v0.5.51-' + a.old[:12])
    require(a.commit not in (a.old, PRODUCT))  # archived PR product is not the merged installation
    require(all(re.fullmatch(r'[0-9a-f]{64}', x) for x in (a.manifest, a.plan_sha, a.bundle_sha, a.old_manifest)))
    require(a.confirm == 'UPDATE_AND_AUDIT:' + a.old + ':' + a.commit + ':' + a.plan_sha)
    require(a.control_confirm == 'CONTROL-PIN:' + a.old + ':' + a.commit + ':' + a.plan_sha)
    require(a.audit_confirm == 'PERSONAL-AUDIT:' + a.commit + ':' + a.plan_sha)
    require(a.merged_review == 'MERGED-REVIEW:' + a.commit + ':' + a.tree + ':' + a.manifest)


def invoke(script, args, timeout=180, codes=(0,)):
    # Fixed reviewed executable and fixed commands only. No shell or inherited agent.
    p = subprocess.run([PYTHON, '-I', '-B', str(script), *map(str, args)],
                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                       timeout=timeout, check=False, shell=False, env=ENV)
    require(p.returncode in codes and len(p.stdout) <= 32768)
    value = load(p.stdout)
    require(type(value) is dict)
    return p.returncode, value


def verify_kit(a):
    protected(a.kit)
    raw = bounded(a.kit / 'native-manifest.json', 3000000)
    require(sha(raw) == a.manifest)
    manifest = load(raw)
    require(manifest['commit'] == a.commit and manifest['tree'] == a.tree)
    rows = [r for r in manifest['files'] if r['path'] == 'ops/native/native_kit.py']
    require(len(rows) == 1)
    verifier = a.kit / 'ops/native/native_kit.py'
    require(sha(bounded(verifier, 3000000)) == rows[0]['sha256'])
    # All ancestors and files must be protected before candidate import or execution.
    for parent, dirs, files in os.walk(a.kit, followlinks=False):
        for name in dirs:
            protected(Path(parent) / name)
        for name in files:
            protected(Path(parent) / name, file=True)
    _, result = invoke(verifier, ['verify', '--kit', a.kit, '--commit', a.commit,
                                  '--manifest-sha256', a.manifest])
    require(result['status'] == 'VERIFIED_REVIEW_ONLY' and result['tree'] == a.tree
            and result['commit'] == a.commit and result['manifest_sha256'] == a.manifest
            and result['installation_authorized'] is False)
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(a.kit / 'ops/native'))
    import native_operator as op
    import native_enrollment as en
    rm = op.checked_kit(a.kit, a.commit, a.manifest)
    return rm, en, op


class Backend:
    def __init__(self, a):
        self.a = a
        self.rm, self.en, self.op = verify_kit(a)
        self.plan = self.op.load(self.en.kit.read_file(a.plan, 2000000))
        ob = self.plan['observation']
        require(self.en.plan_digest(self.plan) == a.plan_sha and self.plan['audit_profile'] == 'personal-local-v2'
                and self.plan['allow_limited'] is True and self.plan['guest_tls'] is False
                and self.plan['pbs_enabled'] is False and ob['reviewed_commit'] == a.commit
                and ob['kit_manifest'] == a.manifest and ob['installed']['commit'] == self.a.old
                and ob['installed']['release_id'] == self.a.old_id
                and ob['installed']['control_manifest'] == ob['installed']['release_manifest'] == self.a.old_manifest)
        self.ob = ob
        self.approval = self.en.verify_update_bundles(self.rm, SimpleNamespace(
            bundles=a.bundles, bundle_approval_sha256=a.bundle_sha, kit=a.kit), self.plan)
        self.new_id = self.approval['release_id']
        require(self.new_id == 'v0.5.52-' + a.commit[:12])
        self.retained = self.rm.CONTROL.parent / (self.rm.CONTROL.name + '-retained-' + self.a.old)
        self.boot = a.work / 'old-control'
        self.entry = a.kit / 'ops/native/native_enrollment.py'
        self.args = ['--kit', a.kit, '--commit', a.commit, '--manifest-sha256', a.manifest,
                     '--plan', a.plan, '--plan-sha256', a.plan_sha, '--bundles', a.bundles,
                     '--bundle-approval-sha256', a.bundle_sha]
        require(sha(bounded(a.cgroup, 100000)) == CGROUP_SHA)
        spec = importlib.util.spec_from_file_location('step11_cgroup', a.cgroup)
        self.cg = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.cg)

    def pair(self, new):
        r = self.rm
        commit, rid = (self.a.commit, self.new_id) if new else (self.a.old, self.a.old_id)
        trust, pin = r._control_anchor()
        require(pin == commit and r._current(r.BASE) == rid and r.native_services_inactive())
        for role, anchor, path in [('control', trust, r.CONTROL), ('release', r.TRUST, r.BASE/'releases'/rid)]:
            m = r.verify_bundle(path, anchor, require_root_owned=True)
            expected = self.approval[role+'_manifest_sha256'] if new else self.a.old_manifest
            require(m['commit'] == commit and m['release_id'] == rid and m['manifest_sha256'] == expected)
            require(sha(bounded(anchor, 8192)) == self.ob['installed'][role+'_signers'])

    def baseline(self):
        self.pair(False)
        r = self.rm
        require(not any(os.path.lexists(p) for p in (self.retained, r.CONTROL.parent/(r.CONTROL.name+'-pending-'+self.a.commit), r.BASE/'releases'/self.new_id)))
        self.cg.check_output(self.cg.OUTPUT)
        shutil.copytree(r.CONTROL, self.boot, symlinks=True, copy_function=shutil.copy2)
        m = r.verify_bundle(self.boot, r.CONTROL_TRUST, require_root_owned=True)
        require(m['commit'] == self.a.old and m['manifest_sha256'] == self.a.old_manifest)
        self.pair(False)

    def ledger(self, consumed):
        r = self.rm
        folder = r.native_audit_root().parent
        record = self.en.kit.canonical(self.en.attempt_record(self.plan, self.a.bundle_sha))
        stem = folder / ('integration-update-' + self.a.commit)
        require(bounded(Path(str(stem)+'.reserved'), 8192) == record)
        marker = Path(str(stem)+'.audit-consumed')
        if consumed:
            require(bounded(marker, 8192) == record)
        else:
            require(not os.path.lexists(marker))

    def reserve(self):
        _, v = invoke(self.entry, ['reserve-update', *self.args, '--confirm', self.a.confirm])
        require(v['status'] == 'RESERVED_NOT_APPLIED' and v['commit'] == self.a.commit)
        self.ledger(False)

    def cgroup(self):
        _, v = invoke(self.a.cgroup, ['--old', self.a.old, '--new', self.a.commit, '--plan-sha256', self.a.plan_sha,
            '--confirm', 'PREPARE-CGROUP:' + self.a.old + ':' + self.a.commit + ':' + self.a.plan_sha])
        require(v['status'] == 'READY_FOR_RECHECK' and v['controller_readback_verified'] is True
                and v['output_capacity_verified'] is True)
        return {k: v[k] for k in ('parent_created', 'controller_write_attempted', 'controller_readback_verified', 'output_capacity_verified')}

    def ctl(self, *args):
        return invoke(self.boot/'entrypoint.py', args)[1]

    def stage(self):
        self.pair(False)
        v = self.ctl('release-stage', '--bundle', self.a.bundles/'release')
        require(v['release_id'] == self.new_id and v['staged'] is True and v['active_changed'] is False)
        v = self.ctl('release-plan', '--target', self.new_id, '--action', 'activate')
        require(v['ready'] is True and v['from'] == self.a.old_id and v['to'] == self.new_id and v['action'] == 'activate')

    def repin(self):
        # Independent explicit control approval, not a new trust anchor.
        r = self.rm
        with r._operator_lock(r.BASE):
            self.pair(False)
            require(self.a.control_confirm == 'CONTROL-PIN:'+self.a.old+':'+self.a.commit+':'+self.a.plan_sha)
            path = r.CONTROL_APPROVAL
            m = path.lstat()
            temp = path.with_name(path.name + '.step11-' + self.a.commit)
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'wb') as f:
                os.fchmod(f.fileno(), stat.S_IMODE(m.st_mode))
                f.write((self.a.commit+'\n').encode('ascii'))
                f.flush()
                os.fsync(f.fileno())
            require(r._control_anchor()[1] == self.a.old and r.native_services_inactive())
            os.replace(temp, path)
            syncdir(path.parent)
            require(r._control_anchor()[1] == self.a.commit)

    def control(self):
        v = self.ctl('native-control-transition', '--action', 'replace', '--expected-current', self.a.old,
            '--target', self.a.commit, '--confirm', 'CONTROL:replace:'+self.a.old+':'+self.a.commit,
            '--bundle', self.a.bundles/'control')
        require(v['status'] == 'CONTROL_SELECTED' and v['previous_retained'] is True and v['service_restarted'] is False)
        self.retention()

    def switch(self):
        v = self.ctl('native-switch', self.new_id, '--expected-current', self.a.old_id,
                     '--action', 'activate', '--confirm', 'SWITCH:'+self.new_id)
        require(v['previous'] == self.a.old_id and v['active'] == self.new_id and v['service_restarted'] is False)

    def retention(self):
        r = self.rm
        for path, anchor in ((self.retained,r.CONTROL_TRUST),(r.BASE/'releases'/self.a.old_id,r.TRUST)):
            m = r.verify_bundle(path, anchor, require_root_owned=True)
            require(m['commit'] == self.a.old and m['release_id'] == self.a.old_id and m['manifest_sha256'] == self.a.old_manifest)

    def active(self):
        self.pair(True)
        self.retention()

    def audit(self):
        self.active()
        self.ledger(False)
        rc, v = invoke(self.entry, ['audit-update', *self.args, '--execution-mode', 'DIRECT_ADMIN',
            '--confirm', self.a.audit_confirm], timeout=2400, codes=tuple(CODES))
        require(v['schema'] == 'pve-deepaudit-native-personal-result-v1' and v['profile'] == 'personal-local-v2'
                and v['commit'] == self.a.commit and v['release_id'] == self.new_id
                and v['manifest_sha256'] == self.approval['release_manifest_sha256']
                and type(v['exit_code']) is int and v['exit_code'] == rc and v['audit_status'] == CODES[rc]
                and v['full_inventory_verified'] is False and v['automatic_deployment_enabled'] is False)
        require(set(v) == {'schema','commit','release_id','manifest_sha256','profile','exit_code',
            'audit_status','coverage_reasons','verification','counts','options','full_inventory_verified',
            'automatic_deployment_enabled','update'} and v['options'] == {'usb_smart':False,
            'mounted_backup_metadata':False,'safe_export':False})
        u = v['update']
        require(u['plan_sha256'] == self.a.plan_sha and u['bundle_approval_sha256'] == self.a.bundle_sha
                and u['previous_commit'] == self.a.old and u['previous_release_id'] == self.a.old_id
                and u['previous_control_manifest'] == u['previous_release_manifest'] == self.a.old_manifest
                and u['rollback_performed_by_audit_update'] is False and u['attempt_consumed'] is True
                and u['active_pair_verified_before_audit'] is True
                and u['active_control_manifest'] == self.approval['control_manifest_sha256']
                and u['active_release_manifest'] == self.approval['release_manifest_sha256'])
        if rc in (0,1):
            require(v['verification']['host_raw'] is True and v['verification']['private_report_replay'] is True
                    and v['verification']['private_permissions'] is True
                    and (v['verification']['guest_raw'] is True and v['verification']['guest_origin'] is True
                         or rc == 1 and v['verification']['guest_raw'] is None and v['verification']['guest_origin'] is None))
        self.ledger(True)
        return rc, v

    def cleanup(self):
        self.active()
        fd = os.open(self.cg.ROOT/self.cg.PARENT, self.cg.FLAGS)
        try:
            require(self.cg.NEEDED <= self.cg.check_parent(fd))
        finally:
            os.close(fd)


def run(a, backend):
    result = {'schema': 'pve-deepaudit-step11-operator-result-v1', 'commit': a.commit,
              'tree': a.tree, 'kit_manifest': a.manifest, 'previous_commit': a.old,
              'plan_sha256': a.plan_sha, 'bundle_approval_sha256': a.bundle_sha,
              'status': 'BLOCKED_REVIEW_REQUIRED', 'full_inventory_verified': False,
              'automatic_deployment_enabled': False, 'automatic_retry': False,
              'rollback_performed': False, 'phase': 'BASELINE', 'completed': [], 'audit': None}
    code = 2
    try:
        for phase in ('baseline','reserve','cgroup','stage','repin','control','switch','active','audit','cleanup'):
            result['phase'] = phase.upper()
            publish(a.work/(phase+'.started.json'), {'phase':phase,'commit':a.commit})
            value = getattr(backend,phase)()
            if phase == 'cgroup':
                result['cgroup'] = value
            if phase == 'audit':
                rc, audit = value
                result['audit'] = audit  # exact verified existing minimized adapter
                if rc not in (0,1):
                    code = rc
                    break  # do not infer teardown or perform further operations
            publish(a.work/(phase+'.done.json'), {'phase':phase,'commit':a.commit})
            result['completed'].append(phase)
        else:
            code = rc
            result['status'] = 'BOUNDED_RESULT_REVIEW_REQUIRED'
            result['phase'] = 'COMPLETE'
    except KeyboardInterrupt:
        code = 130
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError):
        code = 2
    result['exit_code'] = code
    result['operator_reconciliation_required'] = result['phase'] != 'COMPLETE'
    publish(a.work/'L11-02-result.json', result)
    return code


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('kit','plan','bundles','work','cgroup'):
        p.add_argument('--'+name,type=Path,required=True)
    for name in ('old','old-id','old-manifest','commit','tree','manifest','plan-sha','bundle-sha','confirm','control-confirm','audit-confirm','merged-review'):
        p.add_argument('--'+name,required=True)
    a = p.parse_args()
    os.umask(0o077)
    try:
        pins(a)
        require(os.geteuid() == os.getegid() == 0 and 'SSH_ORIGINAL_COMMAND' not in os.environ)
        protected(Path(__file__).resolve(),file=True)
        protected(a.plan,file=True,private=True)
        for path in (a.kit,a.bundles,a.work.parent):
            protected(path)
        require(not any(a.work.is_relative_to(p) or p.is_relative_to(a.work) for p in (a.kit,a.bundles,a.plan)))
        require(a.work.parent == Path('/root') and a.work.name.startswith('pve-step11-')
                and a.work.is_absolute() and '..' not in a.work.parts)
        a.work.mkdir(mode=0o700)
        try:
            backend = Backend(a)
        except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError, KeyboardInterrupt) as exc:
            rc = 130 if isinstance(exc, KeyboardInterrupt) else 2
            publish(a.work/'L11-02-result.json', {'schema':'pve-deepaudit-step11-operator-result-v1',
                'commit':a.commit,'phase':'INPUT_VERIFICATION','status':'BLOCKED_REVIEW_REQUIRED',
                'exit_code':rc,'audit':None,'completed':[], 'automatic_retry':False,
                'rollback_performed':False,'full_inventory_verified':False})
        else:
            rc = run(a, backend)
        print('EXIT_CODE='+str(rc))
        path = a.work/'L11-02-result.json'
        print('RETURN_FILE='+str(path))
        print('SHA256='+sha(bounded(path,100000)))
        return rc
    except KeyboardInterrupt:
        print('INTERRUPTED: preserve workspace; operator reconciliation required')
        return 130
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError):
        print('BLOCKED: preserve workspace; no automatic retry or rollback')
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
