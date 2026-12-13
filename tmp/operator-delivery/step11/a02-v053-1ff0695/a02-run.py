#!/usr/bin/env python3
"""A02 only: exact public delivery tree, private Observe or Personal Plan. No install/sign/audit."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import zipfile

COMMIT = '1ff0695db48bdb11b8c830d431eeb8c5f72829af'
TREE = '9c56eb0946706243a30144eed3904df77674a348'
MANIFEST = 'e48d518c0afd2c8701f00dc873afe537c5f9020030b47f704ce69f2e6c482083'
REPO = 'mozzibara/PVE-DeepAudit'
DELIVERY = 'tmp/operator-delivery/step11/a02-v053-1ff0695'
DELIVERY_COMMIT = 'f1b0025cd01724891aa1a5e57c918a13f4a630cf'
INSTALLED = '7f0e8a469270cd7172f58c8bf8bd08154b305c77'
INSTALLED_RELEASE = 'v0.5.52-7f0e8a469270'
NAME = 'pve-step11-a02-v053-1ff0695'
REMOTE = '/root/' + NAME
BOOTSTRAP = {
    'native_kit.py': '3eab3421d9747a5eecaf9e8f3a68be0c0880a1fc0ede43ca1c5742a25ee4631b',
    'native_operator.py': '535349d73905c438fb4ee27773e4a9bf105be0eefcbe1a172ea4b1ad109f3860',
    'native_preflight.py': '1b6f329af917887366bf3b61db16109f056b0d956411169d7c01d5d7651764a8',
    'native_enrollment.py': 'bc129c2f799308db07088f4c05fe1a1465446702a7297bc18e3450cc042d63ba',
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def blob(data):
    return hashlib.sha1(('blob %d\0' % len(data)).encode('ascii') + data).hexdigest()


def new(path, data):
    with path.open('xb') as f:
        f.write(data)


def safe_path(name):
    p = PurePosixPath(name)
    return bool(name) and not p.is_absolute() and p.as_posix() == name and all(
        x not in ('', '.', '..') and re.fullmatch(r'[A-Za-z0-9_.-]+', x) for x in p.parts)


def extract_kit(archive, dest, delivery_commit):
    require(delivery_commit == DELIVERY_COMMIT, 'delivery commit')
    prefix = 'PVE-DeepAudit-' + delivery_commit + '/' + DELIVERY + '/native-kit/'
    with zipfile.ZipFile(archive) as z:
        entries = {}
        for x in z.infolist():
            if not x.filename.startswith(prefix) or x.is_dir():
                continue
            name = x.filename[len(prefix):]
            require(safe_path(name) and name not in entries and not x.flag_bits & 1 and
                    stat.S_IFMT(x.external_attr >> 16) in (0, stat.S_IFREG), 'unsafe kit entry')
            entries[name] = x
        mf = entries.get('native-manifest.json')
        require(mf is not None and mf.file_size == 25062, 'manifest missing/size')
        raw = z.read(mf)
        require(sha(raw) == MANIFEST, 'manifest digest')
        m = json.loads(raw)
        require(m['commit'] == COMMIT and m['tree'] == TREE and len(m['files']) == 133 and
                m['installation_authorized'] is False and m['automatic_deployment_enabled'] is False, 'manifest pins')
        rows = {r['path']: r for r in m['files']}
        require(len(rows) == 133 and set(entries) == set(rows) | {'native-manifest.json'}, 'kit inventory')
        require(sum(r['size'] for r in rows.values()) == 2688638, 'payload size')
        dest.mkdir(mode=0o700)
        for name, r in rows.items():
            require(entries[name].file_size == r['size'], 'payload size')
            data = z.read(entries[name])
            require(len(data) == r['size'] and sha(data) == r['sha256'] and blob(data) == r['blob'], 'payload digest')
            path = dest / name
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            new(path, data)
        new(dest / 'native-manifest.json', raw)
    for name, digest in BOOTSTRAP.items():
        require(sha((dest / 'ops/native' / name).read_bytes()) == digest, 'bootstrap digest')
    return m


def run(args, **kwargs):
    return subprocess.run([str(a) for a in args], check=True, timeout=300, **kwargs)


def py(script, *args):
    return [sys.executable, '-I', '-B', str(script), *map(str, args)]


def kit_args(kit):
    return ['--kit', str(kit), '--commit', COMMIT, '--manifest-sha256', MANIFEST]


def prepare_kit(work, delivery_commit):
    archive = work / 'delivery.zip'
    url = 'https://codeload.github.com/' + REPO + '/zip/' + delivery_commit
    run(['curl', '-q', '--fail', '--silent', '--show-error', '--location', '--proto', '=https',
         '--proto-redir', '=https', '--connect-timeout', '15', '--max-time', '180',
         '--max-filesize', '67108864', '--output', archive, url])
    require(archive.stat().st_size <= 67108864, 'archive size')
    kit = work / 'native-kit'
    m = extract_kit(archive, kit, delivery_commit)
    run(py(kit / 'ops/native/native_kit.py', 'verify', *kit_args(kit)))
    return kit, m


def protected_parent(path, uid):
    require(path.is_absolute(), 'absolute workspace required')
    for p in (path, *path.parents):
        s = p.lstat()
        require(stat.S_ISDIR(s.st_mode) and s.st_uid in (0, uid) and not s.st_mode & 0o022, 'unsafe workspace parent')
        if uid == 0:
            require(s.st_gid == 0, 'root group required')


def validate_baseline(ob):
    require(ob['schema'] == 'pve-deepaudit-native-update-observation-v1' and
            ob['reviewed_commit'] == COMMIT and ob['kit_manifest'] == MANIFEST and
            ob['installed']['commit'] == INSTALLED and
            ob['installed']['release_id'] == INSTALLED_RELEASE, 'observation baseline pins')


def local_readiness(cgroup, audit, mountinfo):
    # Read-only advisory gate; the actual enrollment/audit still revalidates its own contract.
    require(any(line.split(' - ', 1)[0].split()[4:5] == [str(cgroup.parent)] and
                line.split(' - ', 1)[-1].split()[:1] == ['cgroup2']
                for line in mountinfo.splitlines()), 'cgroup2 mount')
    protected_parent(cgroup, 0)
    require((cgroup / 'cgroup.type').read_text().strip() == 'domain' and
            not (cgroup / 'cgroup.procs').read_text().strip() and
            {'cpu', 'memory', 'pids'} <= set((cgroup / 'cgroup.subtree_control').read_text().split()) and
            not any(stat.S_ISDIR(x.lstat().st_mode) or x.is_symlink() for x in cgroup.iterdir()),
            'exclusive delegated empty cgroup')
    protected_parent(audit, 0)
    require(stat.S_IMODE(audit.lstat().st_mode) == 0o700 and
            shutil.disk_usage(audit).free >= 2 * 1024**3, 'private audit space')
    return {'cgroup_readonly_ready': True, 'audit_private_2gib_ready': True}


def readiness_bytes(ob_bytes, checks):
    return (json.dumps({'observation_sha256': sha(ob_bytes), **checks}, sort_keys=True,
                       separators=(',', ':')) + '\n').encode('ascii')


def verify_readiness(work, obs_sha, ready_sha):
    p = work / 'readiness.private.json'
    require(p.stat().st_size <= 4096, 'readiness size')
    raw = p.read_bytes()
    require(sha(raw) == ready_sha, 'readiness digest')
    r = json.loads(raw)
    require(set(r) == {'observation_sha256', 'cgroup_readonly_ready', 'audit_private_2gib_ready'} and
            r['observation_sha256'] == obs_sha and r['cgroup_readonly_ready'] is True and
            r['audit_private_2gib_ready'] is True, 'readiness binding')
    return r


def observe_cmd(bootstrap, kit):
    return py(bootstrap / 'native_enrollment.py', 'observe', *kit_args(kit), '--confirm', 'OBSERVE:' + COMMIT)


def observe(work, kit):
    b = work / 'bootstrap'
    b.mkdir(mode=0o700)
    for name, digest in BOOTSTRAP.items():
        data = (kit / 'ops/native' / name).read_bytes()
        require(sha(data) == digest, 'bootstrap copy')
        new(b / name, data)
    print('Review exact Kit and independent bootstrap before execution:', b, flush=True)
    require(input('After independent review, type OBSERVE:' + COMMIT + ' : ').strip() == 'OBSERVE:' + COMMIT, 'confirmation')
    out = work / 'observation.private.json'
    with out.open('xb') as f, (work / 'observe.stderr.private.log').open('xb') as err:
        run(observe_cmd(b, kit), stdout=f, stderr=err)
    require(out.stat().st_size <= 2000000, 'observation size')
    raw = out.read_bytes()
    validate_baseline(json.loads(raw))
    checks = local_readiness(Path('/sys/fs/cgroup/pve-deepaudit-local'),
                             Path('/var/lib/pve-deepaudit/audits'),
                             Path('/proc/self/mountinfo').read_text())
    ready = readiness_bytes(raw, checks)
    new(work / 'readiness.private.json', ready)
    print('OBSERVE_EXIT=0\nPrivate transfer pins (WSL only; do not share):\n' + sha(raw) + ':' + sha(ready))


def checkout_exact(work, kit, m):
    c = work / 'checkout'
    env = {k:v for k,v in os.environ.items() if not k.startswith('GIT_')}
    env.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT='0')
    def git(*args, capture=False):
        p = run(['git', *args], env=env, stdout=subprocess.PIPE if capture else None)
        return p.stdout.decode('ascii').strip() if capture else None
    git('init', '-q', c)
    git('-C', c, 'config', 'core.autocrlf', 'false')
    git('-C', c, 'config', 'core.hooksPath', os.devnull)
    git('-C', c, 'remote', 'add', 'origin', 'https://github.com/' + REPO + '.git')
    git('-C', c, 'fetch', '--depth=1', 'origin', COMMIT)
    git('-C', c, 'checkout', '--detach', COMMIT)
    require(git('-C', c, 'rev-parse', 'HEAD', capture=True) == COMMIT and
            git('-C', c, 'rev-parse', 'HEAD^{tree}', capture=True) == TREE and
            not git('-C', c, 'status', '--porcelain', capture=True), 'checkout pins/cleanliness')
    run(py(kit / 'ops/native/native_kit.py', 'build', '--repo', c, '--commit', COMMIT, '--output', work / 'checkout-kit'))
    require((work / 'checkout-kit/native-manifest.json').read_bytes() == (kit / 'native-manifest.json').read_bytes(), 'checkout manifest')
    for r in m['files']:
        require((c / r['path']).read_bytes() == (kit / r['path']).read_bytes() ==
                (work / 'checkout-kit' / r['path']).read_bytes(), 'checkout payload')
    print('CHECKOUT_PAYLOAD_133_PASS', flush=True)


def plan_and_summary(work, kit, obs_sha, ready_sha):
    op = work / 'observation.private.json'
    require(op.stat().st_size <= 2000000 and sha(op.read_bytes()) == obs_sha, 'observation digest')
    validate_baseline(json.loads(op.read_bytes()))
    ready = verify_readiness(work, obs_sha, ready_sha)
    p = work / 'plan'
    with (work / 'plan-result.safe.json').open('xb') as f, (work / 'plan.stderr.private.log').open('xb') as err:
        run(py(kit / 'ops/native/native_enrollment.py', 'plan', '--personal-local', '--allow-limited',
               '--observation', op, '--output', p), stdout=f, stderr=err)
    raw = (p / 'enrollment-plan.private.json').read_bytes()
    plan, ob = json.loads(raw), json.loads(op.read_bytes())
    result = json.loads((work / 'plan-result.safe.json').read_bytes())
    safe = json.loads((p / 'enrollment-preflight.safe.json').read_bytes())
    require(plan['observation'] == ob and ob['reviewed_commit'] == COMMIT and ob['kit_manifest'] == MANIFEST and
            plan['audit_profile'] == 'personal-local-v2' and plan['allow_limited'] is True and
            all(plan[k] is False for k in ('guest_tls', 'pbs_enabled', 'provisioning_authorized', 'automatic_deployment_enabled')) and
            all(x['action'] == 'PERSONAL_LOCAL_ELIGIBILITY' for x in plan['targets']) and
            result['status'] == 'PRIVATE_PLAN_REVIEW_REQUIRED' and result['plan_sha256'] == sha(raw), 'plan contract')
    summary = {'status': result['status'], 'new_commit': COMMIT, 'tree': TREE, 'kit_manifest': MANIFEST,
               'plan_sha256': sha(raw), 'observation_sha256': obs_sha, 'profile': plan['audit_profile'], 'allow_limited': True,
               'installed': {k: ob['installed'][k] for k in ('commit', 'release_id', 'control_manifest', 'release_manifest')},
               'counts': {k: safe[k] for k in ('discovered', 'registered', 'running_registered', 'running_unregistered', 'not_running', 'pve_pbs_storage_count')},
               'guest_policy_status': safe['guest_policy_status'], 'pbs_policy_status': safe['pbs_policy_status'],
               'installed_signature_observation_reported': safe['installed_signature_observation_reported'],
               'legacy_guest_tls': False, 'legacy_pbs_enabled': False, 'live_guest_verified': False,
               'live_pbs_verified': False, 'restore_verified': False, 'signing_authorized': False,
               'installation_authorized': False, 'automatic_deployment_enabled': False}
    data = (json.dumps(summary, indent=2, sort_keys=True) + '\n').encode('ascii')
    new(work / 'A02-review.private.json', data)
    # Only the exact plan approval pin leaves the private workspace via the private operator conversation.
    summary.pop('observation_sha256')
    summary['installed'] = {'commit': INSTALLED, 'release_id': INSTALLED_RELEASE}
    summary.update({k: ready[k] for k in ('cgroup_readonly_ready', 'audit_private_2gib_ready')})
    summary.update({'update_authorized': False, 'new_audits_authorized': 0, 'full_inventory_verified': False})
    data = (json.dumps(summary, indent=2, sort_keys=True) + '\n').encode('ascii')
    new(work / 'A02-review.safe.json', data)
    print('U01_PLAN_GENERATED (private approval pin; do not publish)\n' + data.decode('ascii'))


def wsl_plan(work, kit, m):
    checkout_exact(work, kit, m)
    target = input('Existing authenticated root SSH target (root@host): ').strip()
    require(re.fullmatch(r'root@[A-Za-z0-9][A-Za-z0-9._-]*', target), 'existing SSH target format')
    port = input('Existing port [22]: ').strip() or '22'
    require(re.fullmatch(r'[0-9]{1,5}', port) and 1 <= int(port) <= 65535, 'port')
    pins = input('Private transfer pins from PVE, after OBSERVE_EXIT=0: ').strip().lower()
    require(re.fullmatch(r'[a-f0-9]{64}:[a-f0-9]{64}', pins), 'transfer pin format')
    digest, ready_sha = pins.split(':')
    for name in ('observation.private.json', 'readiness.private.json'):
        out = work / name
        require(not os.path.lexists(out), 'existing transfer file')
        run(['scp', '-P', port, '-o', 'StrictHostKeyChecking=yes', '-o', 'UpdateHostKeys=no',
             '-o', 'ForwardAgent=no', '-o', 'ClearAllForwardings=yes', '-o', 'ConnectTimeout=10',
             target + ':' + REMOTE + '/' + name, out])
        out.chmod(0o600)
    plan_and_summary(work, kit, digest, ready_sha)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('mode', choices=('pve-observe', 'wsl-plan'))
    p.add_argument('delivery_commit')
    a = p.parse_args()
    os.umask(0o077)
    try:
        require(a.delivery_commit == DELIVERY_COMMIT, 'exact delivery commit required')
        uid = os.geteuid()
        if a.mode == 'pve-observe':
            require(uid == os.getegid() == 0 and Path('/etc/pve').is_dir() and sys.stdin.isatty() and
                    'SSH_ORIGINAL_COMMAND' not in os.environ, 'existing PVE root console only')
            work = Path(REMOTE)
        else:
            require(uid != 0 and not Path('/etc/pve').exists() and sys.stdin.isatty(), 'nonroot WSL only')
            work = Path.home() / NAME
            require(not work.is_relative_to(Path('/mnt')), 'private Linux filesystem required')
        protected_parent(work.parent, uid)
        work.mkdir(mode=0o700)
        kit, manifest = prepare_kit(work, a.delivery_commit)
        if a.mode == 'pve-observe':
            observe(work, kit)
        else:
            wsl_plan(work, kit, manifest)
        return 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, zipfile.BadZipFile, EOFError) as e:
        # Never print exceptions containing private command inputs or raw observations.
        print('A02_BLOCKED: ' + type(e).__name__ + '; retain private workspace; no automatic retry.', file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print('A02_INTERRUPTED: retain private workspace; no automatic retry.', file=sys.stderr)
        return 130


if __name__ == '__main__':
    raise SystemExit(main())
