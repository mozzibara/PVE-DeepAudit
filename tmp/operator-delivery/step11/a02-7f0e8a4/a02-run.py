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

COMMIT = '7f0e8a469270cd7172f58c8bf8bd08154b305c77'
TREE = 'e91c7ffdad7dadde7fae6df079cb5c03c541cff9'
MANIFEST = '9c2cc78308e8d0d47f2b9fad1cef7382fa04d6124892689ef06799d8b7cf5422'
REPO = 'mozzibara/PVE-DeepAudit'
DELIVERY = 'tmp/operator-delivery/step11/a02-7f0e8a4'
NAME = 'pve-step11-a02-7f0e8a4'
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
                not m['installation_authorized'] and not m['automatic_deployment_enabled'], 'manifest pins')
        rows = {r['path']: r for r in m['files']}
        require(len(rows) == 133 and set(entries) == set(rows) | {'native-manifest.json'}, 'kit inventory')
        require(sum(r['size'] for r in rows.values()) == 2684931, 'payload size')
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
    return subprocess.run([str(a) for a in args], check=True, **kwargs)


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
    ob = json.loads(out.read_bytes())
    require(ob['schema'] == 'pve-deepaudit-native-update-observation-v1' and ob['reviewed_commit'] == COMMIT and
            ob['kit_manifest'] == MANIFEST, 'observation pins')
    print('OBSERVE_EXIT=0\n' + sha(out.read_bytes()) + '  ' + str(out))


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


def plan_and_summary(work, kit, obs_sha):
    op = work / 'observation.private.json'
    require(op.stat().st_size <= 2000000 and sha(op.read_bytes()) == obs_sha, 'observation digest')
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
    new(work / 'A02-review.safe.json', data)
    print('U01_PLAN_GENERATED\n' + sha(data) + '  A02-review.safe.json\n' + data.decode('ascii'))


def wsl_plan(work, kit, m):
    checkout_exact(work, kit, m)
    target = input('Existing authenticated root SSH target (root@host): ').strip()
    require(re.fullmatch(r'root@[A-Za-z0-9][A-Za-z0-9._-]*', target), 'existing SSH target format')
    port = input('Existing port [22]: ').strip() or '22'
    require(re.fullmatch(r'[0-9]{1,5}', port) and 1 <= int(port) <= 65535, 'port')
    digest = input('Observation SHA256 from PVE, after OBSERVE_EXIT=0: ').strip().lower()
    require(re.fullmatch(r'[a-f0-9]{64}', digest), 'observation SHA256 format')
    out = work / 'observation.private.json'
    require(not os.path.lexists(out), 'existing observation')
    run(['scp', '-P', port, '-o', 'StrictHostKeyChecking=yes', '-o', 'UpdateHostKeys=no',
         '-o', 'ForwardAgent=no', '-o', 'ClearAllForwardings=yes', '-o', 'ConnectTimeout=10',
         target + ':' + REMOTE + '/observation.private.json', out])
    out.chmod(0o600)
    plan_and_summary(work, kit, digest)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('mode', choices=('pve-observe', 'wsl-plan'))
    p.add_argument('delivery_commit')
    a = p.parse_args()
    os.umask(0o077)
    try:
        require(re.fullmatch(r'[a-f0-9]{40}', a.delivery_commit), 'exact delivery commit required')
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
