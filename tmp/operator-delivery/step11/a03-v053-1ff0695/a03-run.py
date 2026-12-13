#!/usr/bin/env python3
"""A03 only: existing keys, signed review bundles, private transfer; no install/audit."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

COMMIT = '1ff0695db48bdb11b8c830d431eeb8c5f72829af'
TREE = '9c56eb0946706243a30144eed3904df77674a348'
MANIFEST = 'e48d518c0afd2c8701f00dc873afe537c5f9020030b47f704ce69f2e6c482083'
INSTALLED = '7f0e8a469270cd7172f58c8bf8bd08154b305c77'
INSTALLED_RELEASE = 'v0.5.52-7f0e8a469270'
NAME = 'pve-step11-a02-v053-1ff0695'
REMOTE = '/root/' + NAME + '/a03-transfer'
ROLES = ('control', 'release')
SSH_OPTS = ['-o', 'StrictHostKeyChecking=yes', '-o', 'UpdateHostKeys=no',
            '-o', 'ForwardAgent=no', '-o', 'ClearAllForwardings=yes',
            '-o', 'ControlMaster=no', '-o', 'ControlPath=none', '-o', 'ConnectTimeout=10']


def require(ok):
    if not ok:
        raise ValueError('A03 contract rejected')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def digest(path):
    return sha(path.read_bytes())


def private_file(path):
    s = path.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and
            s.st_uid == os.geteuid() and not s.st_mode & 0o077)
    require(s.st_size <= 2_000_000)
    return path.read_bytes()


def public_anchor(path):
    s = path.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and
            s.st_uid == os.geteuid() and not s.st_mode & 0o022 and 0 < s.st_size <= 8192)
    return path.read_bytes()


def protected_dir(path):
    require(path.is_absolute())
    for p in (path, *path.parents):
        s = p.lstat()
        require(stat.S_ISDIR(s.st_mode) and s.st_uid in (0, os.geteuid()) and not s.st_mode & 0o022)
    require(path.stat().st_uid == os.geteuid() and not path.stat().st_mode & 0o077)


def run(args, **kw):
    return subprocess.run([str(x) for x in args], check=True, **kw)


def capture(args, **kw):
    return run(args, stdout=subprocess.PIPE, **kw).stdout


def signer(raw):
    fields = raw.decode('ascii').split()
    require(len(raw.splitlines()) == 1 and len(fields) >= 3 and fields[:2] == ['pve-deepaudit-release', 'ssh-ed25519'])
    return fields[2]


def connection(path):
    target, port = private_file(path).decode('ascii').splitlines()
    require(re.fullmatch(r'root@[A-Za-z0-9][A-Za-z0-9._-]*', target) and
            re.fullmatch(r'[0-9]{1,5}', port) and 1 <= int(port) <= 65535)
    return target, port


def checked_inputs(work, confirm, plan_sha):
    require(re.fullmatch(r'[0-9a-f]{64}', plan_sha) and confirm == 'SIGN:' + COMMIT + ':' + plan_sha)
    review = json.loads(private_file(work / 'A02-review.private.json'))
    safe = json.loads(private_file(work / 'A02-review.safe.json'))
    require(review['status'] == 'PRIVATE_PLAN_REVIEW_REQUIRED' and review['plan_sha256'] == plan_sha)
    ready = json.loads(private_file(work / 'readiness.private.json'))
    require(ready == {'observation_sha256': review['observation_sha256'],
                      'cgroup_readonly_ready': True, 'audit_private_2gib_ready': True})
    projection = dict(review)
    projection.pop('observation_sha256')
    projection['installed'] = {'commit': INSTALLED, 'release_id': INSTALLED_RELEASE}
    projection.update({k: ready[k] for k in ('cgroup_readonly_ready', 'audit_private_2gib_ready')})
    projection.update({'update_authorized': False, 'new_audits_authorized': 0, 'full_inventory_verified': False})
    require(safe == projection and safe['allow_limited'] is True and
            safe['installed_signature_observation_reported'] is True and
            all(safe[k] is False for k in ('legacy_guest_tls', 'legacy_pbs_enabled', 'live_guest_verified', 'live_pbs_verified', 'restore_verified')))
    plan_path = work / 'plan/enrollment-plan.private.json'
    raw = private_file(plan_path)
    require(sha(raw) == plan_sha)
    plan = json.loads(raw)
    ob_raw = private_file(work / 'observation.private.json')
    ob = plan['observation']
    require(sha(ob_raw) == review['observation_sha256'] and json.loads(ob_raw) == ob)
    require(review['new_commit'] == ob['reviewed_commit'] == COMMIT and review['tree'] == TREE and
            review['kit_manifest'] == ob['kit_manifest'] == MANIFEST and
            plan['audit_profile'] == review['profile'] == 'personal-local-v2' and plan['allow_limited'] is True and
            'admin_mode' not in plan and all(plan[k] is False for k in ('guest_tls', 'pbs_enabled', 'provisioning_authorized', 'automatic_deployment_enabled')) and
            all(review[k] is False for k in ('signing_authorized', 'installation_authorized', 'automatic_deployment_enabled')))
    require(set(review['installed']) == {'commit', 'release_id', 'control_manifest', 'release_manifest'} and
            all(ob['installed'][k] == v for k, v in review['installed'].items()) and
            ob['installed']['commit'] == INSTALLED and ob['installed']['release_id'] == INSTALLED_RELEASE)
    require(json.loads(private_file(work / 'plan/preflight.json')) == ob['preflight'])
    return plan_path, plan_sha, ob


def checked_kit(work):
    kit, checkout = work / 'native-kit', work / 'checkout'
    protected_dir(kit)
    protected_dir(checkout)
    raw = private_file(kit / 'native-manifest.json')
    require(sha(raw) == MANIFEST)
    m = json.loads(raw)
    require(m['commit'] == COMMIT and m['tree'] == TREE and len(m['files']) == 133)
    expected = {r['path'] for r in m['files']} | {'native-manifest.json'}
    require(len(expected) == 134)
    actual = set()
    for p in kit.rglob('*'):
        s = p.lstat()
        require(stat.S_ISDIR(s.st_mode) or (stat.S_ISREG(s.st_mode) and s.st_nlink == 1))
        if stat.S_ISREG(s.st_mode):
            actual.add(p.relative_to(kit).as_posix())
    require(actual == expected)
    for row in m['files']:
        name = row['path']
        require(re.fullmatch(r'[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*', name) and all(x not in ('.', '..') for x in name.split('/')))
        for p in (kit / name, checkout / name):
            require(p.is_file() and not p.is_symlink() and not any(x.is_symlink() for x in p.parents))
            data = p.read_bytes()
            require(len(data) == row['size'] and sha(data) == row['sha256'])
    def git(*args):
        return capture(['git', '--no-replace-objects', '-C', checkout, *args]).decode('ascii').strip()
    require(git('rev-parse', 'HEAD') == COMMIT and git('rev-parse', 'HEAD^{tree}') == TREE and not git('status', '--porcelain', '--untracked-files=all'))
    return kit, checkout


def inventory(out, plan):
    files = {'enrollment-plan.private.json': plan}
    for p in out.rglob('*'):
        s = p.lstat()
        require(not s.st_mode & 0o077 and s.st_uid == os.geteuid())
        require(stat.S_ISDIR(s.st_mode) or (stat.S_ISREG(s.st_mode) and s.st_nlink == 1))
        if stat.S_ISREG(s.st_mode):
            name = 'a03-bundles/' + p.relative_to(out).as_posix()
            require(re.fullmatch(r'[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*', name))
            files[name] = p
    return files


# The only remote Python action is a fixed, read-only verification. Import the
# previously copied, independently pinned A02 bootstrap before the product kit.
REMOTE_VERIFY = r"""
import hashlib, os, re, stat, sys
from pathlib import Path
from types import SimpleNamespace

def require(ok):
    if not ok:
        raise ValueError('remote review rejected')

require(os.geteuid() == os.getegid() == 0)
require(len(sys.argv) == 3 and all(re.fullmatch(r'[0-9a-f]{64}', x) for x in sys.argv[1:]))
plan_sha, approval_sha = sys.argv[1:]
work = Path('/root/pve-step11-a02-v053-1ff0695')
bootstrap = work / 'bootstrap'
for p in (bootstrap, *bootstrap.parents):
    st = p.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == st.st_gid == 0 and not st.st_mode & 0o022)
pins = {
    'native_kit.py': '3eab3421d9747a5eecaf9e8f3a68be0c0880a1fc0ede43ca1c5742a25ee4631b',
    'native_operator.py': '535349d73905c438fb4ee27773e4a9bf105be0eefcbe1a172ea4b1ad109f3860',
    'native_preflight.py': '1b6f329af917887366bf3b61db16109f056b0d956411169d7c01d5d7651764a8',
    'native_enrollment.py': 'bc129c2f799308db07088f4c05fe1a1465446702a7297bc18e3450cc042d63ba',
}
require({p.name for p in bootstrap.iterdir()} == set(pins))
for name, digest in pins.items():
    p = bootstrap / name
    st = p.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == st.st_gid == 0 and
            not st.st_mode & 0o022 and st.st_size <= 2_000_000 and hashlib.sha256(p.read_bytes()).hexdigest() == digest)
sys.path.insert(0, str(bootstrap))
import native_enrollment as en
commit = '1ff0695db48bdb11b8c830d431eeb8c5f72829af'
manifest = 'e48d518c0afd2c8701f00dc873afe537c5f9020030b47f704ce69f2e6c482083'
kit = work / 'native-kit'
transfer = work / 'a03-transfer'
en.op.protected_input(transfer)
raw = en.kit.read_file(transfer / 'enrollment-plan.private.json', 2_000_000)
plan = en.op.load(raw)
require(en.kit.sha(raw) == en.plan_digest(plan) == plan_sha and plan['audit_profile'] == 'personal-local-v2' and
        plan['observation']['reviewed_commit'] == commit and plan['observation']['kit_manifest'] == manifest and
        plan['observation']['installed']['commit'] == '7f0e8a469270cd7172f58c8bf8bd08154b305c77')
rm = en.op.checked_kit(kit, commit, manifest)
a = SimpleNamespace(kit=kit, bundles=transfer / 'a03-bundles', bundle_approval_sha256=approval_sha)
approval = en.verify_update_bundles(rm, a, plan)
require(approval['release_id'] == 'v0.5.53-' + commit[:12] and approval['guest_tls'] is False)
print('REMOTE_SIGNED_BUNDLES_VERIFIED')
"""


def verify_remote(ssh, plan_sha, approval_sha):
    require(all(re.fullmatch(r'[0-9a-f]{64}', x) for x in (plan_sha, approval_sha)))
    marker = capture(ssh + ['/usr/bin/python3 -I -B - ' + plan_sha + ' ' + approval_sha],
                     input=REMOTE_VERIFY.encode('ascii'), stderr=subprocess.DEVNULL, timeout=90)
    require(marker == b'REMOTE_SIGNED_BUNDLES_VERIFIED\n')


def main(a):
    os.umask(0o077)
    require(os.geteuid() != 0 and not Path('/etc/pve').exists() and sys.stdin.isatty())
    work = Path.home() / NAME
    require(not work.is_relative_to(Path('/mnt')))
    protected_dir(work)
    protected_dir(work / 'plan')
    protected_dir(a.keys)
    plan, plan_sha, ob = checked_inputs(work, a.confirm, a.plan_sha256)
    for name in list(os.environ):
        if name.startswith('GIT_'):
            del os.environ[name]
    os.environ.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull,
                      GIT_TERMINAL_PROMPT='0', GIT_OPTIONAL_LOCKS='0')
    kit, checkout = checked_kit(work)
    sys.path.insert(0, str(kit / 'ops/native'))
    import native_enrollment as enrollment
    require(enrollment.kit.verify(kit, COMMIT, MANIFEST)['status'] == 'VERIFIED_REVIEW_ONLY')
    doc = enrollment.op.load(private_file(plan))
    require(enrollment.plan_digest(doc) == plan_sha and enrollment.kit.canonical(doc) == private_file(plan))
    projected = enrollment.safe_observation(ob)
    review = json.loads(private_file(work / 'A02-review.safe.json'))
    require(set(review['counts']) == {'discovered', 'registered', 'running_registered', 'running_unregistered', 'not_running', 'pve_pbs_storage_count'} and
            all(review['counts'][k] == projected[k] for k in review['counts']) and
            all(review[k] == projected[k] for k in ('guest_policy_status', 'pbs_policy_status', 'installed_signature_observation_reported')))
    target, port = connection(Path.home() / '.config/pve-deepaudit/pve-target')
    out = work / 'a03-bundles'
    result = work / 'A03-review.safe.json'
    require(not os.path.lexists(out) and not os.path.lexists(result))
    ssh = ['ssh', '-T', '-p', port, *SSH_OPTS, target]
    # Read only: existing observed anchors and unused transfer destination.
    parent = '/root/' + NAME
    remote = capture(ssh + ['test ! -L ' + parent + ' && test "$(stat -c %u:%g:%a ' + parent + ')" = 0:0:700 && test ! -e ' + REMOTE + ' && test ! -L ' + REMOTE + ' && sha256sum /etc/pve-deepaudit/control-allowed-signers /etc/pve-deepaudit/release-allowed-signers'], timeout=60)
    rows = remote.decode('ascii').splitlines()
    require(len(rows) == 2)
    pubs = []
    for role, line in zip(ROLES, rows):
        anchor = a.keys / (role + '-allowed-signers')
        raw = public_anchor(anchor)
        require(line == sha(raw) + '  /etc/pve-deepaudit/' + role + '-allowed-signers' and sha(raw) == ob['installed'][role + '_signers'])
        key = a.keys / role
        # Do not read or print private key bytes; derive its public half locally.
        s = key.lstat()
        require(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and s.st_uid == os.geteuid() and not s.st_mode & 0o077)
        pub = capture(['ssh-keygen', '-y', '-f', key]).decode('ascii').split()
        require(len(pub) >= 2 and pub[0] == 'ssh-ed25519' and pub[1] == signer(raw))
        pubs.append(pub[1])
    require(pubs[0] != pubs[1])
    cmd = [sys.executable, '-I', '-B', kit / 'ops/native/native_enrollment.py', 'prepare-update',
           '--kit', kit, '--commit', COMMIT, '--manifest-sha256', MANIFEST, '--plan', plan,
           '--plan-sha256', plan_sha, '--confirm', a.confirm, '--checkout', checkout, '--output', out,
           '--preflight', work / 'plan/preflight.json']
    for role in ROLES:
        cmd += ['--' + role + '-key', a.keys / role, '--' + role + '-signers', a.keys / (role + '-allowed-signers')]
    prepared = json.loads(capture(cmd, timeout=300))
    approval_raw = private_file(out / 'approval.json')
    approval = json.loads(approval_raw)
    approval_sha = sha(approval_raw)
    require(prepared['status'] == 'SIGNED_REVIEW_BUNDLES_PREPARED' and prepared['commit'] == COMMIT and
            prepared['approval_sha256'] == approval_sha and prepared['installation_authorized'] is False and
            prepared['automatic_deployment_enabled'] is False and approval['schema'] == 'pve-deepaudit-native-update-bundles-v1' and
            approval['commit'] == COMMIT and approval['kit_manifest'] == MANIFEST and approval['plan_sha256'] == plan_sha and
            approval['release_id'] == 'v0.5.53-' + COMMIT[:12] and approval['guest_tls'] is False)
    for role in ROLES:
        require(approval[role + '_signers_sha256'] == ob['installed'][role + '_signers'] and
                digest(out / (role + '-allowed-signers')) == approval[role + '_signers_sha256'] and
                digest(out / role / 'manifest.json') == approval[role + '_manifest_sha256'])
    require(digest(out / 'preflight.json') == approval['preflight_sha256'])
    files = inventory(out, plan)
    require(sha(private_file(plan)) == plan_sha)
    checks = ''.join(digest(p) + '  ' + name + '\n' for name, p in sorted(files.items())).encode('ascii')
    # Only a fresh private transfer directory is created on PVE, never installation paths.
    run(ssh + ['umask 077; mkdir -m 700 -- ' + REMOTE], timeout=60)
    run(['scp', '-p', '-r', '-P', port, *SSH_OPTS, out, plan, target + ':' + REMOTE + '/'], timeout=300)
    listing = capture(ssh + ['cd ' + REMOTE + ' && test -z "$(find . ! -type d ! -type f -print -quit)" && test -z "$(find . \\( ! -user root -o ! -group root -o -perm /077 \\) -print -quit)" && find . -type f -printf "%P\\n"'], timeout=60)
    require(sorted(listing.decode('ascii').splitlines()) == sorted(files))
    run(ssh + ['cd ' + REMOTE + ' && sha256sum --check --status'], input=checks, timeout=60)
    verify_remote(ssh, plan_sha, approval_sha)
    summary = {'status': 'U02_SIGNED_TRANSFER_VERIFIED', 'new_commit': COMMIT, 'kit_manifest': MANIFEST,
               'plan_sha256': plan_sha, 'bundle_approval_sha256': approval_sha, 'release_id': approval['release_id'],
               'control_manifest_sha256': approval['control_manifest_sha256'], 'release_manifest_sha256': approval['release_manifest_sha256'],
               'files_transferred': len(files), 'existing_distinct_keys_verified': True, 'observed_live_anchors_matched': True,
               'signed_bundles_verified_by_product': True, 'private_transfer_hashes_verified': True,
               'remote_signatures_verified_against_live_anchors': True,
               'installation_authorized': False, 'update_authorized': False, 'reservation_authorized': False,
               'audit_authorized': False, 'new_audits_authorized': 0, 'keys_generated': False,
               'automatic_deployment_enabled': False, 'full_inventory_verified': False}
    raw = (json.dumps(summary, sort_keys=True, indent=2) + '\n').encode('ascii')
    with result.open('xb') as f:
        f.write(raw)
    minimal = {k: v for k, v in summary.items() if k not in ('control_manifest_sha256', 'release_manifest_sha256')}
    print('U02_SIGNED_TRANSFER_VERIFIED\nPrivate local review SHA-256 (retain locally): ' + sha(raw) +
          '\n' + json.dumps(minimal, sort_keys=True, indent=2))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--keys', type=Path, required=True)
    p.add_argument('--confirm', required=True)
    p.add_argument('--plan-sha256', required=True)
    try:
        main(p.parse_args())
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, EOFError) as e:
        print('A03_BLOCKED: ' + type(e).__name__ + '; preserve outputs; no automatic retry.', file=sys.stderr)
        sys.exit(2)
    except KeyboardInterrupt:
        print('A03_INTERRUPTED; preserve outputs; no automatic retry.', file=sys.stderr)
        sys.exit(130)
