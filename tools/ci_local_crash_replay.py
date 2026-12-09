"""R11 disposable ext4 crash-image replay; no physical or operational device input.

Only the existing GitHub-hosted delegated fixture may launch the image test.
Ordinary unit tests reuse the process cut/oracle on temporary directories.
"""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import uuid
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
sys.path.insert(0, str(ROOT / 'tests'))
from pve_deepaudit import local_audit as audit
from test_local_audit import LocalAuditTests

PHASES = ('manifest-rename', 'start-guard', 'segment-fsync', 'result-rename',
          'summary-guard', 'closure-guard', 'derived-first-document',
          'derived-directory-rename', 'derived-guard', 'committed-positive',
          'segment-second-fsync', 'derived-second-document', 'derived-index-document',
          'report-second-page', 'report-index-guard')
IMAGE_BYTES = 96 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def snapshot(path):
    return {p.name: (p.stat().st_ino, p.read_bytes()) for p in path.iterdir()}


def prepare(base, phase=None):
    """Genuine private host/guest fixtures and a previously valid Safe export."""
    raw = base / 'raw'; raw.mkdir(mode=0o700)
    out = base / 'out'; out.mkdir(mode=0o700)
    fixture = LocalAuditTests(); fixture.base = raw
    def large_packages(op, payload):
        if op.endswith("packages-read"):
            return "".join(f"pkg{i}\t1.0\tamd64\tii \tlibc6\n" for i in range(1000))
        return payload
    host, guest, _ = fixture.guest_fixture(alter=large_packages if phase and phase.startswith("report-") else None)
    good = audit.write_local_combined_safe(host, guest, out)
    require(audit.verify_local_combined_safe(good)['structure_verified'], 'baseline Safe invalid')
    for path in (host, guest, good, raw, out, base):
        fd = audit._private_dir(path)
        try: os.fsync(fd)
        finally: os.close(fd)
    return host, guest, good, {p.relative_to(base): snapshot(p) for p in (host, guest, good)}


def cut_child(base, host, guest, phase):
    """Only fixed synthetic data, in the parent's new private fixture tree."""
    require(phase in PHASES and not Path('/etc/pve').exists(), 'invalid synthetic cut')
    require(host.parent == guest.parent == base/'raw' and host != guest,
            'synthetic input paths must be inside the fixture')
    for path in (base, host, guest, base/'out'):
        fd = audit._private_dir(path)
        os.close(fd)
    def ready():
        print('READY', flush=True)
        while True: signal.pause()
    original_rename, original_unlink, original_sync, original_publish = (
        audit._rename_noreplace, os.unlink, os.fsync, audit._publish)
    def rename(fd, src, dst):
        original_rename(fd, src, dst)
        if ((phase == 'manifest-rename' and dst == 'manifest.json') or
            (phase == 'result-rename' and dst == 'kernel.result.json') or
            (phase == 'derived-directory-rename' and src.startswith('pending-safe-') and dst.startswith('safe-'))):
            ready()
    def unlink(name, *args, **kwargs):
        if ((phase == 'start-guard' and name == 'kernel.start.json' + audit._CHECKPOINT_SUFFIX) or
            (phase == 'summary-guard' and name == 'summary.json' + audit._CHECKPOINT_SUFFIX) or
            (phase == 'closure-guard' and name == 'session-closure.json' + audit._CHECKPOINT_SUFFIX) or
            (phase == 'derived-guard' and name == 'publication.pending') or
            (phase == 'report-index-guard' and name == 'report.json' + audit._CHECKPOINT_SUFFIX)):
            ready()
        return original_unlink(name, *args, **kwargs)
    def sync(fd):
        original_sync(fd)
        segment = {'segment-fsync': '0000', 'segment-second-fsync': '0001'}.get(phase)
        if segment is not None and os.readlink(f'/proc/self/fd/{fd}').endswith('kernel.stdout.part-' + segment + '.bin'):
            ready()
    def publish(fd, name, doc):
        original_publish(fd, name, doc)
        if (phase, name) in (('derived-first-document', 'host-safe.json'),
                              ('derived-second-document', 'guest-safe.json'),
                              ('derived-index-document', 'safe-index.json'),
                              ('report-second-page', 'guest-000-packages-packages-0001.json')): ready()
    with patch.object(audit, '_rename_noreplace', new=rename), patch.object(audit.os, 'unlink', new=unlink), patch.object(audit.os, 'fsync', new=sync), patch.object(audit, '_publish', new=publish):
        if phase.startswith('report-'):
            audit.write_local_report(guest, base / 'out')
        elif phase.startswith('derived-') or phase == 'committed-positive':
            result = audit.write_local_combined_safe(host, guest, base / 'out')
            if phase == 'committed-positive':
                fd = audit._private_dir(result)
                try: os.fsync(fd)
                finally: os.close(fd)
                ready()
        else:
            token = audit._SESSION_RUNS.set([])
            try:
                audit._run(base/'raw', ('kernel','cpu'), lambda op: (sys.executable,'-I','-B','-c',"import os; os.write(1,b'A'*5000)"),
                    timeout=4,whole_timeout=20,per_command_bytes=8192,total_bytes=16384,reserve=0,
                    segment_bytes=4096,execution_mode='LOCAL_HOST')
                audit._seal_session_run(*audit._SESSION_RUNS.get()[0])
            finally: audit._SESSION_RUNS.reset(token)
    raise RuntimeError('cut checkpoint not reached')


def cut(base, host, guest, phase):
    """Kill only an owned exec child after a witnessed product checkpoint."""
    require(phase in PHASES, 'unknown cut')
    child=subprocess.Popen((sys.executable,'-I','-B',str(Path(__file__).resolve()),
                            '--synthetic-cut',str(base),str(host),str(guest),phase),
                           stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    try:
        require(bool(select.select([child.stdout],[],[],20)[0]), 'cut checkpoint timeout')
        require(child.stdout.readline()==b'READY\n', 'cut not reached')
    finally:
        child.kill(); _, error=child.communicate(timeout=5)
        if error: print(error.decode(errors='replace')[-1000:],file=sys.stderr)
    require(child.returncode==-signal.SIGKILL,'owned child not SIGKILLed')


def inspect(base, phase, originals):
    """Independent positive/negative recovery oracle; never repair Raw."""
    for rel, expected in originals.items():
        require(snapshot(base/rel)==expected,'previous inode or bytes changed')
        if rel.parts[0]=='raw': require(audit.verify_local(base/rel)['integrity_verified'],'prior Raw invalid')
        else: require(audit.verify_local_combined_safe(base/rel)['structure_verified'],'prior Safe invalid')
    known={base/rel for rel in originals}
    derived=phase.startswith(('derived-', 'report-')) or phase=='committed-positive'
    fresh=set((base/('out' if derived else 'raw')).iterdir())-known
    require(len(fresh)==1,'unexpected recovered layout')
    target,=fresh
    if derived:
        if phase=='committed-positive':
            require(audit.verify_local_combined_safe(target)['structure_verified'],'durable positive lost')
        else:
            if phase.startswith('report-'):
                guest, = (base/rel for rel in originals if rel.parts[0]=='raw' and
                          audit.verify_local(base/rel)['schema']==audit.SCHEMA_GUEST)
                # Verify against the correct Raw-derived report oracle, not a
                # different document format that would always be rejected.
                good = target/'guest-000-packages-packages-0000.json'
                require(good.is_file(), 'prior paginated document lost')
                expected=dict(audit._guest_report_documents(audit.analyze_guest_local(guest)))
                require(good.read_bytes()==audit._metadata_bytes(expected[good.name]), 'prior page changed')
                try: audit.verify_local_guest_report(target,guest)
                except audit.LocalAuditError: pass
                else: raise RuntimeError('interrupted guest report accepted')
            else:
                try: audit.verify_local_combined_safe(target)
                except audit.LocalAuditError: pass
                else: raise RuntimeError('interrupted Safe accepted')
    else:
        verdict=audit.verify_local(target)
        require(not verdict['integrity_verified'] and not verdict['complete'],'interrupted Raw accepted')
        if phase in ('segment-fsync','segment-second-fsync'):
            require((target/'kernel.stdout.part-0000.bin').read_bytes()==b'A'*4096,'checkpointed segment lost')
        if phase=='segment-second-fsync':
            require((target/'kernel.stdout.part-0001.bin').read_bytes()==b'A'*904,'checkpointed second segment lost')
        if phase in ('summary-guard','closure-guard'):
            require(verdict['raw_bytes_sealed']==10000,'sealed stream bytes lost')
    return {'phase':phase,'sigkill':True,'prior_preserved':True,'committed_positive':phase=='committed-positive'}


def command(*args, allowed=(0,)):
    proc=subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=40)
    require(proc.returncode in allowed, f'{Path(args[0]).name} exit {proc.returncode}: {proc.stdout[-1000:]}')
    return proc.stdout.strip()


def hosted_gate():
    require(os.geteuid()==0 and os.environ.get('GITHUB_ACTIONS')=='true' and
            os.environ.get('RUNNER_ENVIRONMENT')=='github-hosted' and not Path('/etc/pve').exists(),
            'only disposable GitHub-hosted non-PVE fixture permitted')
    require(Path('/proc/self/cgroup').read_text().strip()=='0::/system.slice/pve-deepaudit-local-ci.service/supervisor',
            'not inside owned fixture supervisor')
    require(os.stat('/proc/self/ns/mnt').st_ino!=os.stat(f'/proc/{os.getppid()}/ns/mnt').st_ino,'private mount namespace required')


def tool(name):
    for directory in ('/usr/sbin','/usr/bin','/sbin','/bin'):
        path=Path(directory)/name
        if path.is_file(): return str(path)
    raise RuntimeError('required fixture capability missing: '+name)


def regular_image(image):
    st=image.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid==0 and st.st_size==IMAGE_BYTES,
            'not the exclusive regular fixture image')


def needs_recovery(image):
    regular_image(image)
    with image.open('rb') as handle:
        handle.seek(1024); sb=handle.read(1024)
    require(struct.unpack_from('<H',sb,0x38)[0]==0xef53,'not ext filesystem')
    return bool(struct.unpack_from('<I',sb,0x60)[0]&4)


@contextmanager
def loop_image(image):
    regular_image(image)
    losetup=tool('losetup')
    require(not command(losetup,'-j',str(image)), 'fixture image already attached')
    dev=command(losetup,'--find','--show','--nooverlap','--direct-io=on',str(image))
    def check():
        require(re.fullmatch(r'/dev/loop[0-9]+',dev) is not None and stat.S_ISBLK(os.stat(dev).st_mode), 'not an owned loop device')
        rows=command(losetup,'-j',str(image)).splitlines()
        require(len(rows)==1 and rows[0].startswith(dev+':'), 'loop binding changed')
        regular_image(image)
    check()
    try:
        require(command(losetup,'--list','--noheadings','--output','DIO',dev)=='1','direct loop I/O unavailable')
        yield dev,check
    finally:
        check(); command(losetup,'-d',dev)


@contextmanager
def mounted(dev, target, *, readonly=False):
    require(target.is_dir() and not target.is_symlink() and not os.path.ismount(target),'invalid scratch mountpoint')
    device=os.stat(dev).st_rdev
    require(stat.S_ISBLK(os.stat(dev).st_mode),'not a block fixture')
    command(tool('mount'),'-t','ext4','-o','ro,noload,nodev,nosuid,noexec' if readonly else 'rw,nodev,nosuid,noexec',dev,str(target))
    try:
        require(os.path.ismount(target) and target.stat().st_dev==device,'fixture mount identity mismatch')
        yield
    finally:
        require(os.path.ismount(target) and target.stat().st_dev==device,'mount replaced; refusing cleanup')
        command(tool('umount'),str(target))


def image_case(root, phase):
    work=root/phase; work.mkdir(mode=0o700)
    image=work/'original.img'; replay=work/'replay.img'
    with image.open('xb') as handle: handle.truncate(IMAGE_BYTES)
    regular_image(image)
    command(tool('mkfs.ext4'),'-q','-F','-E','lazy_itable_init=0,lazy_journal_init=0',str(image))
    target=work/'mounted'; target.mkdir(mode=0o700)
    recovered=work/'recovered'; recovered.mkdir(mode=0o700)
    dm=tool('dmsetup'); name='pve-ci-crash-'+uuid.uuid4().hex
    with loop_image(image) as (loop,check_loop):
        check_loop(); devnum=os.stat(loop).st_rdev
        table=f'0 {IMAGE_BYTES//512} linear {os.major(devnum)}:{os.minor(devnum)} 0'
        command(dm,'create',name,'--table',table)
        mapped='/dev/mapper/'+name
        def check_map():
            check_loop()
            require(command(dm,'table',name)==table,'fixture mapping changed')
            require(stat.S_ISBLK(os.stat(mapped).st_mode),'missing fixture mapping')
        try:
            check_map()
            with mounted(mapped,target):
                base=target/'fixture'; base.mkdir(mode=0o700)
                host,guest,good,originals=prepare(base,phase)
                cut(base,host,guest,phase)
                # Stop new block writes without filesystem freeze/clean unmount.
                # Clone only the exclusive backing regular file, not a host disk.
                check_map()
                command(dm,'suspend','--nolockfs','--noflush',name)
                try:
                    require(needs_recovery(image),'original image lacks dirty journal')
                    require(not replay.exists(),'replay image collision')
                    shutil.copyfile(image,replay)
                    regular_image(replay)
                finally:
                    check_map(); command(dm,'resume',name)
        finally:
            check_map(); command(dm,'remove',name)
    require(needs_recovery(replay),'copied image is not an unclean filesystem')
    with replay.open('rb') as handle: before=hashlib.file_digest(handle,'sha256').hexdigest()
    replay_log=command(tool('e2fsck'),'-y','-E','journal_only',str(replay),allowed=(0,1))
    require(not needs_recovery(replay),'ext4 journal replay not complete')
    with loop_image(replay) as (loop,check_loop):
        check_loop()
        with mounted(loop,recovered,readonly=True):
            result=inspect(recovered/'fixture',phase,originals)
    shutil.rmtree(work)  # both owned mounts and loops have been released
    return {**result,'unclean_image_sha256':before,'journal_replayed':True,'journal_output':replay_log[-500:]}


def error_device_case(root):
    """Actual completed kernel EIO on a synthetic error-only block mapping."""
    hosted_gate()
    dm = tool('dmsetup')
    name = 'pve-ci-error-' + uuid.uuid4().hex
    table = '0 2048 error'
    mapped = '/dev/mapper/' + name
    require(not os.path.lexists(mapped), 'error fixture collision')
    command(dm, 'create', name, '--readonly', '--table', table)
    def check():
        require(command(dm, 'table', name) == table and stat.S_ISBLK(os.stat(mapped).st_mode),
                'error-only mapping identity changed')
    try:
        check()
        base = root/'error-device'; base.mkdir(mode=0o700)
        program = ("import errno,os,sys\n"
                   "os.write(1,b'before-io')\n"
                   "fd=os.open(sys.argv[1],os.O_RDONLY|os.O_CLOEXEC)\n"
                   "try:\n try: os.read(fd,4096)\n except OSError as e:\n  assert e.errno==errno.EIO\n  os.write(2,b'kernel-eio')\n  raise SystemExit(23)\n else: raise AssertionError('expected EIO')\nfinally: os.close(fd)\n")
        raw = audit._run(base, ('kernel','cpu'), lambda op: (sys.executable,'-I','-B','-c',program,mapped)
                         if op=='kernel' else (sys.executable,'-I','-B','-c',"print('independent')"),
                         timeout=4, whole_timeout=20, per_command_bytes=8192,total_bytes=16384,reserve=0,segment_bytes=4096)
        v = audit.verify_local(raw)
        require(v['integrity_verified'] and not v['complete'] and
                v['outcomes']==[['kernel','COMMAND_FAILED'],['cpu','SUCCESS']], 'completed EIO classification incorrect')
        require((raw/'kernel.stdout.part-0000.bin').read_bytes()==b'before-io' and
                (raw/'kernel.stderr.part-0000.bin').read_bytes()==b'kernel-eio' and
                (raw/'cpu.stdout.part-0000.bin').read_bytes()==b'independent\n', 'EIO retained evidence incorrect')
        doc = json.loads((raw/'kernel.result.json').read_bytes())
        require(doc['returncode']==23 and doc['execution_uncertain'] is False, 'completed failure confused with uncertainty')
        return {'status':'ACTUAL_SYNTHETIC_ERROR_DEVICE_VERIFIED', 'kernel_eio':True,
                'ordinary_failure_continued':True, 'uninterruptible_io_proven':False,
                'physical_device':False, 'actual_pve':False}
    finally:
        check(); command(dm, 'remove', name)


def main():
    hosted_gate()
    for name in ('losetup','dmsetup','mkfs.ext4','e2fsck','mount','umount'): tool(name)
    root=Path(tempfile.mkdtemp(prefix='pve-crash-ci-'))
    # Preserve scratch on any exception; do not recursively delete a path if
    # unmount/detach could not be proven. Hosted runner disposal is the fallback.
    results=[image_case(root,phase) for phase in PHASES]
    print(json.dumps(error_device_case(root),sort_keys=True))
    shutil.rmtree(root)
    print(json.dumps({'status':'ACTUAL_EXT4_CRASH_IMAGE_REPLAY_VERIFIED','cases':results,
                      'physical_power_loss':False,'actual_pve':False,'installation_authorized':False},sort_keys=True))


if __name__=='__main__':
    if len(sys.argv)==6 and sys.argv[1]=='--synthetic-cut':
        cut_child(*map(Path,sys.argv[2:5]),sys.argv[5])
    elif len(sys.argv)==1:
        main()
    else:
        raise SystemExit('unsupported fixture invocation')
