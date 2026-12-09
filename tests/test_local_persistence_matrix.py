"""R10/R11 independent fixture-only fault and interruption contracts."""
import errno
import fcntl
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from pve_deepaudit import local_audit as a


def fixture_run(base, segmented=True):
    return a._run(base, ('kernel', 'cpu'), lambda op: (sys.executable, '-I', '-B', '-c',
        "import os; os.write(1,b'A'*5000); os.write(2,b'B'*17)" if op == 'kernel' else "print('second')"),
        timeout=4, whole_timeout=20, per_command_bytes=16384, total_bytes=32768, reserve=0,
        **({'segment_bytes':4096} if segmented else {}))


def fd_path(fd):
    try:
        return Path(os.readlink(f'/proc/self/fd/{fd}'))
    except OSError:
        return None


@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux fd contract')
class PersistenceMatrixTests(unittest.TestCase):
    def test_directory_walk_close_error_does_not_retry_or_leak_child(self):
        with tempfile.TemporaryDirectory() as temp:
            parent = Path(temp); child = parent / 'child'; child.mkdir(mode=0o700)
            real_close, real_open = os.close, os.open
            opened, hits, reused = [], [], []
            def opening(path, flags, *args, **kwargs):
                fd = real_open(path, flags, *args, **kwargs)
                if fd_path(fd) == child:
                    opened.append(fd)
                return fd
            def closing(fd):
                if fd_path(fd) == parent and not hits:
                    hits.append(fd); real_close(fd)
                    # Linux close may report an error after releasing the fd;
                    # a different open can reuse the number before unwinding.
                    reused.append(real_open('/dev/null', os.O_RDONLY))
                    raise OSError(errno.EIO, 'close after release')
                real_close(fd)
            try:
                with patch.object(a.os, 'open', side_effect=opening), patch.object(a.os, 'close', side_effect=closing):
                    with self.assertRaises(OSError): a._private_dir(child)
                self.assertEqual(len(hits), 1)
                self.assertEqual(len(opened), 1)
                self.assertEqual(len(reused), 1)
                os.fstat(reused[0])  # must not close a different owner's descriptor
                with self.assertRaises(OSError): os.fstat(opened[0])
            finally:
                for fd in opened + reused:
                    try: real_close(fd)
                    except OSError: pass

    def test_run_close_error_releases_parent_lock(self):
        with tempfile.TemporaryDirectory() as temp:
            base=Path(temp); real_close=os.close; hits=[]; parent_fds=[]
            real_open=os.open
            def opening(path, flags, *args, **kwargs):
                fd=real_open(path, flags, *args, **kwargs)
                if fd_path(fd)==base: parent_fds.append(fd)
                return fd
            def closing(fd):
                path=fd_path(fd); real_close(fd)
                if path and path.parent==base and path.name.startswith('run-') and not hits:
                    # Only final run folder close, not path-binding read descriptors.
                    if (path/'summary.json').exists() and sys._getframe(1).f_code.co_name == '_run':
                        hits.append(path); raise OSError(errno.EIO,'close after release')
            # mock invokes side_effect through unittest.mock, so use direct replacement
            try:
                with patch.object(a.os,'open',new=opening), patch.object(a.os,'close',new=closing):
                    with self.assertRaises(OSError): fixture_run(base)
                self.assertEqual(len(hits),1)
                fd=real_open(base,os.O_RDONLY|os.O_DIRECTORY)
                try: fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
                finally: real_close(fd)
                self.assertTrue(a.verify_local(hits[0])['complete'])  # post-commit close, not partial data
            finally:
                for fd in set(parent_fds):
                    if fd_path(fd)==base: real_close(fd)

    def test_raw_metadata_checkpoint_failure_matrix(self):
        """Exercise each semantic checkpoint through the same actual writer.

        Reconstruct a valid chronological prefix from a positive synthetic run;
        no subsequent operation is started and no real probe is used.
        """
        import json
        import shutil
        from contextlib import ExitStack
        phases = ('open-data', 'write-enospc', 'write-zero', 'file-fsync', 'file-close',
                  'open-guard', 'guard-fsync', 'guard-close', 'guard-dir-fsync',
                  'rename', 'publish-dir-fsync', 'rollback-rename', 'unlink-guard',
                  'destination-race')
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp); source = base / 'source'; source.mkdir(mode=0o700)
            # The owned-session list is synthetic; no host collection or cgroup
            # authority is granted. Close the run using the genuine closure writer.
            runs = []; token = a._SESSION_RUNS.set(runs)
            try:
                raw = a._run(source, ('kernel','cpu'), lambda op: (sys.executable,'-I','-B','-c',"print('fixture')"),
                    timeout=4,whole_timeout=20,per_command_bytes=8192,total_bytes=16384,reserve=0,
                    segment_bytes=4096,execution_mode='LOCAL_HOST')
                a._seal_session_run(*runs[0])
            finally: a._SESSION_RUNS.reset(token)
            self.assertTrue(a.verify_local(raw)['complete'])
            stages = ['manifest.json','kernel.start.json','kernel.stdout.part-0000.bin','kernel.result.json',
                      'cpu.start.json','cpu.stdout.part-0000.bin','cpu.result.json','summary.json','session-closure.json']
            self.assertEqual(set(stages),{p.name for p in raw.iterdir()})
            original = {p.name:p.read_bytes() for p in raw.iterdir()}
            for index,name in enumerate(stages):
                if not name.endswith('.json'): continue
                for phase in phases:
                    with self.subTest(checkpoint=name,phase=phase), tempfile.TemporaryDirectory(dir=base) as trial:
                        target=Path(trial)/raw.name; target.mkdir(mode=0o700)
                        for prior in stages[:index]: shutil.copy2(raw/prior,target/prior)
                        fd=a._private_dir(target); hits=[]; race=[]; wrote=False; dirsync=0
                        pending=name+'.pending'; guard=name+a._CHECKPOINT_SUFFIX
                        real_open,real_write,real_sync,real_close,real_rename,real_unlink=(os.open,os.write,os.fsync,os.close,a._rename_noreplace,os.unlink)
                        def fail(label, error=errno.EIO):
                            hits.append(label); raise OSError(error,'injected '+label)
                        def opening(path,flags,*args,**kwargs):
                            if (phase,path) in (('open-data',pending),('open-guard',guard)):
                                fail(phase,errno.ENOSPC)
                            return real_open(path,flags,*args,**kwargs)
                        def writing(handle,data):
                            nonlocal wrote
                            if phase=='write-enospc':
                                if not wrote: wrote=True; return real_write(handle,data[:3])
                                fail(phase,errno.ENOSPC)
                            if phase=='write-zero': hits.append(phase); return 0
                            return real_write(handle,data)
                        def syncing(handle):
                            nonlocal dirsync
                            path=fd_path(handle)
                            if handle==fd:
                                dirsync+=1
                                if (phase=='guard-dir-fsync' and dirsync==1 or
                                    phase in ('publish-dir-fsync','rollback-rename') and dirsync==2): fail('directory-fsync')
                            elif path and ((phase=='file-fsync' and path.name==pending) or (phase=='guard-fsync' and path.name==guard)): fail(phase)
                            return real_sync(handle)
                        def closing(handle):
                            path=fd_path(handle); real_close(handle)
                            if path and ((phase=='file-close' and path.name==pending) or (phase=='guard-close' and path.name==guard)): fail(phase)
                        def renaming(folder,src,dst):
                            if phase=='rename': fail(phase)
                            if phase=='rollback-rename' and src==name: fail(phase)
                            if phase=='destination-race' and src==pending:
                                external=target/name
                                external.write_bytes(b'external'); external.chmod(0o600)
                                race.append(external.stat().st_ino); hits.append(phase)
                            return real_rename(folder,src,dst)
                        def unlinking(path,*args,**kwargs):
                            if phase=='unlink-guard' and path==guard: fail(phase)
                            return real_unlink(path,*args,**kwargs)
                        try:
                            with ExitStack() as stack:
                                for obj,attr,fn in ((a.os,'open',opening),(a.os,'write',writing),(a.os,'fsync',syncing),
                                    (a.os,'close',closing),(a,'_rename_noreplace',renaming),(a.os,'unlink',unlinking)):
                                    stack.enter_context(patch.object(obj,attr,new=fn))
                                with self.assertRaises(OSError): a._publish(fd,name,json.loads(original[name]))
                        finally: real_close(fd)
                        self.assertEqual(len(hits),2 if phase=='rollback-rename' else 1)
                        for prior in stages[:index]: self.assertEqual((target/prior).read_bytes(),original[prior])
                        if phase=='write-enospc': self.assertEqual((target/pending).read_bytes(),original[name][:3])
                        if phase=='destination-race':
                            self.assertEqual((target/name).stat().st_ino,race[0]); self.assertEqual((target/name).read_bytes(),b'external')
                        if phase in ('rollback-rename','unlink-guard','destination-race'):
                            self.assertTrue((target/guard).is_file())
                        # A malformed collision may be rejected outright; all other
                        # interrupted prefixes must never assert sealed completeness.
                        try: verdict=a.verify_local(target)
                        except a.LocalAuditError:
                            if phase!='destination-race': raise
                        else:
                            self.assertFalse(verdict['integrity_verified']); self.assertFalse(verdict['complete'])
            self.assertEqual({p.name:p.read_bytes() for p in raw.iterdir()},original)

    def test_stream_fault_matrix_v1_and_segmented(self):
        """Exercise real capture, not a fake successful capture return."""
        from contextlib import ExitStack
        for segmented in (False,True):
            for stream in ('stdout','stderr'):
                for phase in ('open','write-enospc','write-zero','fsync','close'):
                    with self.subTest(segmented=segmented,stream=stream,phase=phase), tempfile.TemporaryDirectory() as temp:
                        base=Path(temp); hits=[]; wrote=False; real_open,real_write,real_sync,real_close=os.open,os.write,os.fsync,os.close
                        name='kernel.'+stream+('.part-0000.bin' if segmented else '.bin')
                        def fail(): hits.append(phase); raise OSError(errno.ENOSPC if phase in ('open','write-enospc') else errno.EIO,'stream fault')
                        def opening(path,flags,*args,**kwargs):
                            if phase=='open' and path==name: fail()
                            return real_open(path,flags,*args,**kwargs)
                        def writing(fd,data):
                            nonlocal wrote
                            if fd_path(fd) and fd_path(fd).name==name:
                                if phase=='write-enospc':
                                    if not wrote: wrote=True; return real_write(fd,data[:3])
                                    fail()
                                if phase=='write-zero': hits.append(phase); return 0
                            return real_write(fd,data)
                        def syncing(fd):
                            if phase=='fsync' and fd_path(fd) and fd_path(fd).name==name: fail()
                            return real_sync(fd)
                        def closing(fd):
                            path=fd_path(fd); real_close(fd)
                            if phase=='close' and path and path.name==name: fail()
                        with ExitStack() as stack:
                            for attr,fn in (('open',opening),('write',writing),('fsync',syncing),('close',closing)):
                                stack.enter_context(patch.object(a.os,attr,new=fn))
                            with self.assertRaises(OSError): fixture_run(base,segmented)
                        self.assertEqual(hits,[phase]); raw,=base.iterdir()
                        self.assertFalse((raw/'kernel.result.json').exists()); self.assertFalse((raw/'cpu.start.json').exists())
                        if phase=='write-enospc': self.assertEqual((raw/name).read_bytes(),(b'A' if stream=='stdout' else b'B')*3)
                        if (raw/name).exists():
                            payload=(raw/name).read_bytes(); self.assertTrue((b'A'*5000 if stream=='stdout' else b'B'*17).startswith(payload))
                        v=a.verify_local(raw); self.assertFalse(v['integrity_verified']); self.assertFalse(v['complete'])

    def test_derived_publication_matrix_all_routes(self):
        import json
        import stat
        from contextlib import ExitStack
        from test_local_audit import LocalAuditTests
        with tempfile.TemporaryDirectory() as temp:
            base=Path(temp); self.base=base/'raw'; self.base.mkdir(mode=0o700)
            self.run_fixture=LocalAuditTests.run_fixture.__get__(self)
            host,guest,_=LocalAuditTests.guest_fixture(self)
            originals={r:{p.name:p.read_bytes() for p in r.iterdir()} for r in (host,guest)}
            routes=(('host-report',lambda o:a.write_local_report(host,o),lambda p:a.verify_local_report(p,host)),
                    ('guest-report',lambda o:a.write_local_report(guest,o),lambda p:a.verify_local_report(p,guest)),
                    ('combined-report',lambda o:a.write_local_combined_report(host,guest,o),lambda p:a.verify_local_combined_report(p,host,guest)),
                    ('host-safe',lambda o:a.write_local_safe_bundle(host,o),a.verify_local_safe_bundle),
                    ('guest-safe',lambda o:a.write_local_safe_bundle(guest,o),a.verify_local_safe_bundle),
                    ('combined-safe',lambda o:a.write_local_combined_safe(host,guest,o),a.verify_local_combined_safe),
                    ('comparison',lambda o:a.write_local_comparison(host,host,o),lambda p:a.verify_local_comparison(p,host,host)))
            count=0
            for route,write,verify in routes:
                output=base/route; output.mkdir(mode=0o700)
                good=write(output); verify(good)
                preserved={p.name:p.read_bytes() for p in good.iterdir()}
                # Every document position must fail closed, even after its own
                # per-file checkpoint has finished, while the outer guard exists.
                phases=['mkdir','staging-open','staging-parent-fsync','guard-open','guard-fsync',
                        'guard-close','guard-dir-fsync','rename','destination-race','parent-fsync','unlink']
                phases += ['document:'+name for name in sorted(preserved)]
                for phase in phases:
                    with self.subTest(route=route,phase=phase):
                        count+=1; before=set(output.iterdir()); hits=[]; renamed=False; race=[]
                        real_mkdir,real_open,real_sync,real_close,real_rename,real_unlink,real_publish=(os.mkdir,os.open,os.fsync,os.close,a._rename_noreplace,os.unlink,a._publish)
                        def fail(): hits.append(phase); raise OSError(errno.EIO,'derived fault '+phase)
                        def mkdir(name,*args,**kwargs):
                            if phase=='mkdir' and str(name).startswith('pending-'): fail()
                            return real_mkdir(name,*args,**kwargs)
                        def opening(name,flags,*args,**kwargs):
                            if phase=='staging-open' and str(name).startswith('pending-'): fail()
                            if phase=='guard-open' and name=='publication.pending': fail()
                            return real_open(name,flags,*args,**kwargs)
                        def syncing(fd):
                            path=fd_path(fd)
                            if phase=='staging-parent-fsync' and path==output and not renamed: fail()
                            if phase=='guard-fsync' and path and path.name=='publication.pending': fail()
                            if phase=='guard-dir-fsync' and path and path.name.startswith('pending-') and set(p.name for p in path.iterdir())=={'publication.pending'}: fail()
                            if phase=='parent-fsync' and renamed and path==output: fail()
                            return real_sync(fd)
                        def closing(fd):
                            path=fd_path(fd); real_close(fd)
                            if phase=='guard-close' and path and path.name=='publication.pending': fail()
                        def rename(fd,src,dst):
                            nonlocal renamed
                            if src.startswith('pending-') and not dst.startswith('pending-'):
                                if phase=='rename': fail()
                                if phase=='destination-race':
                                    external=output/dst; real_mkdir(external,0o700)
                                    (external/'sentinel').write_bytes(b'external'); race.append((external,external.stat().st_ino)); hits.append(phase)
                                real_rename(fd,src,dst); renamed=True; return
                            return real_rename(fd,src,dst)
                        def unlink(name,*args,**kwargs):
                            if phase=='unlink' and name=='publication.pending': fail()
                            return real_unlink(name,*args,**kwargs)
                        def publish(fd,name,doc):
                            real_publish(fd,name,doc)
                            if phase=='document:'+name: fail()
                        with ExitStack() as stack:
                            for obj,attr,fn in ((a.os,'mkdir',mkdir),(a.os,'open',opening),(a.os,'fsync',syncing),
                                (a.os,'close',closing),(a,'_rename_noreplace',rename),(a.os,'unlink',unlink),(a,'_publish',publish)):
                                stack.enter_context(patch.object(obj,attr,new=fn))
                            with self.assertRaises(OSError): write(output)
                        self.assertEqual(hits,[phase]); fresh=set(output.iterdir())-before
                        if phase=='mkdir': self.assertFalse(fresh)
                        else: self.assertTrue(fresh)
                        for path in fresh:
                            with self.assertRaises(a.LocalAuditError): verify(path)
                        for external,inode in race:
                            self.assertEqual(external.stat().st_ino,inode); self.assertEqual((external/'sentinel').read_bytes(),b'external')
                        self.assertEqual({p.name:p.read_bytes() for p in good.iterdir()},preserved)
                        self.assertEqual({r:{p.name:p.read_bytes() for p in r.iterdir()} for r in (host,guest)},originals)
            print('R10_DERIVED_CASES',count,flush=True)

    def test_process_cut_matrix_and_recovery_oracle(self):
        import importlib.util
        path=Path(__file__).resolve().parents[1]/'tools'/'ci_local_crash_replay.py'
        spec=importlib.util.spec_from_file_location('ci_local_crash_replay',path)
        helper=importlib.util.module_from_spec(spec); spec.loader.exec_module(helper)
        for phase in helper.PHASES:
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as temp:
                base=Path(temp); host,guest,good,originals=helper.prepare(base,phase)
                helper.cut(base,host,guest,phase)
                self.assertEqual(helper.inspect(base,phase,originals)['phase'],phase)
        print('R11_PROCESS_CUTS',len(helper.PHASES),flush=True)

    def test_crash_image_tool_denies_outside_hosted_fixture(self):
        tool=Path(__file__).resolve().parents[1]/'tools'/'ci_local_crash_replay.py'
        env={**os.environ,'GITHUB_ACTIONS':'false','RUNNER_ENVIRONMENT':'local'}
        p=subprocess.run((sys.executable,'-I','-B',str(tool)),env=env,capture_output=True,text=True,timeout=10)
        self.assertNotEqual(p.returncode,0)
        self.assertIn('only disposable GitHub-hosted non-PVE fixture permitted',p.stderr)

    def test_second_segment_failure_preserves_first_durable_segment(self):
        from contextlib import ExitStack
        for phase in ('open','directory-fsync','write-enospc','file-fsync','close'):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as temp:
                base=Path(temp); name='kernel.stdout.part-0001.bin'; hits=[]; wrote=False; opened=False
                real_open,real_write,real_sync,real_close=os.open,os.write,os.fsync,os.close
                def fail(): hits.append(phase); raise OSError(errno.ENOSPC if phase in ('open','write-enospc') else errno.EIO,'second segment fault')
                def opening(path,flags,*args,**kwargs):
                    nonlocal opened
                    if path==name:
                        if phase=='open': fail()
                        opened=True
                    return real_open(path,flags,*args,**kwargs)
                def writing(fd,data):
                    nonlocal wrote
                    if phase=='write-enospc' and fd_path(fd) and fd_path(fd).name==name:
                        if not wrote: wrote=True; return real_write(fd,data[:3])
                        fail()
                    return real_write(fd,data)
                def syncing(fd):
                    path=fd_path(fd)
                    if phase=='directory-fsync' and opened and path and path.name.startswith('run-') and not hits: fail()
                    if phase=='file-fsync' and path and path.name==name: fail()
                    return real_sync(fd)
                def closing(fd):
                    path=fd_path(fd); real_close(fd)
                    if phase=='close' and path and path.name==name: fail()
                with ExitStack() as stack:
                    for attr,fn in (('open',opening),('write',writing),('fsync',syncing),('close',closing)):
                        stack.enter_context(patch.object(a.os,attr,new=fn))
                    with self.assertRaises(OSError): fixture_run(base)
                self.assertEqual(hits,[phase]); raw,=base.iterdir()
                self.assertEqual((raw/'kernel.stdout.part-0000.bin').read_bytes(),b'A'*4096)
                self.assertFalse((raw/'kernel.result.json').exists()); self.assertFalse((raw/'cpu.start.json').exists())
                if phase=='write-enospc': self.assertEqual((raw/name).read_bytes(),b'A'*3)
                verdict=a.verify_local(raw); self.assertFalse(verdict['integrity_verified']); self.assertFalse(verdict['complete'])

    def test_multi_run_closure_failure_keeps_independent_commits(self):
        from contextlib import contextmanager
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory() as temp:
            base=Path(temp); raw=[]; original=a._publish; hits=[]
            @contextmanager
            def lock(): yield lambda: None
            @contextmanager
            def cgroup():
                boundary=Mock(); boundary.exhausted.return_value=False; boundary.usage.return_value=0
                boundary.populated.return_value=False; boundary.spawn_kwargs.return_value=None
                yield boundary
            def publish(fd,name,doc):
                if name==a._SESSION_CLOSURE and fd_path(fd)==raw[1]:
                    hits.append(name); raise OSError(errno.ENOSPC,'second closure refused')
                return original(fd,name,doc)
            with patch.object(a,'_global_lock',lock), patch.object(a,'_cgroup_session',cgroup), patch.object(a,'_publish',new=publish):
                with self.assertRaises(OSError), a._local_execution_session():
                    for _ in range(3):
                        raw.append(a._run(base,('kernel',),lambda op:(sys.executable,'-I','-B','-c',"print('fixture')"),timeout=4,
                            whole_timeout=20,per_command_bytes=8192,total_bytes=16384,reserve=0,segment_bytes=4096,execution_mode='LOCAL_HOST'))
            self.assertEqual(hits,[a._SESSION_CLOSURE]); self.assertEqual(len(raw),3)
            self.assertTrue(a.verify_local(raw[0])['complete'])
            for path in raw[1:]:
                verdict=a.verify_local(path); self.assertFalse(verdict['complete']); self.assertFalse(verdict['integrity_verified'])
                self.assertEqual(verdict['session_cleanup'],'UNCONFIRMED'); self.assertEqual(verdict['raw_bytes_sealed'],8)
                self.assertFalse((path/a._SESSION_CLOSURE).exists())
