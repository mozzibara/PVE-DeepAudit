#!/usr/bin/env python3
"""Disposable hosted CI timing only. Never acceptance or installation authority."""
import contextlib
import json
import os
from pathlib import Path
import re
import resource
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

PIN = '30a1ce01c44f50b9782623962781f1b93676ad1c'
PREFIX = 'FIXED_TIMING_DIAGNOSTIC '
ID = re.compile(r'test_[A-Za-z0-9_.]{1,240}\Z')


def cpu_ms():
    return round(sum(x.ru_utime + x.ru_stime for x in (
        resource.getrusage(resource.RUSAGE_SELF),
        resource.getrusage(resource.RUSAGE_CHILDREN))) * 1000)


def profile_suite(suite, stream):
    start = time.monotonic_ns()
    def emit(row):
        print(PREFIX + json.dumps(row, sort_keys=True), file=stream, flush=True)
    class Timing(unittest.TextTestResult):
        def startTest(self, test):
            self.begin = time.monotonic_ns()
            self.cpu = cpu_ms()
            super().startTest(test)
            emit({'event': 'start', 'test': test.id(), 'index': self.testsRun,
                  'elapsed_ms': (self.begin-start)//1_000_000})
        def stopTest(self, test):
            emit({'event': 'end', 'test': test.id(), 'index': self.testsRun,
                  'elapsed_ms': (time.monotonic_ns()-start)//1_000_000,
                  'wall_ms': (time.monotonic_ns()-self.begin)//1_000_000,
                  'cpu_ms': max(0, cpu_ms()-self.cpu)})
            super().stopTest(test)
    with open(os.devnull, 'w') as null, contextlib.redirect_stdout(null), contextlib.redirect_stderr(null):
        result = unittest.TextTestRunner(stream=null, verbosity=0, resultclass=Timing).run(suite)
    ok = (result.wasSuccessful() and result.testsRun >= 1891 and not result.skipped
          and not result.expectedFailures and not result.unexpectedSuccesses)
    emit({'event': 'summary', 'tests': result.testsRun, 'failures': len(result.failures),
          'errors': len(result.errors), 'skipped': len(result.skipped),
          'expected_failures': len(result.expectedFailures),
          'unexpected_successes': len(result.unexpectedSuccesses), 'suite_ok': ok})
    return 0 if ok else 2


def inside():
    sys.path[:0] = ['/fixed/src', '/fixed']
    return profile_suite(unittest.defaultTestLoader.discover('/fixed/tests'), sys.stdout)


def outside():
    base, py311, py313, kit = sys.argv[1:]
    base = Path(base).resolve(strict=True)
    if (os.geteuid() != 0 or os.environ.get('GITHUB_ACTIONS') != 'true'
            or os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted'
            or Path('/etc/pve').exists() or Path('/usr/sbin/pveversion').exists()):
        raise SystemExit('Disposable GitHub-hosted Linux only')
    if subprocess.check_output(['/usr/bin/git', '-c', 'safe.directory='+str(base), '--no-replace-objects', '-C', str(base), 'rev-parse', 'HEAD'], text=True).strip() != PIN:
        raise SystemExit('Exact PR163 push candidate required')
    sys.path[:0] = [str(base/'src'), str(base)]
    from ops.worker import ci_full_fixed_suite as harness, isolated_runner as sandbox
    original = sandbox.run_fixed

    def timed(candidate, interpreter, action, *, uid, gid):
        if action != 'tests':
            ok = original(candidate, interpreter, action, uid=uid, gid=gid)
            if not ok:
                raise SystemExit('Diagnostic prerequisite failed; no fallback run')
            return ok
        if interpreter != 'python311' or sandbox.TIMEOUT['tests'] != 600:
            raise RuntimeError('Unexpected diagnostic scope')
        if os.geteuid() != 0 or type(uid) is not int or type(gid) is not int or uid <= 0 or gid <= 0:
            raise RuntimeError('Protected coordinator required')
        # Harness has verified the original fixed-suite pin before this call.
        # Replace only its disposable diagnostic entrypoint, never the actual suite.
        destination = sandbox.FIXED/'ops/worker/ci-full-suite-diagnostic.py'
        shutil.copyfile(Path(__file__).resolve(), destination)
        destination.chmod(0o644)
        sandbox._tool(sandbox.BWRAP)
        sandbox._tool(sandbox.PRLIMIT)
        sandbox._check_rootfs(sandbox.ROOTFS)
        harness.issuer._protected_dir(sandbox.FIXED, recursive=True)
        harness.issuer._protected_dir(candidate, recursive=True)
        if not (sandbox.FIXED/'src').is_dir() or any((sandbox.FIXED/'src').iterdir()):
            raise RuntimeError('Fixed overlay point not empty')
        argv = [str(sandbox.PRLIMIT), '--as=2147483648', '--nproc=64', '--nofile=128',
                '--fsize=33554432', '--core=0', '--cpu=600', '--']
        argv += sandbox.sandbox_command(sandbox.ROOTFS, candidate, sandbox.FIXED, interpreter, action)
        argv[-1:] = ['/fixed/ops/worker/ci-full-suite-diagnostic.py', 'inside']
        start = time.monotonic_ns()
        with tempfile.TemporaryFile() as output:
            with subprocess.Popen(argv, user=uid, group=gid, extra_groups=[], umask=0o077,
                    cwd='/', start_new_session=True, env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},
                    stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL, close_fds=True) as proc:
                try:
                    rc = proc.wait(timeout=600)
                    outcome = 'COMPLETED' if rc == 0 else 'NONZERO_EXIT'
                except subprocess.TimeoutExpired:
                    outcome = 'WALL_TIMEOUT'
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    proc.kill()
                    rc = proc.wait(timeout=10)
            elapsed = (time.monotonic_ns()-start)//1_000_000
            output.seek(0)
            count = 0
            summary = None
            for line in output:
                if len(line) > 4096 or not line.startswith(PREFIX.encode()):
                    continue
                try:
                    row = json.loads(line[len(PREFIX):])
                    event = row.get('event')
                    if event in ('start','end'):
                        keys = {'event','test','index','elapsed_ms'} | ({'wall_ms','cpu_ms'} if event=='end' else set())
                        if set(row)!=keys or not ID.fullmatch(row.get('test','')) or not all(type(row[k]) is int and 0<=row[k]<=10**9 for k in keys-{'event','test'}):
                            continue
                    elif event=='summary':
                        keys = {'event','tests','failures','errors','skipped','expected_failures','unexpected_successes','suite_ok'}
                        if set(row)!=keys or type(row['suite_ok']) is not bool or not all(type(row[k]) is int and 0<=row[k]<=10000 for k in keys-{'event','suite_ok'}):
                            continue
                        summary = row
                    else:
                        continue
                except (ValueError, TypeError, AttributeError):
                    continue
                count += 1
                if count>10000:
                    raise RuntimeError('Diagnostic record limit')
                print(PREFIX+json.dumps(row,sort_keys=True),flush=True)
        print(json.dumps({'status':'DIAGNOSTIC_ONLY','commit':PIN,'interpreter':interpreter,
                          'outcome':outcome,'elapsed_ms':elapsed,'limit_ms':600000,'exit_code':rc,
                          'records':count,'acceptance_authorized':False,'installation_authorized':False}),flush=True)
        # Exit before harness emits any actual acceptance marker.
        raise SystemExit(0 if rc==0 and summary and summary['suite_ok'] else 2)

    sandbox.run_fixed = timed
    sys.argv = [str(base/'ops/worker/ci_full_fixed_suite.py'),py311,py313,kit,'python311']
    harness.main()
    raise RuntimeError('Diagnostic did not execute')


if __name__ == '__main__':
    if sys.argv[1:] == ['inside']:
        raise SystemExit(inside())
    outside()
