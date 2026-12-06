import json
from pathlib import Path
import stat
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

from pve_deepaudit import admin_readonly_runtime as runtime
from pve_deepaudit import admin_readonly_projection as projection
from pve_deepaudit import guest_readonly_collector as guest
from pve_deepaudit import pbs_readonly as pbs
from pve_deepaudit.technical_reports import _admin_linux_detail, _validate_admin_detail_sources


HEADER = 'USER COMMAND PID FD PROTO LOCAL ADDRESS FOREIGN ADDRESS\n'


def fixture_doc():
    inventory = [{'type': 'qemu', 'vmid': '123', 'status': 'running'}]
    now = int(time.time())
    doc = runtime.build_admin_approval(inventory, commit='a'*40, control_manifest='b'*64,
        release_manifest='c'*64, prior_plan_sha256='d'*64, approval_id='e'*32,
        issued=now-1, expires=now+300, old_commit='1'*40, bundle_approval_sha256='2'*64)
    return inventory, doc


def complete(raw):
    return json.dumps({'exited': 1, 'exitcode': 0, 'out-truncated': 0, 'out-data': raw})


class ApplianceRouteTests(unittest.TestCase):
    def test_haos_fixed_unit_projection_and_no_daemon_readiness_claim(self):
        result = projection.project_haos_runtime(
            'haos-supervisor.service loaded active running private-description\n'
            'docker.service loaded inactive dead\nprivate-unit.service loaded active running\n')
        self.assertEqual(result['status'], 'partial')
        self.assertEqual(result['units']['haos-supervisor.service']['active'], 'active')
        self.assertEqual(result['units']['docker.service']['active'], 'inactive')
        self.assertIsNone(result['units']['hassos-supervisor.service'])
        self.assertNotIn('private', json.dumps(result))
        self.assertEqual(projection.validate_haos_runtime(result), result)
        for raw in ('docker.service loaded active private-token',
                    'docker.service loaded active running\ndocker.service loaded inactive dead',
                    '', None):
            self.assertEqual(projection.project_haos_runtime(raw)['status'], 'unknown')
        result['units']['docker.service']['sub'] = 'private-token'
        with self.assertRaises(ValueError):
            projection.validate_haos_runtime(result)

    def test_haos_actual_dispatch_only_if_exec_capability(self):
        inventory, doc = fixture_doc()
        for supported in (True, False):
            calls = []
            def capture(argv, timeout, cap):
                self.assertTrue(runtime._registered_admin_argv(tuple(argv)))
                if argv[0] == '/usr/bin/pvesh':
                    raw = json.dumps({'digest':'a'*40} if argv[2].endswith('/config') else
                        {'status':'running','pid':12,'uptime':100})
                elif argv[2] == 'cmd':
                    raw = json.dumps({'supported_commands':[
                        {'name':'guest-get-osinfo','enabled':True},
                        {'name':'guest-exec','enabled':supported},
                        {'name':'guest-exec-status','enabled':supported}]}
                        if argv[-1]=='info' else {'id':'haos','version-id':'18.2',
                        'kernel-release':'6.12.1-haos','machine':'x86_64'})
                else:
                    calls.append(tuple(argv[9:]))
                    self.assertEqual(calls[-1], runtime._FIXED[runtime.Operation.SERVICE_UNITS])
                    raw = complete('haos-supervisor.service loaded active running\n')
                return raw, '', 0, False, False
            with patch('pve_deepaudit.command.bounded_capture', side_effect=capture):
                result = runtime._collect_claimed_linux(doc, inventory, secret=b'x'*32,
                    read_inventory=lambda _: (inventory, 'fixture'))
            row = result['rows'][0]
            self.assertEqual(bool(calls), supported)
            self.assertEqual('haos_runtime' in row['observations'], supported)
            self.assertEqual(result['completion'], 'PARTIAL')
            if supported:
                self.assertEqual(_admin_linux_detail(row['observations']), row['observations'])
                _validate_admin_detail_sources('qemu', row)
                with self.assertRaises(ValueError):
                    _validate_admin_detail_sources('qemu', {**row, 'operations':{'qga-osinfo':'observed'}})
                with self.assertRaises(ValueError):
                    _validate_admin_detail_sources('qemu', {**row,'observations':{'platform':row['observations']['platform']}})

    def test_freebsd_listener_projection(self):
        result = projection.project_freebsd_listeners(HEADER +
            '0 private-command 123 4 tcp4 private-local:22 *:*\n'
            '1001 private-other 124 7 udp6 private-address:53 *:*\n')
        self.assertEqual(result, {'status':'observed','items_observed':2,'tcp_rows':1,'udp_rows':1})
        self.assertNotIn('private', json.dumps(result))
        self.assertEqual(projection.project_freebsd_listeners(HEADER)['items_observed'], 0)
        for raw in ('', HEADER+'garbage', HEADER+'0 command 12 3 tcp4 local foreign\n'*1025, None):
            self.assertIsNone(projection.project_freebsd_listeners(raw)['items_observed'])
        with self.assertRaises(ValueError):
            projection.validate_freebsd_listeners({**result,'tcp_rows':3})

    def test_opnsense_dispatch_and_report_binding(self):
        inventory, doc = fixture_doc()
        for identified in (True, False):
            calls=[]
            def capture(argv, timeout, cap):
                self.assertTrue(runtime._registered_admin_argv(tuple(argv)))
                if argv[0] == '/usr/bin/pvesh':
                    raw=json.dumps({'digest':'a'*40} if argv[2].endswith('/config') else
                        {'status':'running','pid':12,'uptime':100})
                elif argv[2]=='cmd':
                    raw=json.dumps({'supported_commands':[{'name':x,'enabled':True} for x in
                        ('guest-exec','guest-exec-status')]})
                else:
                    body=tuple(argv[9:]);calls.append(body)
                    raw=complete({('/usr/bin/uname','-srm'):'FreeBSD 14.3-RELEASE amd64',
                        ('/usr/local/sbin/pkg-static','query','-a','%n\t%v'):
                            'opnsense\t25.7\n' if identified else 'other\t1.0\n',
                        ('/bin/ps','-ax','-o','comm='):'sshd\n',
                        ('/sbin/pfctl','-s','info'):'Status: Enabled\n  current entries 12\n',
                        ('/usr/bin/sockstat','-46ln','-P','tcp,udp'):HEADER+'0 sshd 12 3 tcp4 *:22 *:*\n'}[body])
                return raw,'',0,False,False
            with patch('pve_deepaudit.command.bounded_capture',side_effect=capture):
                result=runtime._collect_claimed_linux(doc,inventory,secret=b'x'*32,
                    read_inventory=lambda _: (inventory,'fixture'))
            row=result['rows'][0]
            self.assertEqual(len(calls), 5 if identified else 2)
            self.assertEqual('opnsense' in row['observations'], identified)
            if identified:
                self.assertEqual(row['observations']['opnsense']['listeners']['items_observed'],1)
                self.assertEqual(_admin_linux_detail(row['observations']),row['observations'])
                _validate_admin_detail_sources('qemu',row)
                with self.assertRaises(ValueError):
                    _validate_admin_detail_sources('qemu',{**row,'operations':{k:v for k,v in row['operations'].items() if k!='freebsd-listeners'}})
            self.assertFalse(runtime._registered_admin_argv(('/usr/sbin/qm','guest','exec','123',
                '--synchronous','1','--timeout','8','--','/usr/bin/sockstat','-c')))


class ExistingAuthenticatedRoutesTests(unittest.TestCase):
    def test_python_scope_rejected_before_current_interpreter_read(self):
        with patch.object(guest,'_approved_root',return_value=True), patch.object(guest,'_package_dists') as scan:
            for roots in ([Path('/opt/a'),Path('/opt/a')], [Path('/opt/a'),Path('/opt/a/b')], ['not-a-path']):
                with self.assertRaises(ValueError):
                    guest.python_environments(roots)
            scan.assert_not_called()

    def test_python_existing_venv_pipx_conda_discovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            roots=[root/'project',root/'pipx'/'venvs',root/'conda'/'envs']
            for parent in roots[:2]:
                env=parent/'one'; env.mkdir(parents=True); (env/'pyvenv.cfg').write_text('')
                dist=env/'lib'/'python3.13'/'site-packages'/'fixture-1.0.dist-info'
                dist.mkdir(parents=True); (dist/'METADATA').write_text('Name: fixture\nVersion: 1.0\n')
            meta=roots[2]/'one'/'conda-meta';meta.mkdir(parents=True)
            (meta/'fixture.json').write_text(json.dumps({'name':'fixture-conda','version':'1.0','url':'private'}))
            original=guest._package_dists
            def packages(paths,label):
                return original(paths,label) if paths is not None else {'environment':label,'status':'observed','packages':[],'malformed':0}
            with patch.object(guest,'_approved_root',return_value=True),patch.object(guest,'_package_dists',side_effect=packages):
                result=guest.python_environments(roots)
            self.assertEqual(result['venvs_observed'],3)
            self.assertEqual(result['pipx_observed'],1)
            self.assertEqual(result['conda_observed'],1)
            self.assertNotIn('private',json.dumps(result))
            self.assertEqual(len(result['environments']),4)

    def _docker(self, body, clock=None):
        sockpath=MagicMock();sockpath.lstat.return_value=SimpleNamespace(st_mode=stat.S_IFSOCK|0o660,st_uid=0)
        sockpath.parent.lstat.return_value=SimpleNamespace(st_mode=stat.S_IFDIR|0o750,st_uid=0)
        sockpath.is_symlink.return_value=False
        conn=MagicMock(); conn.__enter__.return_value=conn
        data=b'HTTP/1.1 200 OK\r\nContent-Length: '+str(len(body)).encode()+b'\r\n\r\n'+body
        conn.recv.side_effect=[data,b'']
        with patch.object(guest,'IMAGE_SOCKET',sockpath),patch.object(guest.socket,'socket',return_value=conn):
            if clock is None:
                result=guest._docker_get('/networks')
            else:
                with patch.object(guest.time,'monotonic',side_effect=clock):
                    result=guest._docker_get('/networks')
        conn.sendall.assert_called_once_with(b'GET /networks HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n')
        return result,conn

    def test_docker_total_deadline_and_nonfinite_json(self):
        self.assertEqual(self._docker(b'[]')[0],([], 'observed'))
        self.assertEqual(self._docker(b'[{"x":NaN}]')[0],(None,'unavailable'))
        result,conn=self._docker(b'[]',[0,0.1,1,2,5.1])
        self.assertEqual(result,(None,'unavailable'))
        self.assertEqual(conn.recv.call_count,1)
        with self.assertRaises(ValueError):guest._docker_get('/containers/123/json')

    def test_pbs_duplicate_and_nonfinite_response_rejected(self):
        opener=MagicMock();response=opener.open.return_value.__enter__.return_value;response.status=200
        with patch.object(pbs,'build_opener',return_value=opener):
            for body in (b'{"data":[],"data":[]}',b'{"data":[{"backup-time":1,"backup-time":2}]}',b'{"data":[NaN]}'):
                response.read.return_value=body
                with self.assertRaises(ValueError):pbs._get_json('https://fixture:8007','admin/datastore/fixture/snapshots','test',None,1)
            response.read.return_value=b'{"data":[{"backup-type":"vm","backup-id":"private","backup-time":123}]}'
            data,_=pbs._get_json('https://fixture:8007','admin/datastore/fixture/snapshots','test',None,1)
            result=pbs.project_snapshot_metadata(data,b'x'*32,scope='fixture')
        self.assertEqual(result['visible_snapshots'],1)
        self.assertFalse(result['restore_proven']);self.assertNotIn('private',json.dumps(result))

    def test_pbs_duplicate_selector_before_credential_access(self):
        with patch.object(pbs,'_token') as token, patch.object(pbs,'_get_json',side_effect=AssertionError('No live request')) as get:
            with self.assertRaises(ValueError):
                pbs.collect_pbs_readonly('https://fixture',Path('fixture'),None,snapshot_targets=('store/ns','store/ns'))
            token.assert_not_called()
            get.assert_not_called()

    def test_pbs_exact_requested_get_count_and_scope(self):
        calls=[]
        def get(origin,path,authorization,context,timeout):
            calls.append(path)
            return ({'version':'4.2.15'} if path=='version' else []),'a'*64
        def evidence(*a,**k):return {'id':f'{len(calls):04d}'}
        with patch.object(pbs,'_token',return_value='fixture'),patch.object(pbs,'_get_json',side_effect=get),patch.object(pbs,'record_direct',side_effect=evidence):
            result,_=pbs.collect_pbs_readonly('https://fixture',Path('fixture'),None,snapshot_targets=('store/ns',))
        self.assertEqual(len(calls),5)
        self.assertEqual(result['requested_gets'],len(calls))
        self.assertIn('explicitly selected snapshots',result['scope'])
        self.assertFalse(result['restore_proven'])


if __name__=='__main__':unittest.main()
